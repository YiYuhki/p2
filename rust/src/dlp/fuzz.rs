//! One test for each parser of files that come with outgoing mail, fed with
//! damaged files: none may panic, take long or give away more than it should.
//! They are made from testdata/dlp with a fixed seed. `DLP_FUZZ_SECONDS=300
//! cargo test --release dlp::fuzz` goes on with others (under `ulimit -v`,
//! which these run well below 2 GB). `DLP_FUZZ_SEED=n` repeats such a run, and
//! keeps the file it reads, should that end the process.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use super::extract::{inspect, Context, Deadline, Limits, TextSink};
use super::memory::MemBudget;
use super::ole::tests::ole_file;
use super::pdf::{self, Meter};
use super::{ole, picture, sevenzip, untar, Options, Scanner, Tools};

/// Tokens the formats have in common with nothing.
const WORDS: &[&[u8]] = &[
    b"obj",
    b"endobj",
    b"stream\n",
    b"endstream",
    b"<<",
    b">>",
    b"[",
    b"]",
    b"(",
    b")",
    b"<",
    b">",
    b"/Kids",
    b"/Parent",
    b"/Prev",
    b"/XRefStm",
    b"/ObjStm",
    b"/Extends",
    b"/Length",
    b"/Filter",
    b"/FlateDecode",
    b"/LZWDecode",
    b"/ASCII85Decode",
    b"/CCITTFaxDecode",
    b"/Predictor 15",
    b"/Columns 60",
    b"/Encrypt",
    b"/ToUnicode",
    b"/Identity-H",
    b"/UniKS-UCS2-H",
    b"/Type3",
    b"/Widths",
    b"0 R",
    b"1 0 R",
    b"9999999999",
    b"-1",
    b"4294967295",
    b"1e99",
    b"Tj",
    b"TJ",
    b"Tm",
    b"Td",
    b"Do",
    b"beginbfrange",
    b"endbfrange",
    b"beginbfchar",
    b"begincodespacerange",
    b"startxref",
    b"trailer",
    b"xref",
    b"%",
    b"\0",
    b"\xff\xff\xff\xff",
    b"\0\0\0\0",
    b"PK\x03\x04",
    b"BZh9",
    b"\x1f\x8b\x08",
    b"ustar",
    b"\xfe\xff\xff\xff",
    b"<c r=\"A1\" t=\"s\"><v>0</v></c>",
    b"<![CDATA[",
    b"<!--",
    b"&#x31;",
    b"<td>",
    b"</table>",
    b"Path = ",
    b"Size = ",
    b"----------",
    b"900101-1234567",
    b"4111 1111 1111 1111",
];

/// A damaged copy of one of the seeds, or of two together.
fn damage(r: &mut StdRng, seeds: &[Vec<u8>]) -> Vec<u8> {
    let mut b = seeds.choose(r).cloned().unwrap_or_default();
    for _ in 0..1 << r.gen_range(0..5) {
        let at = r.gen_range(0..=b.len());
        let to = (at + (1 << r.gen_range(0..9))).min(b.len());
        match r.gen_range(0..9) {
            0 | 1 if at < b.len() => b[at] = r.gen(),
            2 if at < b.len() => b[at] ^= 1 << r.gen_range(0..8),
            3 => drop(b.drain(at..to)),
            4 | 5 => {
                let word = WORDS.choose(r).copied().unwrap_or_default();
                let end = if r.gen() {
                    at
                } else {
                    (at + word.len()).min(b.len())
                };
                b.splice(at..end, word.iter().copied());
            }
            6 => {
                let part = b[at..to].to_vec();
                let n = 1 << r.gen_range(0..5);
                b.splice(at..at, part.repeat(n));
            }
            7 => {
                let other = seeds.choose(r).cloned().unwrap_or_default();
                let from = r.gen_range(0..=other.len());
                b.truncate(at);
                b.extend(&other[from..]);
            }
            _ if to >= at + 4 => {
                let n: u32 = *[0, 1, 0x7fff_ffff, 0xffff_ffff, r.gen()].choose(r).unwrap();
                b[at..at + 4].copy_from_slice(&n.to_le_bytes());
            }
            _ => b.truncate(at),
        }
        b.truncate(1 << 20);
    }
    b
}

/// Without optimizations, everything takes many times longer.
const SLOW: u32 = if cfg!(debug_assertions) { 15 } else { 1 };

fn fuzz(what: &str, seeds: Vec<Vec<u8>>, test: impl Fn(&[u8])) {
    assert!(!seeds.is_empty(), "{what}");
    let secs = std::env::var("DLP_FUZZ_SECONDS").ok();
    let secs: Option<u64> = secs.and_then(|s| s.parse().ok());
    let again = std::env::var("DLP_FUZZ_SEED").ok();
    let again: Option<u64> = again.and_then(|s| s.parse().ok());
    let seed = again.unwrap_or_else(|| secs.map_or(1, |_| rand::thread_rng().gen()));
    let file =
        |n: u64| std::env::temp_dir().join(format!("dlp-fuzz-{}-{n}", what.replace(' ', "-")));
    eprintln!("{what}: seed {seed}");
    let mut r = StdRng::seed_from_u64(seed);
    let start = Instant::now();
    let mut n = 0u64;
    let mut slowest = Duration::ZERO;
    loop {
        let done = match secs {
            Some(s) => start.elapsed().as_secs() >= s,
            None => n >= 300 || start.elapsed() > Duration::from_secs(5),
        };
        if done {
            break;
        }
        let b = match seeds.get(n as usize) {
            Some(b) => b.clone(),
            None => damage(&mut r, &seeds),
        };
        n += 1;
        if again.is_some() {
            std::fs::write(file(0), &b).unwrap();
        }
        let at = Instant::now();
        let ok = catch_unwind(AssertUnwindSafe(|| test(&b))).is_ok();
        slowest = slowest.max(at.elapsed());
        if !ok || at.elapsed() > Duration::from_secs(4) * SLOW {
            let file = file(n);
            let _ = std::fs::write(&file, &b);
            panic!("{what}: ok {ok}, {:?}: {}", at.elapsed(), file.display());
        }
    }
    println!("{what}: {n} files, the slowest took {slowest:?}");
}

/// The files of testdata/dlp whose names end so.
fn files(ends: &[&str]) -> Vec<Vec<u8>> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/dlp/files");
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort();
    paths.retain(|p| {
        let name = p.to_string_lossy();
        ends.iter().any(|e| name.ends_with(e))
    });
    let read = paths.iter().map(|p| std::fs::read(p).unwrap());
    read.filter(|b| b.len() < 64 << 10).collect()
}

#[derive(Default)]
struct Out(usize, usize);

impl pdf::Output for Out {
    fn text(&mut self, _: bool, text: &str) {
        self.0 += text.len();
    }
    fn image(&mut self, _: usize, data: &[u8]) {
        self.1 += data.len();
    }
    fn render(&mut self, _: &str, _: bool) {}
}

fn read_pdf(b: &[u8]) {
    let mut m = Meter {
        budget: 8 << 20,
        start: 8 << 20,
        size: b.len() as i64,
        image_budget: 8 << 20,
        max_decoded: 200,
        ocr: true,
        ..Default::default()
    };
    let mut out = Out::default();
    pdf::read(b, &mut m, &mut out);
    assert!(
        out.0 <= 32 << 20 && out.1 <= (64 << 20) + b.len(),
        "{} {}",
        out.0,
        out.1
    );
}

/// A PDF of one page with this content, a font and another object.
pub(crate) fn pdf_page(content: &[u8], font: &str, more: &[u8]) -> Vec<u8> {
    let stream = |dict: &str, b: &[u8]| {
        let head = format!("<< {dict} /Length {} >>\nstream\n", b.len());
        [head.as_bytes(), b, b"\nendstream"].concat()
    };
    let objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /X 6 0 R >> >> >>"
            .to_vec(),
        stream("", content),
        font.as_bytes().to_vec(),
        stream("/Type /XObject /Subtype /Form", more),
    ];
    let mut b = b"%PDF-1.4\n".to_vec();
    let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for (i, o) in objects.iter().enumerate() {
        xref += &format!("{:010} 00000 n \n", b.len());
        b.extend(format!("{} 0 obj\n", i + 1).bytes());
        b.extend(o);
        b.extend(b"\nendobj\n");
    }
    let at = b.len();
    let end = format!("trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n");
    b.extend((xref + &end).bytes());
    b
}

const HELVETICA: &str = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";

#[test]
fn pdf_files() {
    fuzz("pdf", files(&[".pdf"]), read_pdf);
}

#[test]
fn pdf_character_maps() {
    let seeds: &[&str] = &[
        "1 begincodespacerange <00> <ff> endcodespacerange 2 beginbfchar <41> <0041> <42> <d83dde00> endbfchar",
        "9 beginbfrange <0041> <0049> <0041> <01> <02> [<0041> <0042>] endbfrange",
        "1 begincodespacerange <0000> <ffff> endcodespacerange 1 beginbfrange <00> <ffff> [] endbfrange",
        "<< [ % x\n<4",
        "-1 beginbfchar endbfchar",
        "99999990 beginbfchar endbfchar endbfchar endbfrange",
    ];
    let seeds = seeds.iter().map(|s| s.as_bytes().to_vec()).collect();
    let fonts = [
        "<< /Type /Font /Subtype /Type1 /BaseFont /X /Encoding /WinAnsiEncoding /ToUnicode 6 0 R >>",
        "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /ToUnicode 6 0 R /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 /W [1 [500] 2 9 300] >>] >>",
        "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding 6 0 R /DescendantFonts [] >>",
    ];
    fuzz("pdf character maps", seeds, |b| {
        for f in fonts {
            read_pdf(&pdf_page(b"BT /F1 10 Tf <41420041ffff> Tj ET", f, b));
        }
    });
}

#[test]
fn pdf_contents() {
    let seeds: &[&[u8]] = &[
        b"BT /F1 12 Tf 72 700 Td (RRN 900101-1234567) Tj ET",
        b"q 1 0 0 1 5 5 cm BT /F1 10 Tf 1 0 0 1 50 700 Tm [(90) -200 (0101)] TJ T* (a) ' 1 2 (b) \" ET Q",
        b"/X Do BI /W 2 /H 2 /BPC 8 /CS /G ID abcd EI",
        b"[[[<<",
        b"1 2 3 (",
    ];
    let seeds = seeds.iter().map(|s| s.to_vec()).collect();
    fuzz("pdf contents", seeds, |b| {
        read_pdf(&pdf_page(b, HELVETICA, b"BT (x) Tj ET /X Do"));
        read_pdf(&pdf_page(b"BT /F1 9 Tf ET /X Do", HELVETICA, b));
    });
}

#[test]
fn pdf_pictures() {
    let mut seeds = files(&["bilevel.pdf", "ccitt.pdf", "images.pdf"]);
    for s in [
        "/Width 60 /Height 60 /BitsPerComponent 1 /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 60 /Rows 60 >>",
        "/Width 60 /Height 60 /BitsPerComponent 1 /Filter /CCITTFaxDecode /DecodeParms << /K 4 /Columns 60 >>",
        "/Width 60 /Height 60 /BitsPerComponent 8 /Filter [/AHx /A85]",
        "/Width 60 /Height 60 /BitsPerComponent 8 /Filter /FlateDecode /DecodeParms << /Predictor 15 /Columns 60 >>",
        "/Width 9999999999 /Height 9999999999 /Length 5 0 R",
    ] {
        let data = "ab".repeat(2000);
        seeds.push(
            format!("%PDF-1.4\n1 0 obj << /Subtype /Image {s} >> stream\n{data}\nendstream").into(),
        );
    }
    fuzz("pdf pictures", seeds, read_pdf);
}

fn read_ole(b: &[u8]) {
    let Ok(o) = ole::Ole::open(b) else { return };
    let Ok(streams) = o.streams() else { return };
    let mut left = 32usize << 20;
    for f in streams.iter().take(100) {
        let mut data = Vec::new();
        let _ = o.read(f, &mut |p| {
            data.extend(p);
            left = left.saturating_sub(p.len());
            left > 0
        });
        ole::package(&data);
        ole::strings(&data);
        ole::Hwp::new(&data);
    }
}

#[test]
fn ole_files() {
    let mut package =
        b"\x20\0\0\0\x02\0a.txt\0a.txt\0\0\0\x03\0\x02\0\0\0a\0\x05\0\0\0hello".to_vec();
    package.extend([0; 9]);
    let mut seeds = files(&[".doc", ".xls", ".ppt", ".hwp", ".bin"]);
    seeds.push(ole_file(
        &[("\x01Ole10Native", Some(&package[..]))],
        &|_| {},
    ));
    seeds.push(ole_file(&[("A", None), ("A/B", Some(&[7; 5000]))], &|_| {}));
    fuzz("ole", seeds, read_ole);
}

#[test]
fn hwp_records() {
    let mut para = 0x43u32.to_le_bytes().to_vec();
    para[3] = 6 << 4;
    para.extend("가나다".encode_utf16().flat_map(u16::to_le_bytes));
    let long = [&[0x43, 0, 0xf0, 0xff][..], &[0xff; 4], b"\x02abcdefgh"].concat();
    fuzz("hwp records", vec![para, long], |b| {
        assert!(ole::hwp_text(b).0.len() <= 3 * b.len() + 8);
    });
}

#[test]
fn xls_records() {
    use super::xls::{self, tests as x};
    let sheet = [
        x::start(),
        x::strings(&[
            "성명",
            "주민등록번호: 900101-1234567 그리고 아주 긴 설명이 이어집니다",
        ]),
        x::start(),
        x::shared(0, 0, 0),
        x::shared(0, 1, 1),
        x::number(1, 1, 9001011234567.0),
        x::cell(0x00BD, 2, 0, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 1, 0]),
        x::cell(0x0006, 3, 0, &[0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0]),
        x::record(0x0207, b"\x03\0\0abc"),
    ]
    .concat();
    let mut seeds = vec![sheet];
    for b in files(&[".xls"]) {
        let Ok(o) = ole::Ole::open(&b) else { continue };
        for f in o.streams().unwrap_or_default() {
            let mut out = Vec::new();
            let mut add = |b: &[u8]| {
                out.extend(b);
                true
            };
            if xls::is_workbook(&f.key) && o.read(&f, &mut add).is_ok() {
                seeds.push(out);
            }
        }
    }
    fuzz("xls records", seeds, |b| {
        let (mut len, mut added) = (0, 0);
        let (mut emit, mut expand) = (
            |t: &str| {
                len += t.len();
                true
            },
            |n| {
                added += n;
                true
            },
        );
        xls::is_encrypted(b);
        xls::read(
            b,
            &mut xls::Out {
                emit: &mut emit,
                expand: &mut expand,
            },
        );
        assert!(len <= added + 5 * b.len(), "{len} {added} {}", b.len());
    });
}

/// Counts the text, and bounds it.
#[derive(Default)]
struct Count(usize, i32);

impl TextSink for Count {
    fn begin(&mut self, _: &str) {
        self.1 += 1;
    }
    fn text(&mut self, t: &str) {
        self.0 += t.len();
    }
    fn end(&mut self) {
        self.1 -= 1;
    }
}

/// Extracts files of one name.
struct Extract {
    tools: Tools,
    lim: Limits,
}

impl Extract {
    fn new() -> Extract {
        Extract {
            // (External programs are not what is tested.)
            tools: Tools::new(&Options {
                sevenzip_command: "none".into(),
                ..Default::default()
            }),
            lim: Limits {
                max_inflate: 8 << 20,
                max_inflate_total: 16 << 20,
                max_entries: 200,
                ..Default::default()
            },
        }
    }

    fn read(&self, name: &str, b: &[u8]) {
        let cx = Context {
            tools: &self.tools,
            lim: &self.lim,
            deadline: &Deadline::after(Duration::from_secs(3) * SLOW),
            mem: &MemBudget::new(1 << 30).lease(""),
        };
        let mut sink = Count::default();
        let mut budget = 16 << 20;
        let (x, images) = inspect(&cx, "x", name, b, &mut budget, &mut sink);
        assert_eq!(sink.1, 0, "documents left open");
        assert!(sink.0 <= 256 << 20, "{} bytes of text", sink.0);
        assert!(images.len() <= 400);
        assert!(
            !x.incomplete.iter().any(|p| p.contains("비정상 종료")),
            "{x:?}"
        );
    }
}

#[test]
fn zip_files() {
    let x = Extract::new();
    let seeds = files(&[".zip", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".hwpx"]);
    fuzz("zip", seeds, |b| x.read("a.zip", b));
}

#[test]
fn office_xml() {
    let x = Extract::new();
    let seeds: &[&str] = &[
        r#"<sheetData><row r="1"><c r="C1" t="s"><v>0</v></c><c><f>A1</f><v>1</v></c></row></sheetData>"#,
        "<w:p><w:t>가<![CDATA[x]]>&amp;</w:t><!-- y --><w:br/>",
        r#"<?xml version="1.0" encoding="euc-kr"?><a>"#,
        "<!DOCTYPE a [<!ENTITY b 'c'>]><a>&b;",
        "<w:tbl><w:tr><w:tc><w:p>1</w:p></w:tc></w:tr></w:tbl>",
    ];
    let seeds = seeds.iter().map(|s| s.as_bytes().to_vec()).collect();
    let types = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;
    fuzz("office xml", seeds, |b| {
        let half = b.len() / 2;
        x.read(
            "a.xlsx",
            &super::extract::tests::build_zip(&[
                ("[Content_Types].xml", types.as_bytes()),
                ("xl/worksheets/sheet1.xml", b),
                (
                    "xl/sharedStrings.xml",
                    &[b"<sst><si><t>a</t></si><si/></sst>", &b[half..]].concat(),
                ),
            ]),
        );
    });
}

#[test]
fn tar_files() {
    let x = Extract::new();
    let mut seeds = files(&[".tar"]);
    seeds.retain(|b| b.len() < 30_000);
    fuzz("tar", seeds, |b| {
        let mut t = untar::Tar::new(b);
        for _ in 0..1000 {
            match t.next() {
                Ok(Some(f)) => {
                    if let untar::TarData::Read(r) = f.data {
                        let mut out = Vec::new();
                        let _ = std::io::Read::read_to_end(
                            &mut std::io::Read::take(r, 1 << 20),
                            &mut out,
                        );
                    }
                }
                _ => break,
            }
        }
        x.read("a.tar", b);
    });
}

#[test]
fn compressed_files() {
    let x = Extract::new();
    let mut seeds = files(&[".gz", ".bz2"]);
    seeds.push(b"BZh91AY&SY\0".to_vec());
    fuzz("compressed", seeds, |b| {
        x.read("a.gz", b);
        for r in [
            &mut super::inflate::Inflate::new(b) as &mut dyn std::io::Read,
            &mut super::bunzip::Bunzip::new(b),
        ] {
            let mut out = Vec::new();
            let _ = std::io::Read::read_to_end(&mut std::io::Read::take(r, 4 << 20), &mut out);
        }
    });
}

#[test]
fn sevenzip_listings() {
    let seeds: &[&str] = &[
        "--\nPath = a.7z\nType = 7z\n\n----------\nPath = a\nSize = 1\nFolder = -\nAttributes = A\n\n",
        "Type = xz\n\n----------\nSize = 777\n\n",
    ];
    let seeds = seeds.iter().map(|s| s.as_bytes().to_vec()).collect();
    fuzz("7-Zip listings", seeds, |b| {
        if let Some(l) = sevenzip::parse_listing(&String::from_utf8_lossy(b)) {
            assert!(l.files <= l.entries, "{l:?}");
        }
    });
}

#[test]
fn html_and_mail() {
    let x = Extract::new();
    let mut html = files(&[".html", ".htm"]);
    html.push(b"<table><tr><td>a<td>900101-1234567</table><!-- x --><script>y</script><a title='z'>&#x31;".to_vec());
    html.push(b"<<a<!--<plaintext>".to_vec());
    fuzz("html", html, |b| x.read("a.html", b));
    let mut mail = files(&[".eml"]);
    mail.push(b"From: a@b\r\nContent-Type: multipart/mixed; boundary=q\r\n\r\n--q\r\nContent-Type: message/rfc822\r\n\r\nSubject: x\r\n\r\nbegin 644 a.txt\r\n#86)C\r\n`\r\nend\r\n--q--\r\n".to_vec());
    fuzz("mail", mail, |b| x.read("a.eml", b));
}

#[test]
fn pictures() {
    let mut seeds = files(&[
        ".png", ".jpg", ".gif", ".bmp", ".tiff", ".tif", ".webp", ".heic", ".avif",
    ]);
    seeds.push(
        b"GIF89a\x02\0\x02\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x02\0\x02\0\0\x02\x03D\x02\x05\0;"
            .to_vec(),
    );
    fuzz("pictures", seeds, |b| {
        if picture::is_picture(b) {
            for i in 0..picture::pages(b).sizes.len().min(4) {
                let out = picture::prepare(b, i, 4_000_000);
                assert!(out.map_or(true, |o| !o.is_empty()));
            }
        }
        picture::upright(b.to_vec());
        picture::is_heif(b);
    });
}

/// No sample of a finding shows the value.
#[test]
fn scanned_text() {
    let s = Scanner::new(Options {
        combine_pii: true,
        ..Default::default()
    })
    .unwrap();
    let seeds = [
        "900101-1234567 주민번호 900101 1234568",
        "카드 4111 1111 1111 1111, 카드번호\t이름\n4111111111111111\t홍길동\n",
        "AKIAIOSFODNN7EXAMPLE",
        "여권 M12345678 계좌 국민 123-45-678901 예금주 홍길동",
        "password=hunter2 api_key: sk-abcdefghijklmnop",
        "\u{FDD0}\u{1F}주문번호\u{1F}금액\u{1F}\n\u{1E}900101\u{1E}1234568",
        "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----",
    ];
    let seeds = seeds.iter().map(|s| s.as_bytes().to_vec()).collect();
    fuzz("text", seeds, |b| {
        let text = String::from_utf8_lossy(b);
        for f in s.scan_text("t", &text) {
            for v in &f.samples {
                let digits = v.bytes().filter(u8::is_ascii_digit).count();
                let shown = !v.contains('*') && v.len() >= 12 && digits * 2 >= v.len();
                assert!(
                    !shown || f.detector == "pii_combination",
                    "{} {v:?}",
                    f.detector
                );
            }
        }
    });
}
