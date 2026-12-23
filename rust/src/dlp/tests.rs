//! Scans of mail with files that need a parser child or an external program:
//! what they find, and what happens when those fail.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::child::{self, ChildError, Kind, Request};
use super::extract::tests::build_zip;
use super::extract::Deadline;
use super::fixtures::mail;
use super::fuzz::pdf_page;
use super::memory::MemBudget;
use super::process::find_program;
use super::{picture, OcrOptions, Options, ParserLimits, Report, Scanner};

fn file(name: &str) -> Vec<u8> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/dlp/files/");
    std::fs::read(format!("{dir}{name}")).unwrap()
}

fn scan(opts: Options, name: &str, data: &[u8]) -> Report {
    Scanner::new(opts).unwrap().scan_message(&mail(name, data))
}

fn rrn_at(rep: &Report) -> Vec<&str> {
    let rrn = rep.findings.iter().filter(|f| f.detector == "kr_rrn");
    rrn.map(|f| f.location.as_str()).collect()
}

fn page(text: &str) -> Vec<u8> {
    let font = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
    let content = format!("BT /F1 12 Tf 72 700 Td ({text}) Tj ET");
    pdf_page(content.as_bytes(), font, b"")
}

/// A program for one test, below a directory that goes away.
struct Script(PathBuf);

impl Script {
    fn new(body: &str) -> Script {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("secmail-tool-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Script(dir);
        std::fs::write(s.path(), format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(s.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        s
    }

    fn path(&self) -> PathBuf {
        self.0.join("tool")
    }

    fn command(&self) -> String {
        self.path().to_str().unwrap().into()
    }

    fn marker(&self) -> PathBuf {
        self.0.join("marker")
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn gray(w: usize, h: usize, shade: u8) -> Vec<u8> {
    picture::encode(&vec![shade; w * h], w, h, png::ColorType::Grayscale).unwrap()
}

fn with_ocr(command: String) -> Options {
    let mut o = Options::default();
    o.ocr = OcrOptions {
        enabled: true,
        command,
        ..Default::default()
    };
    o.ocr.convert.heif_command = "none".into();
    o
}

// ---- parser children ----

#[test]
fn whatever_ends_a_child_leaves_the_file_uninspected() {
    let slots = |n, memory_mb, ms| ParserLimits {
        processes: n,
        memory_mb,
        timeout: Duration::from_millis(ms),
    };
    // Many operands: more memory than allowed, or more time.
    let long = pdf_page("1 ".repeat(8 << 20).as_bytes(), "<< >>", b"");
    let good = mail("a.pdf", &page("900101-1234567"));
    for (what, want, lim, scan) in [
        ("memory", "메모리 한도", slots(1, 64, 60_000), 0),
        ("time", "시간 한도", slots(1, 0, 30), 0),
        ("the scan", "검사 시간 한도", slots(1, 0, 60_000), 40),
    ] {
        let mut o = Options {
            parsers: lim,
            ..Default::default()
        };
        if scan > 0 {
            o.scan_timeout = Duration::from_millis(scan);
        }
        let s = Scanner::new(o).unwrap();
        let start = Instant::now();
        let rep = s.scan_message(&mail("a.pdf", &long));
        assert!(start.elapsed() < Duration::from_secs(30), "{what}");
        let why = rep.uninspectable.join("\n");
        assert!(
            !rep.incomplete.is_empty() && why.contains(want),
            "{what}: {why}"
        );
        if what == "memory" {
            let rep = s.scan_message(&good);
            assert_eq!(rrn_at(&rep), ["첨부 a.pdf"], "the next file: {rep:?}");
            assert!(rep.incomplete.is_empty());
        }
    }
}

#[test]
fn children_are_replaced_and_bounded() {
    let pool = child::Pool::new(ParserLimits::default().or_default(8 << 30));
    let req = Request {
        kind: Kind::Picture,
        max_pixels: 1 << 20,
        ..Default::default()
    };
    let dl = Deadline::after(Duration::from_secs(60));
    let small = gray(60, 30, 200);
    let mut ok = |_, _| Ok(());
    // More output than allowed.
    let e = pool.call(&req, &gray(400, 300, 200), 10, &dl, &mut ok);
    assert_eq!(
        e.unwrap_err(),
        ChildError::Failed("분석 프로세스 출력 한도 초과")
    );
    // Nobody takes what it sends.
    let e = pool.call(&req, &small, 1 << 20, &dl, &mut |_, _| {
        Err(ChildError::Stopped)
    });
    assert_eq!(e.unwrap_err(), ChildError::Stopped);
    assert!(pool.idle_pids().is_empty());
    pool.call(&req, &small, 1 << 20, &dl, &mut ok).unwrap();
    // Killed while it was idle.
    let pid = pool.idle_pids()[0];
    let pid = rustix::process::Pid::from_raw(pid as i32).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
    pool.call(&req, &small, 1 << 20, &dl, &mut ok).unwrap();
    // Idle ones go away, and none is left as a zombie.
    std::thread::sleep(Duration::from_secs(7));
    assert!(pool.idle_pids().is_empty());
    let pid = pid.as_raw_nonzero();
    assert!(!Path::new(&format!("/proc/{pid}")).exists());

    let s = Scanner::new(Options {
        parsers: ParserLimits {
            processes: 2,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let pdf = page("900101-1234567");
    let names: Vec<String> = (0..12).map(|i| format!("{i}.pdf")).collect();
    let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &pdf[..])).collect();
    let msg = mail("a.zip", &build_zip(&entries));
    std::thread::scope(|t| {
        for _ in 0..5 {
            t.spawn(|| {
                let rep = s.scan_message(&msg);
                assert_eq!(rrn_at(&rep).len(), 12, "{rep:?}");
                assert!(rep.uninspectable.is_empty());
                assert!(s.tools().parsers.idle_pids().len() <= 2);
            });
        }
    });
    assert_eq!(s.tools().parsers.slots().free(), 2);
}

#[test]
fn hostile_pictures() {
    let pool = child::Pool::new(ParserLimits::default().or_default(8 << 30));
    let mem = MemBudget::new(1 << 30).lease("");
    let dl = Deadline::after(Duration::from_secs(120));
    let run = |b: &[u8]| child::prepare(&pool, b, 60_000_000, &mem, &dl);
    let sized = |w: u32, h: u32| {
        let mut b = gray(60, 30, 9);
        b[16..20].copy_from_slice(&w.to_be_bytes());
        b[20..24].copy_from_slice(&h.to_be_bytes());
        b
    };
    let mut bmp =
        b"BM\0\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0\x60\xea\0\0\xe0\x03\0\0\x01\0\x18\0".to_vec();
    bmp.extend([0; 100]);
    let tiff = b"II*\0\x08\0\0\0\x02\0\0\x01\x04\0\xff\xff\xff\x3f\x08\0\0\0\x01\x01\x04\0\xff\xff\xff\x3f\x08\0\0\0";
    for (what, b) in [
        ("60 million pixels, no data", &sized(7700, 7700)[..]),
        ("too many pixels", &sized((1 << 31) - 1, 3)),
        ("a bitmap of nothing", &bmp),
        ("a TIFF of counts", tiff),
    ] {
        let start = Instant::now();
        assert!(run(b).is_err(), "{what}");
        assert!(start.elapsed() < Duration::from_secs(30), "{what}");
    }
    assert!(!run(&gray(3000, 2000, 128)).unwrap().is_empty());
}

#[test]
fn waiting_ends_with_the_scan() {
    let mut o = with_ocr("true".into());
    o.parsers.processes = 1;
    o.ocr.max_processes = 1;
    o.scan_timeout = Duration::from_millis(80);
    let s = Scanner::new(o).unwrap();
    let t = s.tools();
    let long = Deadline::default();
    let _parser = t.parsers.slots().take(&long);
    let rep = s.scan_message(&mail("a.pdf", &page("900101-1234567")));
    assert!(
        !rep.incomplete.is_empty() && rrn_at(&rep).is_empty(),
        "{rep:?}"
    );
    let rep = s.scan_message(&mail("a.png", &gray(300, 200, 9)));
    assert!(
        rep.uninspectable.join(" ").contains("OCR 시간 한도 초과"),
        "{rep:?}"
    );
}

// ---- 7-Zip ----

fn seven_zip(listing: &str, exit: i32, unpack: &str) -> Script {
    let s = Script::new("");
    let list = s.0.join("listing");
    std::fs::write(&list, listing).unwrap();
    let body = format!(
        "#!/bin/sh\nif [ \"$1\" = l ]; then cat {}; exit {exit}; fi\n\
         for a in \"$@\"; do case \"$a\" in -o*) out=\"${{a#-o}}\";; esac; done\n\
         mkdir -p \"$out\"\n{unpack}\ntouch {}\n",
        list.display(),
        s.marker().display()
    );
    std::fs::write(s.path(), body).unwrap();
    s
}

fn scan_with(s: &Script, max_entries: usize) -> Report {
    let mut o = Options {
        sevenzip_command: s.command(),
        ..Default::default()
    };
    o.limits.max_entries = max_entries;
    scan(o, "a.7z", &file("rrn.7z"))
}

const RRN: &str = "printf '사원 주민번호 900101-1234567' > \"$out/z.txt\"";
const ENTRY: &str = "----------\nPath = a.txt\nSize = 10\n\n";

#[test]
fn archives_with_a_doubtful_listing_are_not_unpacked() {
    let many = "Path = a\nSize = 1\n\n".repeat((8 << 20) / 18 + 10);
    for (what, listing, exit) in [
        ("exit code", ENTRY, 2),
        (
            "ambiguous",
            "----------\nPath = a.txt\nSize = 1\nSize = 2\n\n",
            0,
        ),
        ("too long", &format!("----------\n{many}"), 0),
        ("no entries", "garbage\n", 0),
        (
            "a bomb",
            "----------\nPath = big\nSize = 99999999999\nFolder = -\n",
            0,
        ),
    ] {
        let s = seven_zip(listing, exit, RRN);
        let rep = scan_with(&s, 10_000);
        assert!(!s.marker().exists(), "{what}: unpacked");
        assert!(
            rrn_at(&rep).is_empty() && !rep.uninspectable.is_empty(),
            "{what}: {rep:?}"
        );
        assert_eq!(
            rep.incomplete.is_empty(),
            what != "a bomb",
            "{what}: {rep:?}"
        );
    }
}

#[test]
fn what_an_archive_holds_is_measured_again() {
    let rep = scan_with(&seven_zip(ENTRY, 0, RRN), 10_000);
    assert_eq!(rrn_at(&rep), ["첨부 a.7z > z.txt"], "{rep:?}");
    for (what, unpack, why) in [
        (
            "files",
            "i=0; while [ $i -lt 31 ]; do echo x > \"$out/f$i\"; i=$((i+1)); done",
            "파일 수",
        ),
        (
            "directories",
            "i=0; while [ $i -lt 61 ]; do mkdir \"$out/d$i\"; i=$((i+1)); done",
            "파일 수",
        ),
        (
            "bytes",
            "truncate -s 150M \"$out/big1.bin\" \"$out/big2.bin\"",
            "압축 해제 한도 초과",
        ),
    ] {
        let rep = scan_with(&seven_zip(ENTRY, 0, &format!("{unpack}\n{RRN}")), 30);
        assert!(rrn_at(&rep).is_empty(), "{what}: {rep:?}");
        assert!(!rep.incomplete.is_empty(), "{what}: {rep:?}");
        assert!(rep.uninspectable.join(" ").contains(why), "{what}: {rep:?}");
    }
    // No link out of the directory is followed.
    let link = "ln -s /etc/passwd \"$out/l\"; ln -s / \"$out/d\"";
    let rep = scan_with(&seven_zip(ENTRY, 0, link), 30);
    assert!(
        rep.findings.is_empty() && rep.uninspectable.is_empty(),
        "{rep:?}"
    );
}

fn nested_7z(levels: usize) -> Option<Vec<u8>> {
    let program = find_program("7z")?;
    let dir = Script::new("");
    let mut name = "a.txt".to_string();
    std::fs::write(dir.0.join(&name), "주민번호 900101-1234567").unwrap();
    for i in 0..levels {
        let next = format!("{i}.7z");
        let out = std::process::Command::new(&program)
            .args(["a", "-bd", "-y", &next, &name])
            .current_dir(&dir.0)
            .output()
            .unwrap();
        assert!(out.status.success());
        name = next;
    }
    Some(std::fs::read(dir.0.join(name)).unwrap())
}

/// The files of an archive may need the program again.
#[test]
fn nested_archives_do_not_wait_for_themselves() {
    let Some(two) = nested_7z(2) else { return };
    let mut o = Options::default();
    o.ocr.max_processes = 1;
    let s = Scanner::new(o).unwrap();
    let msg = mail("a.7z", &two);
    std::thread::scope(|t| {
        for _ in 0..6 {
            t.spawn(|| {
                let rep = s.scan_message(&msg);
                assert_eq!(rrn_at(&rep).len(), 1, "{rep:?}");
                assert!(rep.incomplete.is_empty(), "{rep:?}");
            });
        }
    });
    let rep = scan(Options::default(), "a.7z", &nested_7z(5).unwrap());
    assert!(
        rrn_at(&rep).len() == 1 && rep.incomplete.is_empty(),
        "{rep:?}"
    );
    let rep = scan(Options::default(), "a.7z", &nested_7z(6).unwrap());
    assert!(
        rrn_at(&rep).is_empty() && !rep.incomplete.is_empty(),
        "{rep:?}"
    );
}

#[test]
fn archives_without_7zip_are_reported() {
    let o = || Options {
        sevenzip_command: "none".into(),
        ..Default::default()
    };
    for f in ["rrn.7z", "rrn.txt.xz", "rrn.tar.xz"] {
        let rep = scan(o(), f, &file(f));
        assert!(
            rep.uninspectable.join(" ").contains("7-Zip) 없음"),
            "{f}: {rep:?}"
        );
    }
    let rep = scan(o(), "rrn.tar.gz", &file("rrn.tar.gz"));
    assert_eq!(rrn_at(&rep).len(), 1, "{rep:?}");
}

// ---- limits ----

#[test]
fn nesting_of_any_kind_is_limited() {
    let csv = "이름,주민번호\n김철수,900101-1234567\n".as_bytes();
    let nested = |levels: usize| {
        let mut data = build_zip(&[("list.csv", csv)]);
        for i in 1..levels {
            data = build_zip(&[(&format!("{i}.zip"), &data)]);
        }
        data
    };
    let gz = |b: &[u8]| {
        use std::io::Write;
        let mut w = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        w.write_all(b).unwrap();
        w.finish().unwrap()
    };
    for (what, name, data, found) in [
        ("five", "a.zip", nested(5), true),
        ("six", "a.zip", nested(6), false),
        ("gzip and four", "a.zip.gz", gz(&nested(4)), true),
        ("gzip and five", "a.zip.gz", gz(&nested(5)), false),
    ] {
        let rep = scan(Options::default(), name, &data);
        assert_eq!(rrn_at(&rep).len(), usize::from(found), "{what}: {rep:?}");
        assert_eq!(rep.incomplete.is_empty(), found, "{what}: {rep:?}");
        if !found {
            assert!(rep.uninspectable.join(" ").contains("중첩 한도"), "{rep:?}");
        }
    }
}

// ---- text recognition ----

#[test]
fn recognized_text_is_scanned_once_for_each_picture() {
    let s = Script::new("");
    let count = s.0.join("count");
    let body = format!(
        "#!/bin/sh\ncat >/dev/null; echo \"$@\" >> {}; echo '주민번호 900101 - l234567'\n",
        count.display()
    );
    std::fs::write(s.path(), body).unwrap();
    let (same, other) = (gray(400, 200, 250), gray(300, 100, 1));
    let z = build_zip(&[
        ("a.png", &same),
        ("copy.png", &same),
        ("icon.png", &gray(16, 16, 10)),
        ("b.png", &other),
    ]);
    let rep = scan(with_ocr(s.command()), "p.zip", &z);
    assert_eq!(
        rrn_at(&rep),
        ["첨부 p.zip > a.png (OCR)", "첨부 p.zip > b.png (OCR)"]
    );
    let calls = std::fs::read_to_string(&count).unwrap();
    assert_eq!(calls, "stdin stdout -l kor+eng --psm 4\n".repeat(2));
    assert!(rep.uninspectable.is_empty(), "{rep:?}");

    // Fewer pictures than there are, and no time for one.
    let slow = Script::new("sleep 5");
    let mut o = with_ocr(slow.command());
    o.ocr.max_images = 1;
    o.ocr.timeout = Duration::from_secs(1);
    let start = Instant::now();
    let rep = scan(o, "p.zip", &z);
    let why = rep.uninspectable.join("\n");
    assert!(
        why.contains("이미지 2개 중 1개만 OCR 검사 (한도 초과)"),
        "{why}"
    );
    assert!(why.contains("a.png: OCR 시간 한도 초과"), "{why}");
    assert!(rep.incomplete.is_empty() && start.elapsed() < Duration::from_secs(5));

    let rep = scan(with_ocr("false".into()), "a.png", &same);
    assert_eq!(rep.uninspectable, ["첨부 a.png: OCR 실패"]);
    // A child that took too much time with a picture.
    let mut o = with_ocr("true".into());
    o.parsers.timeout = Duration::from_millis(1);
    let rep = scan(o, "a.png", &gray(3000, 2500, 200));
    assert!(!rep.incomplete.is_empty(), "{rep:?}");
    assert!(rep.uninspectable[0].contains("엄격한 조치 적용"), "{rep:?}");

    // Without it, only pictures that may hold text are reported.
    let rep = scan(Options::default(), "p.zip", &z);
    assert_eq!(rep.uninspectable.len(), 3, "{rep:?}");
    assert!(rep.uninspectable[0].contains("이미지 (OCR 비활성화로 검사 불가)"));
}

#[test]
fn photos_are_converted() {
    let heic = file("rrn.heic");
    let rep = scan(with_ocr("true".into()), "a.heic", &heic);
    assert_eq!(
        rep.uninspectable,
        ["첨부 a.heic: HEIC/AVIF 이미지 (변환 도구 없음, 검사 불가)"]
    );
    let read = Script::new("cat >/dev/null; echo '주민번호 900101-1234567'");
    let picture = Script::new("");
    std::fs::write(picture.marker(), gray(300, 200, 7)).unwrap();
    std::fs::write(picture.0.join("two"), gray(300, 201, 7)).unwrap();
    let body = format!(
        "#!/bin/sh\n[ -s \"$1\" ] || exit 1\ncp {} \"${{2%.png}}-1.png\"\ncp {} \"${{2%.png}}-2.png\"\n",
        picture.marker().display(),
        picture.0.join("two").display()
    );
    std::fs::write(picture.path(), body).unwrap();
    let mut o = with_ocr(read.command());
    o.ocr.convert.heif_command = picture.command();
    let rep = scan(o, "a.heic", &heic);
    assert_eq!(
        rrn_at(&rep),
        ["첨부 a.heic #1 (OCR)", "첨부 a.heic #2 (OCR)"],
        "{rep:?}"
    );
    let mut o = with_ocr(read.command());
    o.ocr.convert.heif_command = "false".into();
    let rep = scan(o, "a.heic", &heic);
    assert_eq!(rep.uninspectable, ["첨부 a.heic: HEIC/AVIF 변환 실패"]);
}

/// With the programs of the machine, if they are installed.
#[test]
fn scans_are_read_with_tesseract_and_poppler() {
    let ocr = with_ocr(String::new());
    if ocr.ocr.check().is_err() || find_program("pdftoppm").is_none() {
        return;
    }
    for (f, want) in [
        ("rrn-ccitt.pdf", "첨부 rrn-ccitt.pdf > 이미지 1 (OCR)"),
        ("rrn-bilevel.pdf", "첨부 rrn-bilevel.pdf > 이미지 1 (OCR)"),
        ("rrn-jpx.pdf", "첨부 rrn-jpx.pdf > 페이지 1 (OCR)"),
    ] {
        let rep = scan(with_ocr(String::new()), f, &file(f));
        assert_eq!(rrn_at(&rep), [want], "{rep:?}");
        assert!(rep.uninspectable.is_empty(), "{rep:?}");
    }
    let mut o = with_ocr(String::new());
    o.ocr.convert.pdf_render_command = "none".into();
    let rep = scan(o, "a.pdf", &file("rrn-jpx.pdf"));
    assert!(rep.uninspectable.join(" ").contains("JPEG2000"), "{rep:?}");
}

#[test]
fn pdfs_with_passwords() {
    if find_program("pdftoppm").is_none() {
        return;
    }
    let rep = scan(Options::default(), "o.pdf", &file("rrn-owner-pw.pdf"));
    assert!(
        !rrn_at(&rep).is_empty() && rep.encrypted.is_empty(),
        "{rep:?}"
    );
    let rep = scan(Options::default(), "u.pdf", &file("rrn-user-pw.pdf"));
    assert!(rrn_at(&rep).is_empty(), "{rep:?}");
    assert_eq!(rep.encrypted, ["첨부 u.pdf: 암호가 설정된 PDF"], "{rep:?}");
}

/// The programs and parsers say how long they took, under Go's labels, and
/// leave nothing in the temporary directory.
#[test]
fn tools_are_timed() {
    let m = crate::metrics::Metrics::new();
    let read = Script::new("cat >/dev/null; echo x");
    let mut o = with_ocr(read.command());
    o.timer = Some(m.external_tool_seconds.clone());
    let s = Scanner::new(o).unwrap();
    for f in ["rrn.7z", "rrn-jpx.pdf", "rrn-ccitt.pdf"] {
        s.scan_message(&mail(f, &file(f)));
    }
    s.scan_message(&mail(
        "a.doc",
        &super::ole::tests::ole_file(&[("a", Some(b"abc"))], &|_| {}),
    ));
    let text = m.render();
    let mut want = vec!["ocr", "parser_pdf", "parser_ole", "parser_image"];
    want.extend(find_program("7z").map(|_| "archive"));
    want.extend(find_program("pdftoppm").map(|_| "pdf"));
    for tool in want {
        let line = format!("secmail_external_tool_seconds_count{{tool=\"{tool}\"}}");
        assert!(text.contains(&line), "{tool}: {text}");
    }
}
