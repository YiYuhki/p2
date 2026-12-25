//! PDFs made for one case each.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use super::object::Doc;
use super::{read, Meter, Output, LOOP};

/// Without optimizations, everything takes many times longer.
const SLOW: u32 = if cfg!(debug_assertions) { 15 } else { 1 };

/// What was read of a file.
#[derive(Default)]
struct Out {
    text: String,
    joined: String,
    images: Vec<Vec<u8>>,
    files: Vec<(String, Vec<u8>)>,
    render: Vec<(String, bool)>,
    problems: Vec<String>,
    limits: Vec<String>,
}

impl Output for Out {
    fn text(&mut self, joined: bool, text: &str) {
        [&mut self.text, &mut self.joined][usize::from(joined)].push_str(text);
    }
    fn image(&mut self, _: usize, data: &[u8]) {
        self.images.push(data.to_vec());
    }
    fn file(&mut self, name: &str, data: &[u8]) {
        self.files.push((name.into(), data.to_vec()));
    }
    fn render(&mut self, why: &str, need_text: bool) {
        self.render.push((why.into(), need_text));
    }
}

fn read_all(b: &[u8]) -> Out {
    let mut m = Meter {
        budget: 200 << 20,
        start: 200 << 20,
        size: b.len() as i64,
        image_budget: 64 << 20,
        max_decoded: 200,
        ocr: true,
        ..Default::default()
    };
    let mut out = Out::default();
    let start = Instant::now();
    read(b, &mut m, &mut out);
    assert!(start.elapsed() < Duration::from_secs(4) * SLOW);
    (out.problems, out.limits) = (m.problems, m.limits);
    out
}

fn stream(dict: &str, data: &[u8]) -> Vec<u8> {
    let head = format!("<< {dict} /Length {} >>\nstream\n", data.len());
    [head.as_bytes(), data, b"\nendstream"].concat()
}

/// The objects 1, 2, ... (the first is the root) as a file.
pub(in crate::dlp) fn file(objects: &[Vec<u8>], trailer: &str) -> Vec<u8> {
    let mut b = b"%PDF-1.4\n".to_vec();
    let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for (i, o) in objects.iter().enumerate() {
        xref += &format!("{:010} 00000 n \n", b.len());
        b.extend(format!("{} 0 obj\n", i + 1).bytes());
        b.extend(o);
        b.extend(b"\nendobj\n");
    }
    let (at, n) = (b.len(), objects.len() + 1);
    let end = format!("trailer\n<< /Size {n} /Root 1 0 R {trailer} >>\nstartxref\n{at}\n%%EOF\n");
    b.extend((xref + &end).bytes());
    b
}

const HELVETICA: &str = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";

// ---- the read allowance ----

/// A stream for every word, as PyMuPDF writes text it inserts.
#[test]
fn many_small_objects_are_no_loop() {
    let (pages, words) = (100, 300);
    let mut o = vec![b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(), Vec::new()];
    o.push(HELVETICA.into());
    let mut kids = String::new();
    for p in 0..pages {
        let first = o.len() + 2;
        kids += &format!("{} 0 R ", first - 1);
        let list: String = (first..first + words)
            .map(|i| format!("{i} 0 R "))
            .collect();
        o.push(
            format!("<< /Type /Page /Parent 2 0 R /Contents [{list}] /Resources << /Font << /F 3 0 R >> >> >>")
                .into(),
        );
        for w in 0..words {
            let text = format!(
                "BT /F 9 Tf {} {} Td (w{p}.{w}) Tj ET",
                w % 9 * 60,
                800 - w / 9
            );
            o.push(stream("", text.as_bytes()));
        }
    }
    o[1] = format!("<< /Type /Pages /Count {pages} /Kids [{kids}] >>").into();
    let b = file(&o, "");
    let doc = Doc::open(&b).ok().unwrap();
    super::text::read(
        &doc,
        &mut Meter {
            budget: 1 << 30,
            ..Default::default()
        },
        &mut Out::default(),
    )
    .unwrap();
    // (It ran out with at least 4 KB for each read.)
    assert!(doc.used() < 0.5, "{}", doc.used());
    let out = read_all(&b);
    assert!(
        out.limits.is_empty() && out.render.is_empty(),
        "{:?}",
        out.limits
    );
    assert!(out.text.contains("w99.299"));
}

/// An object stream that holds these objects, numbered from `first` on.
fn object_stream(first: usize, objects: &[&str], dict: &str) -> Vec<u8> {
    let (mut head, mut body) = (String::new(), String::new());
    for (i, o) in objects.iter().enumerate() {
        head += &format!("{} {} ", first + i, body.len());
        body += &format!("{o} ");
    }
    let n = (objects.len(), head.len());
    let dict = format!("/Type /ObjStm /N {} /First {} {dict}", n.0, n.1);
    stream(&dict, (head + &body).as_bytes())
}

/// A file with a cross-reference stream: `within` says which objects lie in
/// which object stream. SELF in `more` is where that stream is.
fn file_with_streams(objects: &[Vec<u8>], within: &[(usize, u32)], more: &str) -> Vec<u8> {
    let mut b = b"%PDF-1.5\n".to_vec();
    let mut rows = vec![[0; 6]; 1000];
    for (i, o) in objects.iter().enumerate() {
        rows[i + 1] = [&[1][..], &(b.len() as u32).to_be_bytes(), &[0]]
            .concat()
            .try_into()
            .unwrap();
        b.extend(format!("{} 0 obj\n", i + 1).bytes());
        b.extend(o);
        b.extend(b"\nendobj\n");
    }
    for &(id, holder) in within {
        rows[id] = [&[2][..], &holder.to_be_bytes(), &[0]]
            .concat()
            .try_into()
            .unwrap();
    }
    let at = b.len();
    let more = more.replace("SELF", &at.to_string());
    let dict = format!("/Type /XRef /Size 1000 /W [1 4 1] /Root 1 0 R {more}");
    b.extend(b"999 0 obj\n");
    b.extend(stream(&dict, &rows.concat()));
    b.extend(format!("\nendobj\nstartxref\n{at}\n%%EOF\n").bytes());
    b
}

const ROOT: &str = "<< /Type /Catalog /Pages 10 0 R >>";
const PAGES: &str = "<< /Type /Pages /Kids [11 0 R] /Count 1 >>";
const PAGE: &str = "<< /Type /Page /Parent 10 0 R /Contents 3 0 R >>";

#[test]
fn objects_in_streams() {
    let shown = stream("", b"BT (shown) Tj ET");
    let within = [(10, 2), (11, 2)];
    let whole = object_stream(10, &[PAGES, PAGE], "");
    let b = file_with_streams(&[ROOT.into(), whole, shown.clone()], &within, "");
    assert_eq!(read_all(&b).text.trim(), "shown");
    // One in a stream that the named one extends.
    let one = object_stream(10, &[PAGES], "/Extends 4 0 R");
    let other = object_stream(11, &[PAGE], "");
    let b = file_with_streams(&[ROOT.into(), one, shown.clone(), other], &within, "");
    assert_eq!(read_all(&b).text.trim(), "shown");
    // One too large to be kept.
    let long = format!("({})", "x".repeat(5 << 20));
    let large = object_stream(10, &[PAGES, PAGE, &long], "");
    let b = file_with_streams(&[ROOT.into(), large, shown], &within, "");
    assert_eq!(read_all(&b).text.trim(), "shown");
}

/// Files whose structure has no end are given up, and soon.
#[test]
fn loops_end() {
    let (all, shown) = ([PAGES, PAGE], stream("", b"BT (shown) Tj ET"));
    let within = [(10, 2), (11, 2)];
    let streams = |first, dict: &str, more: &str| {
        let s = object_stream(first, &all, dict);
        file_with_streams(&[ROOT.into(), s, shown.clone()], &within, more)
    };
    let table = {
        let at = String::from_utf8(file(&[ROOT.into()], "")).unwrap();
        let at = at.find("xref\n0").unwrap();
        file(&[ROOT.into()], &format!("/Prev {at:07}"))
    };
    for (what, b) in [
        ("the previous table is this one", table),
        (
            "the previous stream is this one",
            streams(10, "", "/Prev SELF"),
        ),
        ("a stream extends itself", streams(20, "/Extends 2 0 R", "")),
        ("a stream is in itself", {
            let in_itself = [(2, 2), (10, 2)];
            file_with_streams(&[ROOT.into()], &in_itself, "")
        }),
    ] {
        let out = read_all(&b);
        assert_eq!(out.limits, [LOOP], "{what}: {:?}", out.render);
    }
}

// ---- what is in front of a file, and after it ----

fn shown(text: &str) -> Vec<Vec<u8>> {
    vec![
        ROOT.replace("10", "2").into(),
        PAGES.replace("11", "3").into(),
        PAGE.replace("10", "2")
            .replace("3 0 R >>", "4 0 R >>")
            .into(),
        stream("", format!("BT ({text}) Tj ET").as_bytes()),
    ]
}

/// `b` with the offsets of its cross-reference table counted from `n` bytes
/// in front of it.
fn shifted(b: &[u8], n: usize) -> Vec<u8> {
    let at = b.windows(6).rposition(|w| w == b"xref\n0").unwrap();
    let tail = std::str::from_utf8(&b[at..]).unwrap();
    let mut out = b[..at].to_vec();
    for l in tail.split_inclusive('\n') {
        let line = match l.strip_suffix(" 00000 n \n") {
            Some(o) => format!("{:010} 00000 n \n", o.parse::<usize>().unwrap() + n),
            None if l.trim() == at.to_string() => format!("{}\n", at + n),
            None => l.into(),
        };
        out.extend(line.bytes());
    }
    out
}

#[test]
fn files_start_and_end_where_readers_find_them() {
    let b = file(&shown("shown"), "");
    let is_read = |what: &str, b: &[u8]| {
        let out = read_all(b);
        // (Twice where the offsets are only off by some white space.)
        let words: HashSet<_> = out.text.split_whitespace().collect();
        assert_eq!(words, HashSet::from(["shown"]), "{what}: {:?}", out.render);
        assert!(out.render.is_empty() && out.problems.is_empty(), "{what}");
    };
    is_read("as it is", &b);
    for before in [
        "\u{feff}",
        "\n",
        "HTTP/1.1 200 OK\r\n\r\n",
        &"x".repeat(1024),
    ] {
        let whole = |b: &[u8]| [before.as_bytes(), b].concat();
        assert_eq!(super::start(&whole(&b)), Some(before.len()));
        is_read("counted from the header", &whole(&b));
        is_read(
            "counted from the first byte",
            &whole(&shifted(&b, before.len())),
        );
    }
    let far = [&[b'x'; 1025][..], &b].concat();
    assert_eq!(super::start(&far), None);
    assert_eq!(super::start(b"A PDF starts with %PDF-1.4\n"), None);
    for (what, b) in [
        (
            "version 2",
            String::from_utf8(b.clone())
                .unwrap()
                .replace("-1.4", "-2.0")
                .into(),
        ),
        ("lines after it", [&b[..], b"\n\0\0trailing\n"].concat()),
    ] {
        is_read(what, &b);
    }
}

/// Both readings of the offsets lead to a page: both are read.
#[test]
fn both_readings_of_offsets() {
    let before = "\n".repeat(500);
    // (The second table is where the first one's offset is without what is in
    // front.)
    let (one, two) = (file(&shown("one"), ""), file(&shown("two"), ""));
    let at = one.windows(6).rposition(|w| w == b"xref\n0").unwrap();
    let body = String::from_utf8(shifted(&two, 0)).unwrap();
    let from = 700;
    assert!(from > at);
    let mut b = one[..at].to_vec();
    b.resize(from, b'\n');
    // Counted from the header: a table at 1200 for `one`; counted from the
    // first byte the same offset is 500 bytes earlier, a table for `two`.
    let table = |b: &str| b[b.rfind("xref\n0").unwrap()..].to_string();
    let first = String::from_utf8(one.clone()).unwrap();
    let tables = |t: &str| t[..t.find("startxref").unwrap()].to_string();
    let inner = tables(&table(
        &String::from_utf8(shifted(body.as_bytes(), 500 + from)).unwrap(),
    ));
    b.extend(&two[..two.windows(6).rposition(|w| w == b"xref\n0").unwrap()]);
    let two_at = 500 + b.len();
    b.extend(inner.bytes());
    b.resize(two_at, b'\n');
    b.extend(tables(&table(&first)).bytes());
    b.extend(format!("startxref\n{two_at}\n%%EOF\n").bytes());
    let out = read_all(&[before.as_bytes(), &b].concat());
    assert_eq!(
        out.text.split_whitespace().collect::<Vec<_>>(),
        ["one", "two"]
    );
}

/// Objects that are named only by the stream of a hybrid file.
#[test]
fn hybrid_files() {
    let holder = object_stream(4, &["<< /Type /Page /Contents 5 0 R >>"], "");
    let mut o = shown("");
    o[1] = b"<< /Type /Pages /Kids [4 0 R] /Count 1 >>".to_vec();
    o[2] = holder;
    o[3] = b"null".to_vec();
    o.push(stream("", b"BT (shown) Tj ET"));
    let row = [2u8, 0, 0, 0, 3, 0];
    o.push(stream("/Type /XRef /Size 7 /Index [4 1] /W [1 4 1]", &row));
    let b = String::from_utf8(file(&o, "/XRefStm 00000")).unwrap();
    let at = b.find("6 0 obj").unwrap();
    let entry = format!("{:010} 00000 n", b.find("4 0 obj").unwrap());
    let b = b
        .replace("/XRefStm 00000", &format!("/XRefStm {at:05}"))
        .replace(&entry, "0000000000 65535 f");
    assert_eq!(read_all(b.as_bytes()).text.trim(), "shown");
}

// ---- encryption ----

fn sample(name: &str) -> Vec<u8> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/dlp/encrypted/");
    std::fs::read(format!("{dir}{name}.pdf")).unwrap()
}

/// Files that anybody may open: their text and their pictures.
#[test]
fn files_without_a_password_are_decrypted() {
    let plain = read_all(&sample("plain"));
    assert!(plain.text.contains("shown") && plain.images.len() == 1);
    for name in [
        "rc4-40",
        "rc4-128",
        "aes-128",
        "metadata",
        "aes-256-r5",
        "aes-256",
    ] {
        let out = read_all(&sample(name));
        assert!(out.render.is_empty(), "{name}: {:?}", out.render);
        assert_eq!(out.text, plain.text, "{name}");
        // (Padding may follow the end of the picture.)
        assert_eq!(out.images.len(), 1, "{name}");
        assert!(out.images[0].starts_with(&plain.images[0]), "{name}");
    }
    let out = read_all(&sample("password"));
    assert_eq!(out.render, [("암호가 설정된 PDF".to_string(), true)]);
    assert!(out.text.is_empty());
}

/// What is no JPEG file is not handed on as one: poppler renders the page.
#[test]
fn a_picture_that_is_none_is_rendered() {
    let mut o = shown("shown");
    let dict = "/Subtype /Image /Width 300 /Height 300 /Filter /DCTDecode";
    o.push(stream(dict, b"no picture"));
    let out = read_all(&file(&o, ""));
    assert!(out.images.is_empty() && out.render.len() == 1 && !out.render[0].1);
}

// ---- form fields and annotations ----

const NUMBER: &str = "900101-1234568";

/// A page that shows "shown", with these objects from 6 on: `annots` and
/// `root` are entries of the page and of the catalog.
fn noted(annots: &str, root: &str, more: &[Vec<u8>]) -> Vec<u8> {
    let mut o = shown("shown");
    let with = |o: &mut Vec<u8>, entry: &str| {
        o.truncate(o.len() - 2);
        o.extend(format!("{entry} >>").bytes());
    };
    with(&mut o[2], annots);
    with(&mut o[0], root);
    o.push(HELVETICA.into());
    o.extend(more.iter().cloned());
    file(&o, "")
}

fn look(text: &str) -> Vec<u8> {
    let show = format!("/Tx BMC q BT /F 9 Tf 2 2 Td ({text}) Tj ET Q EMC");
    stream(
        "/Subtype /Form /BBox [0 0 9 9] /Resources << /Font << /F 5 0 R >> >>",
        show.as_bytes(),
    )
}

#[test]
fn fields_and_comments_are_read() {
    let utf16: String = NUMBER.bytes().map(|c| format!("00{c:02x}")).collect();
    let field = |rest: &str| format!("<< /Subtype /Widget /FT /Tx /T (n) {rest} >>").into_bytes();
    let split = "<p>900101-<b>1234568</b></p>";
    let cases: Vec<(&str, &str, Vec<Vec<u8>>)> = vec![
        ("a value", "", vec![field(&format!("/V ({NUMBER})"))]),
        ("in UTF-16", "", vec![field(&format!("/V <feff{utf16}>"))]),
        (
            "a dash of PDFDocEncoding",
            "",
            vec![field("/V (900101\\2051234568)")],
        ),
        (
            "as it looks",
            "",
            vec![field("/AP << /N 7 0 R >>"), look(NUMBER)],
        ),
        (
            "one of its states",
            "",
            vec![field("/AP << /N << /On 7 0 R >> >>"), look(NUMBER)],
        ),
        (
            "of its parent",
            "",
            vec![
                b"<< /Subtype /Widget /Parent 7 0 R >>".to_vec(),
                b"<< /Parent 8 0 R /T (a) >>".to_vec(),
                format!("<< /V ({NUMBER}) >>").into(),
            ],
        ),
        ("a choice", "", vec![field(&format!("/V [(a) ({NUMBER})]"))]),
        (
            "what can be chosen",
            "",
            vec![field(&format!("/Opt [[(a) ({NUMBER})] (b)]"))],
        ),
        (
            "a stream",
            "",
            vec![field("/V 7 0 R"), stream("", NUMBER.as_bytes())],
        ),
        ("formatted", "", vec![field(&format!("/RV ({split})"))]),
        (
            "a comment",
            "",
            vec![format!("<< /Subtype /Text /Contents ({NUMBER}) >>").into()],
        ),
        (
            "a formatted comment",
            "",
            vec![format!("<< /Subtype /Text /RC ({split}) >>").into()],
        ),
        (
            "a field on no page",
            "/AcroForm << /Fields [7 0 R] >>",
            vec![
                b"<< >>".to_vec(),
                b"<< /T (a) /Kids [8 0 R] >>".to_vec(),
                format!("<< /T (b) /V ({NUMBER}) >>").into(),
            ],
        ),
        (
            "the data of an XFA form",
            "/AcroForm << /XFA [(template) 7 0 R (datasets) 8 0 R] >>",
            vec![
                b"<< >>".to_vec(),
                stream("", b"<template>650101-1234567</template>"),
                stream(
                    "",
                    format!("<xfa:datasets><a>1</a><b>{NUMBER}</b></xfa:datasets>").as_bytes(),
                ),
            ],
        ),
    ];
    for (what, root, more) in cases {
        let out = read_all(&noted("/Annots [6 0 R]", root, &more));
        assert!(
            out.text.starts_with("\nshown") || out.text.starts_with("shown"),
            "{what}"
        );
        assert_eq!(
            out.text.matches(NUMBER).count(),
            1,
            "{what}: {:?}",
            out.text
        );
        assert!(!out.text.contains("650101"), "{what}");
        assert!(
            out.problems.is_empty() && out.render.is_empty(),
            "{what}: {:?}",
            out.problems
        );
    }
    // What a field is for may only be said by its name.
    let b = noted(
        "/Annots [6 0 R]",
        "",
        &[field("/TU (passport) /V (M12345678)")],
    );
    assert!(read_all(&b).text.contains("passport n: M12345678"));
}

/// Structures without an end, and parts that cannot be read.
#[test]
fn damaged_annotations() {
    let hidden = "/AP << /N 7 0 R >>";
    let field = |rest: &str| format!("<< /Subtype /Widget {rest} >>").into_bytes();
    let ends: [(&str, &str, &str, Vec<Vec<u8>>); 5] = [
        (
            "a field is its parent",
            "/Annots [6 0 R]",
            "",
            vec![field("/V (a) /Parent 6 0 R")],
        ),
        (
            "parents in a circle",
            "/Annots [6 0 R]",
            "",
            vec![field("/V (a) /Parent 7 0 R"), field("/V (b) /Parent 6 0 R")],
        ),
        (
            "fields in a circle",
            "",
            "/AcroForm << /Fields [6 0 R] >>",
            vec![field("/V (a) /Kids [6 0 R 6 0 R]")],
        ),
        (
            "a list in itself",
            "/Annots 6 0 R",
            "",
            vec![b"[6 0 R 6 0 R 7 0 R]".to_vec(), field("/V (a)")],
        ),
        (
            "a look that draws itself",
            "/Annots [6 0 R]",
            "",
            vec![
                field(hidden),
                stream(
                    "/Subtype /Form /Resources << /XObject << /X 7 0 R >> >>",
                    b"/X Do BT (a) Tj ET /X Do",
                ),
            ],
        ),
    ];
    for (what, annots, root, more) in ends {
        let out = read_all(&noted(annots, root, &more));
        assert!(
            out.text.contains('a') && out.text.len() < 500,
            "{what}: {:?}",
            out.text
        );
        assert!(
            out.limits.is_empty() && out.render.is_empty(),
            "{what}: {:?}",
            out.limits
        );
    }
    // A value that cannot be read is reported, the rest is read.
    let b = noted(
        "/Annots [6 0 R 8 0 R]",
        "",
        &[
            field("/V 7 0 R"),
            stream("/Filter /LZWDecode", b"xx"),
            field("/V (rest)"),
        ],
    );
    let out = read_all(&b);
    assert!(
        out.text.contains("shown") && out.text.contains("rest"),
        "{:?}",
        out.text
    );
    assert_eq!(
        out.problems,
        ["PDF 주석·양식 필드·첨부 파일 해석 실패 (일부 미검사)"]
    );
    // What is drawn poppler can read.
    let b = noted(
        "/Annots [6 0 R]",
        "",
        &[
            field(hidden),
            stream("/Subtype /Form /Filter /LZWDecode", b"xx"),
        ],
    );
    let out = read_all(&b);
    assert!(
        out.text.contains("shown") && out.render[0].1,
        "{:?}",
        out.render
    );
    // So can it a page that is not there.
    let b = String::from_utf8(noted("", "", &[]))
        .unwrap()
        .replace("[3 0 R]", "[9 0 R]");
    assert!(read_all(b.as_bytes()).render[0].1);
}

// ---- pictures in a content stream ----

#[test]
fn pictures_between_text() {
    // (With an "EI" of its own, and a string that never ends.)
    let mut data = vec![0x55u8; 200 * 100 / 8];
    data[..9].copy_from_slice(b"( EI \xff\0\x01(");
    let page = |dict: &str, data: &[u8]| {
        let head = format!("BT (before) Tj ET BI {dict} ID ");
        let mut o = shown("");
        o[3] = stream(
            "",
            &[head.as_bytes(), data, b"\nEI Q BT (after) Tj ET"].concat(),
        );
        read_all(&file(&o, ""))
    };
    let out = page("/W 200 /H 100 /BPC 1 /IM true", &data);
    assert!(
        out.text.contains("before") && out.text.contains("after"),
        "{:?}",
        out.text
    );
    let size = |b: &[u8]| crate::dlp::picture::size(b);
    assert_eq!(size(&out.images[0]), Some((200, 100)));
    // An icon; a filter that is not read here.
    let out = page("/W 20 /H 20 /BPC 1", &data[..60]);
    assert!(out.text.contains("after") && out.images.is_empty() && out.render.is_empty());
    let out = page("/W 200 /H 100 /BPC 1 /F /LZW", &data);
    assert!(out.text.contains("after") && out.images.is_empty());
    assert!(
        out.render.len() == 1 && !out.render[0].1,
        "{:?}",
        out.render
    );
}

/// Without tables, the objects are found by looking for them.
#[test]
fn damaged_files_are_searched() {
    let whole = noted(
        "/Annots [6 0 R]",
        "",
        &[format!("<< /Contents ({NUMBER}) >>").into()],
    );
    let cut = |b: &[u8], what: &[u8]| {
        let at = b.windows(what.len()).rposition(|w| w == what).unwrap();
        b[..at].to_vec()
    };
    let streams = file_with_streams(
        &[
            ROOT.into(),
            object_stream(10, &[PAGES, PAGE], ""),
            stream("", b"BT (shown) Tj ET"),
        ],
        &[],
        "",
    );
    for (what, b) in [
        ("no end", cut(&whole, b"startxref")),
        ("no trailer", cut(&whole, b"xref\n0")),
        ("only objects in streams", cut(&streams, b"999 0 obj")),
        ("encrypted", cut(&sample("aes-128"), b"startxref")),
    ] {
        let out = read_all(&b);
        assert!(out.text.contains("shown"), "{what}: {:?}", out.text);
        assert!(out.render[0].1, "{what}");
        assert_eq!(
            out.text.contains(NUMBER),
            !what.starts_with("only"),
            "{what}"
        );
    }
    assert!(read_all(&cut(&sample("password"), b"startxref"))
        .text
        .is_empty());
}

// ---- attached files ----

/// A document with an attached file, listed in the name tree.
pub(in crate::dlp) fn with_file(name: &str, data: &[u8]) -> Vec<u8> {
    let spec = format!("<< /Type /Filespec /UF ({name}) /EF << /F 8 0 R /UF 8 0 R >> >>");
    let names = b"<< /Names [(1) 7 0 R] >>".to_vec();
    let root = "/Names << /EmbeddedFiles << /Kids [6 0 R] >> >>";
    noted("", root, &[names, spec.into(), stream("", data)])
}

#[test]
fn attached_files() {
    let spec = |rest: &str| format!("<< /F (a.txt) {rest} /EF << /F 7 0 R >> >>").into_bytes();
    let data = || stream("", b"data");
    let note = "/Annots [<< /Subtype /FileAttachment /FS 6 0 R >>]";
    // A tree in a circle, and the same file again.
    let tree = b"<< /Kids [8 0 R 8 0 R] /Names [(x) 6 0 R (y) 6 0 R] >>";
    let all = "/AF [6 0 R] /Names << /EmbeddedFiles 8 0 R >>";
    for (what, b) in [
        ("in the name tree", with_file("a.txt", b"data")),
        ("of a comment", noted(note, "", &[spec(""), data()])),
        (
            "associated",
            noted("", "/AF [6 0 R]", &[spec("/Desc (x)"), data()]),
        ),
        (
            "several times",
            noted(note, all, &[spec(""), data(), tree.to_vec()]),
        ),
    ] {
        let out = read_all(&b);
        let want = [("a.txt".to_string(), b"data".to_vec())];
        assert_eq!(out.files, want, "{what}");
        let said = [out.problems, out.limits].concat();
        assert!(said.is_empty() && out.render.is_empty(), "{what}: {said:?}");
    }
    let bad = [spec(""), stream("/Filter /LZWDecode", b"xx")];
    assert_eq!(read_all(&noted("", "/AF [6 0 R]", &bad)).problems.len(), 1);
}

#[test]
fn pictures_are_found_however_they_are_written() {
    let head = "/Subtype /Image /Width 200 /Height 100 /BitsPerComponent 8";
    let of = |head: &str| noted("", "", &[stream(head, &[0x55; 200 * 100])]);
    let instead = |a: &str, b: &str| String::from_utf8(of(head)).unwrap().replace(a, b).into();
    let long = format!("{head} /Metadata [{}]", "0 ".repeat(5000));
    let escaped = head.replace("/Im", "/#49m").replace("/Wi", "/#57i");
    for (what, b) in [
        ("plain", of(head)),
        ("a long dictionary", of(&long)),
        ("escaped names", of(&escaped)),
        ("a line break", instead("6 0 obj", "6 0\nobj")),
        ("no end mark", instead("endstream", "endstrxxx")),
    ] {
        assert_eq!(read_all(&b).images.len(), 1, "{what}");
    }
}

/// Files with all of the above, for the tests with damaged ones.
pub(in crate::dlp) fn notes() -> Vec<Vec<u8>> {
    let form = "/AcroForm << /Fields [6 0 R 8 0 R] /DR << >> /XFA [(datasets) 10 0 R] >> /AF [9 0 R] /Names << /EmbeddedFiles 9 0 R >>";
    let objects = [
        format!("<< /Subtype /Widget /FT /Tx /T (a) /V ({NUMBER}) /AP << /N 7 0 R >> /Parent 8 0 R /RV (<p>a</p>) >>").into(),
        look(NUMBER),
        b"<< /T (b) /V [(x) (y)] /Opt [[(a) (b)] (c)] /Kids [6 0 R 8 0 R] /Parent 6 0 R >>".to_vec(),
        b"<< /Kids [9 0 R] /Names [(a) 9 0 R] /UF (a.txt) /EF << /F 10 0 R >> /FS 9 0 R /Contents <feff0041> >>".to_vec(),
        stream("", b"<xfa:datasets><a>1</a></xfa:datasets>"),
        stream("/Subtype /Image /Width 90 /Height 90 /BitsPerComponent 8", &[9; 8100]),
    ];
    let whole = noted("/Annots [6 0 R 8 0 R 9 0 R]", form, &objects);
    let kids =
        String::from_utf8_lossy(&whole).replace("/Kids [3 0 R]", "/Kids [3 0 R 2 0 R 3 0 R]");
    vec![whole, kids.into(), with_file("a.pdf", b"%PDF-1.4")]
}
