//! PDFs made for one case each.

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
fn file(objects: &[Vec<u8>], trailer: &str) -> Vec<u8> {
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
    assert!(doc.used() < 0.4, "{}", doc.used());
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
