//! What a scan of hostile attachments takes: files that inflate each count,
//! size and depth of ZIP, gzip, OOXML, ODF, HWPX, text, HTML, RTF and mail
//! (those read by other processes are in src/dlp/tests.rs). Memory in use is
//! bounded, four times the size takes about four times as long, and a scan
//! ends with its timeout.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use base64::Engine;
use secmail::dlp::{Options, Report, Scanner};

struct Peak;

static USED: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn add(n: usize) {
    PEAK.fetch_max(USED.fetch_add(n, Relaxed) + n, Relaxed);
}

// SAFETY: every call is passed to the system allocator.
unsafe impl GlobalAlloc for Peak {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        add(l.size());
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        USED.fetch_sub(l.size(), Relaxed);
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        add(size);
        USED.fetch_sub(l.size(), Relaxed);
        System.realloc(p, l, size)
    }
}

#[global_allocator]
static ALLOCATOR: Peak = Peak;

/// Without optimizations, everything takes many times longer.
const SLOW: u32 = if cfg!(debug_assertions) { 10 } else { 1 };

fn zip_of(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    for (name, data) in entries {
        w.start_file(name.as_str(), opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

const TYPES: &str =
    r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;

/// An office package; "a{b}c" in a part is b n times.
fn office(first: (&str, &str), parts: &[(&str, &str)], n: usize) -> Vec<u8> {
    let mut es = vec![(first.0.to_string(), first.1.as_bytes().to_vec())];
    for (name, text) in parts {
        let text = match text.split_once('{') {
            Some((pre, rest)) => {
                let (mid, post) = rest.split_once('}').unwrap();
                format!("{pre}{}{post}", mid.repeat(n))
            }
            None => text.to_string(),
        };
        es.push((name.to_string(), text.into_bytes()));
    }
    zip_of(&es)
}

fn mail(name: &str, data: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
    let lines: Vec<&str> = (b64.as_bytes().chunks(76))
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "From: a@b\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: application/octet-stream; name=\"{name}\"\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--\r\n",
        lines.join("\r\n")
    )
    .into_bytes()
}

struct Case {
    file: &'static str,
    what: &'static str,
    /// n and 4n are tried.
    n: usize,
    make: Box<dyn Fn(usize) -> Vec<u8>>,
    /// Part of the larger one stays unread.
    incomplete: bool,
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    let mut add = |file, what, n, incomplete, make: Box<dyn Fn(usize) -> Vec<u8>>| {
        out.push(Case {
            file,
            what,
            n,
            make,
            incomplete,
        })
    };
    let entries = |n: usize, f: &dyn Fn(usize) -> (String, Vec<u8>)| {
        zip_of(&(0..n).map(f).collect::<Vec<_>>())
    };
    add(
        "a.zip",
        "many entries",
        250,
        false,
        Box::new(move |n| entries(n, &|i| (format!("{i}.txt"), b"x".to_vec()))),
    );
    add(
        "a.zip",
        "entries past the limit",
        5000,
        true,
        Box::new(move |n| entries(n, &|i| (i.to_string(), Vec::new()))),
    );
    add(
        "a.zip",
        "long names, unreadable entries",
        20,
        false,
        Box::new(move |n| {
            let f = |i| (format!("{i}{}", "n".repeat(60_000)), vec![0, 1, 2, 0xff]);
            zip_of(&[(format!("{}.zip", "m".repeat(60_000)), entries(n, &f))])
        }),
    );
    add(
        "a.zip",
        "a bomb",
        9 << 20,
        true,
        Box::new(|n| zip_of(&[("a.bin".into(), vec![0; n])])),
    );
    add(
        "a.zip",
        "a directory of nothing",
        40_000,
        true,
        Box::new(|n| {
            let mut dir = b"PK\x03\x04".to_vec();
            for _ in 0..n {
                dir.extend(b"PK\x01\x02");
                dir.extend([0; 42]);
            }
            zip_of(&[("a.zip".into(), dir)])
        }),
    );
    add(
        "a.zip",
        "nesting",
        2,
        true,
        Box::new(|n| {
            (0..n).fold(b"x".to_vec(), |data, i| {
                zip_of(&[(if i == 0 { "a.txt" } else { "a.zip" }.into(), data)])
            })
        }),
    );
    add(
        "a.zip",
        "text",
        1 << 20,
        false,
        Box::new(|n| zip_of(&[("a.txt".into(), "2026 INFO a@b 12 ".repeat(n / 17).into())])),
    );
    let gzip = |b: &[u8]| {
        use std::io::Write;
        let mut w = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        w.write_all(b).unwrap();
        w.finish().unwrap()
    };
    let text = move |n: usize| gzip("2026 INFO a@b 12 ".repeat(n / 17).as_bytes());
    add("a.txt.gz", "text", 1 << 20, false, Box::new(text));
    let zeros = move |n: usize| gzip(&vec![0; n]);
    add("a.bin.gz", "a bomb", 9 << 20, true, Box::new(zeros));
    let docx = ("[Content_Types].xml", TYPES);
    for (what, part, n) in [
        (
            "paragraphs",
            "<w:document>{<w:p><w:t>가 1</w:t></w:p>}</w:document>",
            5000,
        ),
        ("open elements", "{<w:p>}", 20_000),
        ("attributes", "<w:p {a=\"b\" }>x</w:p>", 20_000),
        ("one long text", "<w:t>{a 1 &amp; }</w:t>", 20_000),
        ("comments", "<w:t>{<!--<a>-->}x</w:t>", 20_000),
        ("open comments", "{<!-- <![CDATA[ }", 20_000),
    ] {
        let make = move |n| office(docx, &[("word/document.xml", part)], n);
        add("a.docx", what, n, false, Box::new(make));
    }
    for (what, sst, sheet, n, incomplete) in [
        ("shared strings", "<sst>{<si/>}</sst>", "<sheetData/>", 20_000, false),
        ("formulas", "<sst/>", "<sheetData><row>{<c><f>A1</f><v>1</v></c>}", 5000, false),
        ("gaps", "<sst/>", "<sheetData>{<row><c r=\"BL1\"/></row>}", 5000, false),
        (
            "cells of one string",
            "<sst><si><t>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</t></si></sst>",
            "<sheetData><row>{<c t=\"s\"><v>0</v>}",
            10_000,
            true,
        ),
    ] {
        let parts = [("xl/worksheets/s.xml", sheet), ("xl/sharedStrings.xml", sst)];
        let make = move |n| office(docx, &parts, n);
        add("a.xlsx", what, n, incomplete, Box::new(make));
    }
    let slide = [("ppt/slides/slide1.xml", "{<a:p><a:t>1 2</a:t></a:p>}")];
    add(
        "a.pptx",
        "text",
        5000,
        false,
        Box::new(move |n| office(docx, &slide, n)),
    );
    let odt = ("mimetype", "application/vnd.oasis.opendocument.text");
    let content = [("content.xml", "<text:p>{<text:s/>}</text:p>")];
    add(
        "a.odt",
        "spaces",
        20_000,
        false,
        Box::new(move |n| office(odt, &content, n)),
    );
    let hwpx = ("mimetype", "application/hwp+zip");
    let section = [("Contents/section0.xml", "{<hp:p><hp:t>가</hp:t></hp:p>}")];
    add(
        "a.hwpx",
        "runs",
        10_000,
        false,
        Box::new(move |n| office(hwpx, &section, n)),
    );
    for (file, what, unit, n) in [
        ("a.rtf", "groups", "{\\'b0", 20_000),
        ("a.html", "open elements", "<div>", 20_000),
        ("a.html", "table cells", "<td> 1 ", 20_000),
        (
            "a.html",
            "entities and comments",
            "&#x31;<!-- -->&amp<",
            10_000,
        ),
        ("a.html", "quotes", "<a b=\"", 20_000),
        ("a.txt", "numbers", "900101-1234567 ", 5000),
        ("a.txt", "one long number", "4", 50_000),
        ("a.txt", "tokens", "eyJ.password=:@", 5000),
        ("a.csv", "cells", "\"1\",", 20_000),
    ] {
        let make = move |n| unit.repeat(n).into_bytes();
        add(file, what, n, false, Box::new(make));
    }
    let level = "From: a@b\r\nContent-Type: message/rfc822\r\n\r\n";
    add(
        "a.eml",
        "messages in each other",
        10,
        true,
        Box::new(move |n| (level.repeat(n) + "\r\nx").into_bytes()),
    );
    add(
        "a.eml",
        "parts",
        400,
        false,
        Box::new(|n| {
            let head = "From: a@b\r\nContent-Type: multipart/mixed; boundary=q\r\n\r\n";
            format!("{head}{}--q--\r\n", "--q\r\n\r\n1\r\n".repeat(n)).into_bytes()
        }),
    );
    out
}

fn scanner(timeout: Duration) -> Scanner {
    let mut opts = Options {
        scan_timeout: timeout,
        combine_pii: true,
        ..Default::default()
    };
    // Small limits make a small file as hostile.
    opts.limits.max_inflate = 32 << 20;
    opts.limits.max_inflate_total = 64 << 20;
    Scanner::new(opts).unwrap()
}

/// Scans, and says how long it took and the memory it had in use at most.
fn scan(s: &Scanner, msg: &[u8]) -> (Report, Duration, usize) {
    let before = USED.load(Relaxed);
    PEAK.store(before, Relaxed);
    let start = Instant::now();
    let rep = s.scan_message(msg);
    (rep, start.elapsed(), PEAK.load(Relaxed) - before)
}

/// One test: the memory is counted for the whole process.
#[test]
fn hostile_attachments_cost_little() {
    let s = scanner(Duration::from_secs(30) * SLOW);
    let hurried = scanner(Duration::from_millis(50));
    let mut failed = Vec::new();
    for c in cases() {
        let (small, big) = (
            mail(c.file, &(c.make)(c.n)),
            mail(c.file, &(c.make)(4 * c.n)),
        );
        let what = format!("{}: {} ({} bytes)", c.file, c.what, big.len());
        let mut tries = 0;
        let (rep, took, peak) = loop {
            let (_, one, _) = scan(&s, &small);
            let (rep, took, peak) = scan(&s, &big);
            if took <= 8 * one + Duration::from_millis(100) * SLOW {
                break (rep, took, peak);
            }
            // (Other work on the machine may have slowed one of them down.)
            tries += 1;
            if tries == 3 {
                failed.push(format!("{what}: {took:?}, a quarter of it {one:?}"));
                break (rep, took, peak);
            }
        };
        if std::env::var_os("COST_VERBOSE").is_some() {
            println!(
                "{took:>12?} {:4} MiB {} {what}",
                peak >> 20,
                !rep.incomplete.is_empty()
            );
        }
        if rep.incomplete.is_empty() == c.incomplete {
            failed.push(format!("{what}: incomplete {:?}", rep.incomplete));
        }
        if peak > (100 << 20) + 16 * big.len() {
            failed.push(format!("{what}: {} MiB of memory", peak >> 20));
        }
        let listed: usize = rep.uninspectable.iter().map(String::len).sum();
        if listed > 1 << 20 {
            failed.push(format!("{what}: {listed} bytes of problems"));
        }
        if took > Duration::from_millis(200) * SLOW {
            let (rep, took, _) = scan(&hurried, &big);
            if took > Duration::from_millis(350) * SLOW || rep.incomplete.is_empty() {
                failed.push(format!("{what}: {took:?} with 50 ms, {:?}", rep.incomplete));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));

    // Scans share a budget of memory: what must be held whole waits, and
    // counts as not inspected when the time is over.
    let opts = Options {
        scan_memory: 8 << 20,
        scan_timeout: Duration::from_secs(60) * SLOW,
        ..Default::default()
    };
    let shared = Scanner::new(opts).unwrap();
    let html = "<p>1</p><!-- -->".repeat(1 << 18) + "주민번호 900101-1234567";
    let msg = mail("a.zip", &zip_of(&[("a.html".into(), html.into_bytes())]));
    let (_, _, one) = scan(&shared, &msg);
    let before = USED.load(Relaxed);
    PEAK.store(before, Relaxed);
    std::thread::scope(|t| {
        for _ in 0..8 {
            t.spawn(|| {
                let rep = shared.scan_message(&msg);
                assert!(rep.incomplete.is_empty(), "{:?}", rep.incomplete);
                assert!(rep.findings.iter().any(|f| f.detector == "kr_rrn"));
            });
        }
    });
    let peak = PEAK.load(Relaxed) - before;
    if std::env::var_os("COST_VERBOSE").is_some() {
        println!(
            "{} MiB for a scan, {} MiB for eight at once",
            one >> 20,
            peak >> 20
        );
    }
    assert!(
        peak < 3 * one,
        "{} MiB for a scan, {} MiB for eight at once",
        one >> 20,
        peak >> 20
    );
}
