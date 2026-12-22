//! Three times a cost per part, per boundary or per depth multiplied with
//! another one: a few MB took a minute. This test builds hostile messages along
//! every axis (parts, depth, parameters, sections, header fields, quotes,
//! comments, encoded words, boundaries, lines of bodies, preambles and
//! epilogues, messages in messages), alone and in pairs, and checks what all
//! the work on one costs: per byte, and that twice the size costs about twice as
//! much. It counts allocated bytes and the CPU time of its own thread, not the
//! time on the clock, so a busy machine does not matter. The same as the Go
//! internal/mimeproc/cost_test.go.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Duration;

use secmail::mimeproc;
use secmail::mimetree::{self, Banner, Options, MAX_FIELDS};

struct Counting;

thread_local! {
    /// Bytes this thread allocated.
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

fn count(n: usize) {
    let _ = ALLOCATED.try_with(|a| a.set(a.get().wrapping_add(n)));
}

// SAFETY: every call is passed to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size());
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        count(size);
        System.realloc(p, l, size)
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// The dearest messages take about 400 bytes, and 3 µs without optimizations.
const MAX_ALLOC_PER_BYTE: f64 = 600.0;
/// ns; without optimizations, everything takes many times longer.
const MAX_CPU_PER_BYTE: f64 = if cfg!(debug_assertions) {
    30_000.0
} else {
    2_000.0
};
/// For twice the size.
const MAX_ALLOC_GROWTH: f64 = 2.6;

/// What a hostile parameter value repeats.
const VALUES: [&str; 26] = [
    ";name*0=\"a%4",
    ";name*0=\"a\\\"%4",
    ";name*1*=a'b'%41",
    ";name=(x)\"a\"",
    ";name=a.exe",
    ";name(",
    ";filename=\"=?utf-8?q?a?=",
    ";name=\"=?utf-16?b?YQ==?= =?x?q?=41?= ",
    ";name=\\",
    ";x=\"",
    ";x=y",
    ";\r\n x=y",
    "\r\n ",
    "(",
    "()",
    "(()",
    "\"",
    "\\",
    "'",
    "=?",
    "=?a?q?b?= ",
    ";boundary=b",
    ";xboundary*=\"a''%41",
    ";name\u{1}=x",
    ";n=\";name=",
    "\u{e9}",
];

/// The parts of the other messages have these.
const HEADS: [&str; 12] = [
    "",
    "Content-Type: text/plain\r\n",
    "Content-Type: text/plain; charset=utf-7; format=flowed\r\n",
    "Content-Type: text/plain; charset=utf-16\r\nContent-Transfer-Encoding: base64\r\n",
    "Content-Transfer-Encoding: quoted-printable\r\n",
    "Content-Type: text/html\r\n",
    "Content-Type: message/rfc822\r\n",
    "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: quoted-printable\r\n",
    "Content-Type: a/b; name=x\r\nContent-Transfer-Encoding: x-uuencode\r\n",
    "Content-Type: image/png\r\nContent-ID: <a>\r\nContent-Transfer-Encoding: base64\r\n",
    "Content-Type: text/plain; boundary=q\r\n",
    "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=e\r\n",
];
const BODIES: [&str; 24] = [
    "",
    "x",
    "begin 644 a\r\nend\r\n",
    "begin 644 a\r\n#abc\r\n",
    "=ybegin line=1 size=1 name=a\r\nx\r\n",
    "(This file must be converted with BinHex\r\n:a:\r\n",
    "--\r\n",
    "--b x\r\n",
    "--q\r\n",
    "-",
    "\r\n",
    "<",
    "</body",
    "<meta charset=",
    "Content-Type:x;name=a\r\n",
    "Content-Type: text/plain\r\n\r\n",
    "=",
    "=3D",
    "=\r\n",
    "+AGI-egin 644 a\r\n",
    "\u{e9}",
    "a:b\r\n",
    "--e\r\n\r\n",
    "YmVnaW4gNjQ0IGEK",
];

const SIGNATURE: &str =
    "-----BEGIN PGP SIGNATURE-----\r\n\r\niQ==\r\n-----END PGP SIGNATURE-----\r\n";

/// `s` as often as fits `n` bytes, at least once.
fn repeated(s: &str, n: usize) -> String {
    s.repeat((n / s.len().max(1)).max(1))
}

/// A message of about `size` bytes of parts with `head` and `body`.
fn message(shape: &str, head: &str, body: &str, size: usize) -> String {
    let mut part = format!("{head}\r\n{body}\r\n");
    let mut before = "Content-Type: multipart/mixed; boundary=b\r\n\r\n".to_string();
    let mut after = "--b--\r\n".to_string();
    match shape {
        "nested" => {
            // Stacks of multiparts.
            let mut stack = String::new();
            for d in 0..30 {
                stack.push_str(&format!(
                    "Content-Type: multipart/alternative; boundary=b{d}q\r\n\r\n--b{d}q\r\n"
                ));
            }
            stack.push_str(&part);
            for d in (0..30).rev() {
                stack.push_str(&format!("\r\n--b{d}q\r\n{part}\r\n--b{d}q--\r\n"));
            }
            part = stack;
        }
        "signed" => {
            // Looked through whether it may pass as it is.
            before = format!("Content-Type: multipart/signed; boundary=s\r\n\r\n--s\r\n{before}");
            after.push_str(&format!(
                "\r\n--s\r\nContent-Type: application/pgp-signature\r\n\r\n{SIGNATURE}\r\n--s--\r\n"
            ));
        }
        _ => {}
    }
    let mut out = format!("From: a@b\r\n{before}");
    loop {
        out.push_str("--b\r\n");
        out.push_str(&part);
        if out.len() >= size {
            return out + &after;
        }
    }
}

/// 30 multiparts in each other with 16 boundary parameters each around lines
/// `line`.
fn boundaries(line: &str, size: usize) -> String {
    let mut m = String::new();
    for d in 0..30 {
        m.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"L{d}q\""
        ));
        for i in 0..15 {
            m.push_str(&format!("; x{i}-boundary=\"--------{d}q{i}\""));
        }
        m.push_str(&format!("\r\n\r\n--L{d}q\r\n"));
    }
    m.push_str("Content-Type: text/plain\r\n\r\n");
    m.push_str(&repeated(line, size));
    for d in (0..30).rev() {
        m.push_str(&format!("\r\n--L{d}q--"));
    }
    m + "\r\n"
}

struct Case {
    name: String,
    make: Box<dyn Fn(usize) -> String>,
    /// Also as a message of some MB.
    big: bool,
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    let mut add = |big: bool, name: String, make: Box<dyn Fn(usize) -> String>| {
        out.push(Case { name, make, big })
    };
    let mut shapes = ["nested", "signed", "flat"].into_iter().cycle();
    let mut shape = || shapes.next().unwrap();
    // Parameters, with many parts or long.
    for v in VALUES {
        for n in [15 * v.len(), 60 * v.len(), 60 << 10] {
            let s = shape();
            let v = format!("x={}", repeated(v, n));
            let head = format!(
                "Content-Type: image/png; {v}\r\nContent-Disposition: inline; {v}\r\nContent-ID: <a>\r\n"
            );
            let start: String = v.chars().take(40).collect();
            add(
                v.starts_with("x=;name*0=\"a%"),
                format!("{s}: {n} bytes of {start:?}"),
                Box::new(move |size| message(s, &head, "x", size)),
            );
        }
    }
    // Kinds of parts with lines of all kinds in them.
    for (i, (h, l)) in (HEADS.iter())
        .flat_map(|h| BODIES.iter().map(move |l| (h, l)))
        .enumerate()
    {
        let (s, n) = (shape(), [60, 4 << 10][i % 2]);
        add(
            false,
            format!("{s}: {h:?}, {n} bytes of {l:?}"),
            Box::new(move |size| message(s, h, &repeated(l, n), size)),
        );
    }
    // Preambles and epilogues.
    for l in BODIES {
        let make = move |size: usize| {
            let some = repeated(l, 60);
            let body = format!("{some}\r\n--c\r\n\r\nx\r\n--c--\r\n{some}");
            let head = "Content-Type: multipart/mixed; boundary=c\r\n";
            let m = message("flat", head, &body, size / 2);
            let much = repeated(l, size / 4);
            m.replacen("\r\n\r\n", &format!("\r\n\r\n{much}\r\n"), 1) + &much
        };
        add(false, format!("frames of {l:?}"), Box::new(make));
    }
    // Header fields.
    for f in [
        "a:b\r\n",
        "Content-Type: text/plain; name=a\r\n",
        "Content-Disposition: inline; name*0=a\r\n",
        "Content-X: y\r\n",
    ] {
        for n in [20, MAX_FIELDS - 5] {
            let s = shape();
            add(
                n > 20,
                format!("{s}: {n} fields {f:?}"),
                Box::new(move |size| message(s, &f.repeat(n), "x", size)),
            );
        }
    }
    // Boundary parameters, by depth and lines.
    for l in ["--b\r\n", "--------1\r\n", "-", "Content-Type:\r\n"] {
        add(
            true,
            format!("boundaries, lines {l:?}"),
            Box::new(move |size| format!("From: a@x\r\n{}", boundaries(l, size))),
        );
        let many = move |size| {
            let m = boundaries(l, 100);
            let (head, body) = m.split_once("\r\n\r\n").unwrap();
            message("flat", &format!("{head}\r\n"), body, size)
        };
        add(
            false,
            format!("many boundaries, lines {l:?}"),
            Box::new(many),
        );
    }
    // Messages in messages, each in the last one: attached, or its header after
    // the blank line of a part without any.
    let qp = "Content-Transfer-Encoding: quoted-printable\r\n";
    for level in [
        "Content-Type: message/rfc822\r\n\r\n".to_string(),
        format!("Content-Type: message/rfc822\r\n{qp}\r\n"),
        format!("Content-Type: multipart/mixed; boundary=b%dq\r\n\r\n--b%dq\r\nContent-Type: message/rfc822\r\n{qp}\r\n"),
        "Content-Type: multipart/mixed; boundary=b%dq\r\n\r\n--b%dq\r\n\r\n".to_string(),
    ] {
        for depth in [3, 8, usize::MAX] {
            let l = level.clone();
            let make = move |size: usize| {
                let (mut m, mut d) = (String::new(), 0);
                while d < depth && m.len() < size / 2 {
                    m.push_str(&l.replace("%d", &d.to_string()));
                    d += 1;
                }
                m.push_str("Content-Type: text/plain\r\n\r\n");
                let left = size.saturating_sub(m.len());
                m.push_str(&repeated("a:=3D3D3D3D3D3D3D3D3D\r\n", left));
                let (head, body) = m.split_once("\r\n\r\n").unwrap();
                message("signed", &format!("{head}\r\n"), body, 1)
            };
            add(
                depth >= 8,
                format!("{depth} deep: {level:?}"),
                Box::new(make),
            );
        }
    }
    out
}

/// The CPU time of this thread.
fn cpu() -> Duration {
    let s = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    let ns = s.split(' ').next().and_then(|n| n.parse().ok());
    Duration::from_nanos(ns.unwrap_or(0))
}

/// What the work on a message takes: the bytes allocated, and the CPU time.
fn cost(raw: &str) -> (usize, Duration) {
    let opts = Options {
        keep_inline_images: true,
        signed_passthrough: true,
        encrypted_reject: false,
    };
    let (alloc, start) = (ALLOCATED.get(), cpu());
    let mut root = mimetree::parse(raw.as_bytes());
    let blocked = |n: &str| n.to_lowercase().ends_with(".exe");
    if mimetree::extract_with(&mut root, &opts, &blocked).is_ok() {
        let banner = Banner {
            text: "banner".into(),
            html: "<p>banner</p>".into(),
        };
        mimetree::insert_banner(&mut root, &banner);
        root.to_bytes();
    }
    (ALLOCATED.get() - alloc, cpu() - start)
}

/// A message whose body is one text (or `parts` of them) that repeats `l`.
fn text_message(head: &str, l: &str, parts: usize, size: usize) -> String {
    if parts == 1 {
        return format!("From: a@b\r\nSubject: x\r\n{head}\r\n{}", repeated(l, size));
    }
    let part = format!("--b\r\n{head}\r\n{}\r\n", repeated(l, size / parts));
    format!(
        "From: a@b\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n",
        part.repeat(parts)
    )
}

/// Every charset a body may name: its labels, what reads slowest in it.
const CHARSETS: [&str; 45] = [
    "utf-7",
    "unicode-1-1-utf-7",
    "utf-8",
    "utf-16",
    "utf-16le",
    "utf-16be",
    "us-ascii",
    "euc-kr",
    "cp949",
    "ks_c_5601-1987",
    "iso-2022-kr",
    "iso-2022-jp",
    "iso-2022-cn",
    "hz-gb-2312",
    "shift_jis",
    "euc-jp",
    "gbk",
    "gb2312",
    "gb18030",
    "big5",
    "big5-hkscs",
    "ibm866",
    "koi8-r",
    "koi8-u",
    "macintosh",
    "x-mac-cyrillic",
    "iso-8859-1",
    "iso-8859-2",
    "iso-8859-3",
    "iso-8859-4",
    "iso-8859-5",
    "iso-8859-6",
    "iso-8859-7",
    "iso-8859-8",
    "iso-8859-8-i",
    "iso-8859-10",
    "iso-8859-13",
    "iso-8859-14",
    "iso-8859-15",
    "iso-8859-16",
    "windows-874",
    "windows-1250",
    "windows-1252",
    "x-user-defined",
    "x-unknown",
];

/// The time a text takes does not grow faster than its size: 32 KB of
/// UTF-7 in short runs took no time, 12 MB took 37 seconds.
#[test]
fn bodies_scale() {
    const SMALL: usize = 2 << 20;
    const BIG: usize = 8 << 20;
    /// For 4 times the size (16 when it is quadratic).
    const MAX_GROWTH: f64 = 8.0;
    type Work = Box<dyn Fn(usize) -> Duration + Send + Sync>;
    let mut all: Vec<(String, Work)> = Vec::new();
    // All the work on a message.
    let types = |cs: &str| format!("Content-Type: text/plain; charset={cs}\r\n");
    for (head, l, parts) in [
        (types("utf-7"), "+AGI-", 1),
        (types("utf-7"), "+", 1),
        (
            types("utf-7") + "Content-Transfer-Encoding: quoted-printable\r\n",
            "+AGI-=\r\n",
            1,
        ),
        (types("utf-7"), "+AGI-egin 644 a\r\n", 8),
        (types("utf-8"), "=?utf-7?Q?+AGI-?= ", 1),
        (types("iso-2022-jp"), "\u{1b}$B\u{1b}(B", 1),
        (String::new(), "begin 644 a\r\n", 1),
        ("Content-Type: text/html\r\n".into(), "<meta charset=", 1),
    ] {
        let name = format!("{head:?}, {parts} of {l:?}");
        let work = move |size| {
            let raw = text_message(&head, l, parts, size);
            let (_, change) = cost(&raw);
            let start = cpu();
            std::hint::black_box(mimeproc::parse(raw.as_bytes()).is_ok());
            change + (cpu() - start)
        };
        all.push((name, Box::new(work)));
    }
    // Reading a text in each charset.
    for cs in CHARSETS {
        for l in ["+AGI-", "\u{1b}$B\u{e9}~{"] {
            let head = types(cs);
            let work = move |size| {
                let raw = text_message(&head, l, 1, size);
                let root = mimetree::parse(raw.as_bytes());
                let start = cpu();
                std::hint::black_box(root.text());
                cpu() - start
            };
            all.push((format!("text in {cs}, {l:?}"), Box::new(work)));
        }
    }
    let verbose = std::env::var_os("COST_VERBOSE").is_some();
    let failed = Mutex::new(Vec::new());
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                while let Some((name, work)) = all.get(next.fetch_add(1, Relaxed)) {
                    let small = work(SMALL).max(Duration::from_millis(20));
                    let limit = small.mul_f64(MAX_GROWTH);
                    // Again if it was too slow: the machine may be busy.
                    let mut big = work(BIG);
                    if big > limit {
                        big = big.min(work(BIG));
                    }
                    if verbose {
                        println!("{small:?} {big:?} {name}");
                    }
                    if big > limit {
                        let mut f = failed.lock().unwrap();
                        f.push(format!("{name}: 2 MB took {small:?}, 8 MB {big:?}"));
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// A name in UTF-7 as long as a header may be.
#[test]
fn header_values_scale() {
    let work = |size: usize| {
        let v = repeated("+AGI-", size);
        let raw = format!(
            "From: a@b\r\nSubject: =?utf-7?Q?{v}?=\r\nContent-Type: text/plain; name*=utf-7''{v}\r\n\
             Content-Disposition: inline; filename*0*=utf-7''{v}\r\n\r\nx"
        );
        let (_, change) = cost(&raw);
        let start = cpu();
        std::hint::black_box(mimeproc::parse(raw.as_bytes()).is_ok());
        change + (cpu() - start)
    };
    let small = work(512 << 10).max(Duration::from_millis(20));
    let big = work(2 << 20).min(work(2 << 20));
    assert!(big < small * 8, "512 KB took {small:?}, 2 MB {big:?}");
}

#[test]
fn cost_is_linear() {
    let verbose = std::env::var_os("COST_VERBOSE").is_some();
    let failed = Mutex::new(Vec::new());
    let check = |c: &Case, size: usize| {
        let (one, two) = ((c.make)(size), (c.make)(2 * size));
        let ((a1, _), (a2, cpu)) = (cost(&one), cost(&two));
        let len = two.len() as f64;
        let (per_byte, ns) = (a2 as f64 / len, cpu.as_nanos() as f64 / len);
        let growth = a2 as f64 / a1 as f64;
        if verbose {
            println!(
                "{len:<8} {per_byte:6.1} bytes/B {ns:6.0} ns/B x{growth:.1} {}",
                c.name
            );
        }
        let bigger = 2.0 * one.len() as f64;
        if per_byte > MAX_ALLOC_PER_BYTE || ns > MAX_CPU_PER_BYTE {
            failed.lock().unwrap().push(format!(
                "{}: {len} bytes took {a2} of memory and {cpu:?}",
                c.name
            ));
        } else if a2 > 4 << 20 && growth > MAX_ALLOC_GROWTH * len / bigger {
            let one = one.len();
            failed.lock().unwrap().push(format!(
                "{}: {one} bytes took {a1} of memory, {len} bytes {a2}",
                c.name
            ));
        }
    };
    // Each thread counts what it does itself.
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                let cases = cases();
                while let Some(c) = cases.get(next.fetch_add(1, Relaxed)) {
                    check(c, 32 << 10);
                    if c.big {
                        let debug = cfg!(debug_assertions);
                        check(c, if debug { 256 << 10 } else { 2 << 20 });
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
