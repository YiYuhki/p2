//! What the Go version made of files in testdata/dlp, which this one is held
//! to. `go.jsonl` has a line for each file: its texts, pictures and problems,
//! and what the scan of a mail with it reported. `differs` says what is
//! different here on purpose.
//!
//! `DLP_LIST=files DLP_OUT=out.jsonl cargo test dlp::fixtures::compare_files --
//! --ignored` compares files elsewhere with such a file (`DLP_GO`).
//! `elsewhere.jsonl` has the same for samples of other projects, which are not
//! here: `DLP_SAMPLES=directory cargo test elsewhere -- --ignored`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::extract::{inspect, Collect, Context, Deadline, Limits};
use super::memory::MemBudget;
use super::ocr::ImageKind;
use super::{picture, scan, Options, Scanner, Tools};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/dlp/");

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
struct Text {
    location: String,
    text: String,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
struct Picture {
    location: String,
    kind: String,
    #[serde(default)]
    size: Vec<usize>,
    /// Of the pixels as text recognition gets them ([`picture::prepare`]),
    /// or of the file (HEIF).
    #[serde(default)]
    sha256: String,
    /// The tenfold mean of the pixels in 4 x 4 parts: decoders round
    /// differently.
    #[serde(default)]
    grid: Vec<i32>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    need_text: bool,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
struct Found {
    detector: String,
    location: String,
    count: usize,
    #[serde(default)]
    samples: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
#[serde(default)]
struct Dump {
    file: String,
    texts: Vec<Text>,
    images: Vec<Picture>,
    problems: Vec<String>,
    encrypted: Vec<String>,
    truncated: bool,
    unknown: bool,
    /// Bytes taken of the inflate budget.
    inflated: u64,
    findings: Vec<Found>,
    uninspectable: Vec<String>,
    locked: Vec<String>,
    escalated: bool,
    /// Why some of it is different here, and what: the names of the fields.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    differs: BTreeMap<String, String>,
}

pub(crate) fn mail(name: &str, data: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(76)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    format!(
        "From: a@b\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
         Content-Type: application/octet-stream; name=\"{name}\"\r\n\
         Content-Disposition: attachment; filename=\"{name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--\r\n",
        lines.join("\r\n")
    )
    .into_bytes()
}

/// The name a file is sent with: without the 12 characters that tell it from
/// others of its name.
fn sent_as(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name.find('-') {
        Some(12) => &name[13..],
        _ => name,
    }
}

fn hash(b: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(b);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// The size of a picture and of what is prepared of it, and its pixels.
fn prepared(b: &[u8]) -> (Vec<usize>, String, Vec<i32>) {
    let size = picture::size(b).map_or(vec![], |(w, h)| vec![w, h]);
    let Ok(p) = picture::prepare(b, 60_000_000) else {
        return (size, String::new(), vec![]);
    };
    let mut r = png::Decoder::new(std::io::Cursor::new(p))
        .read_info()
        .unwrap();
    let mut pixels = vec![0; r.output_buffer_size().unwrap()];
    r.next_frame(&mut pixels).unwrap();
    let (w, h) = (r.info().width as usize, r.info().height as usize);
    let (mut sum, mut n) = ([0i64; 16], [0i64; 16]);
    for (i, p) in pixels.iter().enumerate() {
        let k = i / w * 4 / h * 4 + i % w * 4 / w;
        sum[k] += i64::from(*p);
        n[k] += 1;
    }
    let grid = sum.iter().zip(n).map(|(s, n)| (s * 10 / n.max(1)) as i32);
    ([size, vec![w, h]].concat(), hash(&pixels), grid.collect())
}

fn dump(s: &Scanner, tools: &Tools, file: &str, data: &[u8], ocr: bool) -> Dump {
    let name = sent_as(file);
    let mut d = Dump {
        file: file.into(),
        ..Default::default()
    };
    if !ocr {
        let lim = Limits::default();
        let mem = MemBudget::new(1 << 30).lease("");
        let cx = Context {
            tools,
            lim: &lim,
            deadline: &Deadline::after(std::time::Duration::from_secs(105)),
            mem: &mem,
        };
        let mut c = Collect::default();
        let all = lim.max_inflate_total;
        let mut budget = all;
        let (x, images) = inspect(&cx, "a", name, data, &mut budget, &mut c);
        let text = |(location, text)| Text { location, text };
        d.inflated = all - budget;
        d.texts = c.done.into_iter().map(text).collect();
        d.images = images
            .iter()
            .map(|i| {
                let (size, sha256, grid) = match i.kind {
                    ImageKind::Raster => prepared(&i.data),
                    ImageKind::Heif => (vec![], hash(&i.data), vec![]),
                    ImageKind::Pdf { .. } => Default::default(),
                };
                Picture {
                    size,
                    sha256,
                    grid,
                    location: i.location.clone(),
                    kind: match i.kind {
                        ImageKind::Raster => "raster",
                        ImageKind::Heif => "heif",
                        ImageKind::Pdf { .. } => "pdf",
                    }
                    .into(),
                    reason: i.reason.clone(),
                    need_text: i.kind == ImageKind::Pdf { need_text: true },
                }
            })
            .collect();
        d.problems = x.problems;
        d.encrypted = x.encrypted;
        d.truncated = !x.incomplete.is_empty();
    }
    let r = s.scan_message(&mail(name, data));
    d.escalated = !r.incomplete.is_empty();
    d.uninspectable = r.uninspectable;
    d.locked = r.encrypted;
    d.findings = r
        .findings
        .into_iter()
        .map(|f| Found {
            detector: f.detector,
            location: f.location,
            count: f.count,
            samples: f.samples,
        })
        .collect();
    d
}

/// The fields in which `ours` is not what Go found, and how.
fn compare(go: &Dump, ours: &Dump) -> BTreeMap<&'static str, String> {
    let mut out = BTreeMap::new();
    // Every text of a location, as the detectors see it.
    let texts = |d: &Dump| -> BTreeMap<String, String> {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        for t in &d.texts {
            let s = m.entry(t.location.clone()).or_default();
            s.push_str(&scan::normalize_cells(&t.text));
            s.push('\n');
        }
        m
    };
    let (a, b) = (texts(go), texts(ours));
    let lines = |s: &str| -> BTreeSet<String> {
        let blank = |c: char| c.is_whitespace() || c == scan::CELL || c == '\0';
        let line = |l: &str| {
            l.split(blank)
                .filter(|w| !w.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        };
        s.lines().map(line).filter(|l| !l.is_empty()).collect()
    };
    let empty = String::new();
    let mut missing = Vec::new();
    let mut more = Vec::new();
    for loc in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let (x, y) = (a.get(loc).unwrap_or(&empty), b.get(loc).unwrap_or(&empty));
        if x.trim() == y.trim() {
            continue;
        }
        let (x, y) = (lines(x), lines(y));
        missing.extend(x.difference(&y).map(|l| format!("{loc}: {l:?}")));
        more.extend(y.difference(&x).map(|l| format!("{loc}: {l:?}")));
    }
    let short = |v: &[String]| {
        let shown: Vec<_> = v
            .iter()
            .take(3)
            .map(|l| l.chars().take(300).collect::<String>())
            .collect();
        format!("{} [{}]", v.len(), shown.join(" | "))
    };
    // (The parts of a mail are called otherwise here.)
    let all = |m: &BTreeMap<String, String>| lines(&m.values().cloned().collect::<String>());
    if !missing.is_empty() && all(&a).is_subset(&all(&b)) {
        out.insert(
            "locations",
            format!("lack {}, more {}", short(&missing), short(&more)),
        );
    } else if !missing.is_empty() {
        out.insert(
            "texts",
            format!("lack {}, more {}", short(&missing), short(&more)),
        );
    } else if !more.is_empty() {
        out.insert("more_text", short(&more));
    }
    let mut set = |what, a: BTreeSet<String>, b: BTreeSet<String>| {
        if a != b {
            let only = |a: &BTreeSet<String>, b: &BTreeSet<String>| {
                short(&a.difference(b).cloned().collect::<Vec<_>>())
            };
            out.insert(
                what,
                format!("Go only {}, here only {}", only(&a, &b), only(&b, &a)),
            );
        }
    };
    // (Go adds a line for the whole mail when it escalates.)
    let whole = |l: &&String| !l.starts_with("첨부 검사 한도(");
    let of = |v: &[String]| v.iter().filter(whole).cloned().collect::<BTreeSet<_>>();
    // (The same pixels, or nearly.)
    let mut theirs = go.images.clone();
    for p in &mut theirs {
        let near = |q: &&Picture| {
            let close = q.grid.iter().zip(&p.grid).all(|(a, b)| (a - b).abs() <= 20);
            q.location == p.location && close
        };
        if let Some(q) = ours.images.iter().find(near) {
            (p.sha256, p.grid) = (q.sha256.clone(), q.grid.clone());
        }
    }
    let debug = |v: &[Picture]| v.iter().map(|p| format!("{p:?}")).collect::<BTreeSet<_>>();
    set("images", debug(&theirs), debug(&ours.images));
    set("problems", of(&go.problems), of(&ours.problems));
    set("encrypted", of(&go.encrypted), of(&ours.encrypted));
    set(
        "uninspectable",
        of(&go.uninspectable),
        of(&ours.uninspectable),
    );
    set("locked", of(&go.locked), of(&ours.locked));
    let found = |v: &[Found]| {
        v.iter()
            .map(|f| format!("{} {} in {}", f.count, f.detector, f.location))
            .collect::<BTreeSet<_>>()
    };
    let count = |v: &[Found]| {
        let mut v: Vec<_> = v.iter().map(|f| (f.detector.clone(), f.count)).collect();
        v.sort();
        v
    };
    let what = if count(&go.findings) == count(&ours.findings) {
        "finding_locations"
    } else {
        "findings"
    };
    set(what, found(&go.findings), found(&ours.findings));
    if go.inflated.abs_diff(ours.inflated) > go.inflated / 10 + 1000 {
        let n = (go.inflated, ours.inflated);
        out.insert("inflated", format!("Go {}, here {}", n.0, n.1));
    }
    if go.escalated != ours.escalated {
        out.insert("escalated", format!("{}", ours.escalated));
    }
    out
}

fn scanner(ocr: bool) -> (Scanner, Tools) {
    let mut opts = Options {
        combine_pii: true,
        ..Default::default()
    };
    opts.ocr.enabled = ocr;
    // (Without optimizations, next to other tests, some take half a minute.)
    opts.parsers.timeout = std::time::Duration::from_secs(100);
    opts.scan_timeout = std::time::Duration::from_secs(600);
    let mut tools = Tools::new(&opts);
    // Every picture is wanted for the list.
    tools.ocr.enabled = true;
    tools.ocr.max_images = 200;
    tools.ocr.min_pixels = 0;
    (Scanner::new(opts).unwrap(), tools)
}

fn read(path: &str) -> Vec<Dump> {
    let s = std::fs::read_to_string(path).unwrap();
    s.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
#[ignore = "compares the files of DLP_GO"]
fn compare_files() {
    use std::io::Write;
    let Ok(go) = std::env::var("DLP_GO") else {
        return;
    };
    let ocr = std::env::var_os("DLP_OCR").is_some();
    let (s, tools) = scanner(ocr);
    let mut out = std::fs::File::create(std::env::var("DLP_OUT").unwrap()).unwrap();
    for g in read(&go) {
        let Ok(data) = std::fs::read(&g.file) else {
            continue;
        };
        let ours = dump(&s, &tools, &g.file, &data, ocr);
        let diff = compare(&g, &ours);
        let line = serde_json::json!({"file": g.file, "diff": diff});
        writeln!(out, "{line}").unwrap();
    }
}

/// The files under a directory.
fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let kind = e.file_type().unwrap();
        if kind.is_dir() {
            walk(&e.path(), out);
        } else if kind.is_file() {
            out.push(e.path());
        }
    }
}

/// Samples of other projects, known by their hash, are read as Go read them.
#[test]
#[ignore = "needs the samples in DLP_SAMPLES"]
fn elsewhere() {
    let Ok(dir) = std::env::var("DLP_SAMPLES") else {
        return;
    };
    let (s, tools) = scanner(false);
    let mut files = Vec::new();
    walk(dir.as_ref(), &mut files);
    let files: BTreeMap<String, _> = files
        .into_iter()
        .map(|f| (hash(&std::fs::read(&f).unwrap()), f))
        .collect();
    let list = std::fs::read_to_string(format!("{DIR}elsewhere.jsonl")).unwrap();
    let (mut n, mut failed) = (0, Vec::new());
    for l in list.lines() {
        let g: Dump = serde_json::from_str(l).unwrap();
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        let Some(f) = files.get(v["sha256"].as_str().unwrap()) else {
            println!("{} is not there", g.file);
            continue;
        };
        n += 1;
        let ours = dump(&s, &tools, &g.file, &std::fs::read(f).unwrap(), false);
        for (what, how) in compare(&g, &ours) {
            if g.differs.contains_key(what) {
                continue; // (as far as 7-Zip here has the codecs)
            }
            failed.push(format!("{}: {what}: {how}", g.file));
        }
    }
    println!("{n} samples compared");
    assert!(n > 0 && failed.is_empty(), "{}", failed.join("\n"));
}

/// Every file is read as Go read it, but for what `differs` says.
#[test]
fn same_as_go() {
    let (s, tools) = scanner(false);
    let check = |g: &Dump| -> Vec<String> {
        let data = std::fs::read(format!("{DIR}{}", g.file)).unwrap();
        let diff = compare(g, &dump(&s, &tools, &g.file, &data, false));
        let new = diff.iter().filter(|(k, _)| !g.differs.contains_key(**k));
        let gone = g.differs.keys().filter(|k| !diff.contains_key(k.as_str()));
        new.map(|(what, how)| format!("{}: {what}: {how}", g.file))
            .chain(gone.map(|what| format!("{}: {what} is the same now", g.file)))
            .collect()
    };
    let mut all = read(&format!("{DIR}go.jsonl"));
    assert!(all.len() > 400);
    // Debian and Ubuntu ship the RAR codecs apart (7zip-rar).
    let formats = std::process::Command::new("7z").arg("i").output();
    let able = |o: std::process::Output| {
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        out.lines().any(|l| l.ends_with(" Rar5"))
    };
    if !formats.is_ok_and(able) {
        all.retain(|g| !g.file.ends_with(".rar"));
    }
    // Those of Ubuntu 24.04 (23.01) crash on some solid ones.
    let crashes = |g: &Dump| {
        let mut c = std::process::Command::new("7z");
        c.args(["t", "-p"]).arg(format!("{DIR}{}", g.file));
        c.output().is_ok_and(|o| o.status.code().is_none())
    };
    all.retain(|g| !g.file.ends_with(".rar") || !crashes(g));
    let failed: Vec<String> = std::thread::scope(|t| {
        let parts = (0..4).map(|k| {
            let (all, check) = (&all, &check);
            t.spawn(move || {
                all.iter()
                    .skip(k)
                    .step_by(4)
                    .flat_map(check)
                    .collect::<Vec<_>>()
            })
        });
        let parts: Vec<_> = parts.collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    let shown = failed[..failed.len().min(30)].join("\n");
    assert!(failed.is_empty(), "{} in all\n{shown}", failed.len());
}
