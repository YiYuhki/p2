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
    let mut o = Options {
        ocr: OcrOptions {
            enabled: true,
            command,
            ..Default::default()
        },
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
    let run = |b: &[u8]| {
        child::prepare(
            &pool,
            b,
            (0, picture::size(b).unwrap_or_default()),
            60_000_000,
            &mem,
            &dl,
        )
    };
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
        (
            "a frame larger than its picture",
            b"GIF89a\x02\0\x02\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\xff\xff\xff\xff\0\x02\x03D\x02\x05\0;",
        ),
    ] {
        let start = Instant::now();
        assert!(run(b).is_err(), "{what}");
        assert!(start.elapsed() < Duration::from_secs(30), "{what}");
    }
    assert!(!run(&gray(3000, 2000, 128)).unwrap().is_empty());

    // As many pages as fit, whose directories are the largest there are and
    // overlap: each is 12 bytes after the last one.
    let mut b = b"II*\0\x08\0\0\0".to_vec();
    b.resize(2 << 20, 0);
    for i in 0..5000usize {
        b[8 + 12 * i..][..2].copy_from_slice(&[0xff, 0xff]);
        let next = (8 + 12 * (i as u32 + 1)).to_le_bytes();
        b[10 + 12 * (i + 0xffff)..][..4].copy_from_slice(&next);
    }
    let start = Instant::now();
    let pages = picture::pages(&b);
    assert!(pages.more && pages.sizes.len() < 10);
    assert!(start.elapsed() < Duration::from_secs(1));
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
    // A program that fails has not unpacked everything.
    for (what, end, why, limit) in [
        ("damaged", "exit 2", "압축 해제 실패", false),
        ("no memory", "exit 8", "한도 초과", true),
        ("killed", "kill -9 $$", "한도 초과", true),
        (
            "cut short",
            "truncate -s 200M \"$out/zz.bin\"; exit 2",
            "압축 해제 한도 초과",
            true,
        ),
    ] {
        let rep = scan_with(&seven_zip(ENTRY, 0, &format!("{RRN}\n{end}")), 30);
        assert_eq!(
            rrn_at(&rep).len(),
            usize::from(what != "cut short"),
            "{what}: {rep:?}"
        );
        assert_eq!(!rep.incomplete.is_empty(), limit, "{what}: {rep:?}");
        assert!(rep.uninspectable.join(" ").contains(why), "{what}: {rep:?}");
    }
    let rep = scan_with(&seven_zip(ENTRY, 0, &format!("{RRN}\nexit 1")), 30);
    assert!(rep.uninspectable.is_empty(), "only a warning: {rep:?}");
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

/// 7-Zip reads Zstandard from version 24 on. (The Go version refused the
/// listing, in which the file has no name.)
#[test]
fn zstandard_streams() {
    let Some(program) = find_program("7z") else {
        return;
    };
    let formats = std::process::Command::new(program).arg("i").output();
    let able = String::from_utf8_lossy(&formats.unwrap().stdout).contains("zstd");
    let read = |name: &str| {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/dlp/zstd/");
        let data = std::fs::read(format!("{dir}{name}")).unwrap();
        scan(Options::default(), name, &data)
    };
    if !able {
        let rep = read("t.csv.zst");
        assert_eq!(rep.uninspectable.len(), 1, "{rep:?}");
        return;
    }
    for (name, at) in [
        ("t.csv.zst", "첨부 t.csv.zst > t.csv"),
        ("t.tar.zst", "첨부 t.tar.zst > t.tar > a.csv"),
        ("two.csv.zst", "첨부 two.csv.zst > two.csv"),
    ] {
        let rep = read(name);
        assert_eq!(rrn_at(&rep), [at], "{rep:?}");
        assert!(rep.uninspectable.is_empty(), "{rep:?}");
    }
    let rep = read("bomb.bin.zst");
    assert!(!rep.incomplete.is_empty(), "{rep:?}");
    let rep = read("cut.txt.zst");
    assert!(!rep.uninspectable.is_empty(), "{rep:?}");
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

/// A TIFF file with a page of each width, 100 high; `last` follows the last.
fn tiff(widths: &[u32], last: Option<u32>) -> Vec<u8> {
    let mut b = b"II*\0\x08\0\0\0".to_vec();
    for (i, &w) in widths.iter().enumerate() {
        let tags = [
            (256, w),
            (257, 100),
            (258, 8),
            (262, 1),
            (273, 0),
            (278, 100),
            (279, 100 * w),
        ];
        let data = b.len() as u32 + 2 + 12 * tags.len() as u32 + 4;
        b.extend((tags.len() as u16).to_le_bytes());
        for (tag, v) in tags {
            b.extend((tag as u16).to_le_bytes());
            b.extend(b"\x04\0\x01\0\0\0");
            b.extend(if tag == 273 { data } else { v }.to_le_bytes());
        }
        let next = if i + 1 < widths.len() {
            data + 100 * w
        } else {
            last.unwrap_or(0)
        };
        b.extend(next.to_le_bytes());
        b.resize(b.len() + 100 * w as usize, i as u8);
    }
    b
}

#[test]
fn every_page_of_a_fax_is_read() {
    let s = Script::new("cat >/dev/null; echo '주민번호 900101-1234567'");
    let run = |b: &[u8], max_images| {
        let mut o = with_ocr(s.command());
        o.ocr.max_images = max_images;
        scan(o, "a.tif", b)
    };
    let pages = [
        "첨부 a.tif > 페이지 1 (OCR)",
        "첨부 a.tif > 페이지 2 (OCR)",
        "첨부 a.tif > 페이지 3 (OCR)",
    ];
    let rep = run(&tiff(&[200, 201, 202], None), 3);
    assert_eq!(rrn_at(&rep), pages);
    assert!(rep.uninspectable.is_empty(), "{rep:?}");
    // One page is called as the file.
    assert_eq!(rrn_at(&run(&tiff(&[200], None), 3)), ["첨부 a.tif (OCR)"]);
    // More than are read.
    let rep = run(&tiff(&[200, 201, 202], None), 2);
    assert_eq!(rrn_at(&rep), pages[..2]);
    assert_eq!(
        rep.uninspectable,
        ["이미지 3개 중 2개만 OCR 검사 (한도 초과)"]
    );
    // Back to the first page, and to where there is none.
    let rep = run(&tiff(&[200, 201], Some(8)), 3);
    assert_eq!(
        (rrn_at(&rep), rep.uninspectable.len()),
        (pages[..2].to_vec(), 0)
    );
    let rep = run(&tiff(&[200, 201], Some(1 << 30)), 3);
    assert_eq!(rrn_at(&rep), pages[..2]);
    assert_eq!(
        rep.uninspectable,
        ["첨부 a.tif: 이미지 3페이지 중 1페이지 해석 실패"]
    );
    // Pages of nothing but icons, and without text recognition.
    let rep = run(&tiff(&[20; 1500], None), 3);
    assert_eq!(
        rep.uninspectable,
        ["첨부 a.tif: 이미지의 앞 1000페이지만 검사 (한도 초과)"]
    );
    for (b, n) in [(tiff(&[20, 21], None), 0), (tiff(&[20, 300], None), 1)] {
        assert_eq!(scan(Options::default(), "a.tif", &b).uninspectable.len(), n);
    }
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
        // The camera was held on its side.
        ("rrn-turned.jpg", "첨부 rrn-turned.jpg (OCR)"),
        ("rrn-turned.webp", "첨부 rrn-turned.webp (OCR)"),
        ("rrn-page3.tif", "첨부 rrn-page3.tif > 페이지 3 (OCR)"),
    ] {
        let rep = scan(with_ocr(String::new()), f, &file(f));
        assert_eq!(rrn_at(&rep), [want], "{rep:?}");
        assert!(rep.uninspectable.is_empty(), "{rep:?}");
    }
    if find_program("heif-convert").is_some() {
        // (Turned by the program, not once more here.)
        let mut o = with_ocr(String::new());
        o.ocr.convert.heif_command = String::new();
        let rep = scan(o, "a.heic", &file("rrn-turned.heic"));
        assert_eq!(rrn_at(&rep), ["첨부 a.heic (OCR)"], "{rep:?}");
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

/// An old Excel file with these records.
fn xls(records: &[Vec<u8>]) -> Vec<u8> {
    let b = records.concat();
    super::ole::tests::ole_file(&[("Workbook", Some(&b))], &|_| {})
}

#[test]
fn numbers_in_old_spreadsheets_are_read() {
    use super::xls::tests::{number, record, shared, start, strings};
    let found = |heads: &[&str], rows: &[[f64; 2]]| {
        let mut b = vec![start(), strings(heads), start()];
        b.extend((0..2).map(|i| shared(0, i, i.into())));
        for (r, row) in (1..).zip(rows) {
            b.extend((0..2).map(|i| number(r, i, row[usize::from(i)])));
        }
        let rep = scan(Options::default(), "a.xls", &xls(&b));
        assert!(rep.uninspectable.is_empty(), "{rep:?}");
        let of = rep.findings.into_iter().map(|f| (f.detector, f.count));
        of.collect::<Vec<_>>()
    };
    let rrn = [[1.0, 9001011234568.0], [2.0, 8503152345679.0]];
    assert_eq!(
        found(&["번호", "주민등록번호"], &rrn[..1]),
        [("kr_rrn".into(), 1)]
    );
    // The headings of the columns count, as in .xlsx.
    assert_eq!(found(&["금액", "주문번호"], &rrn[..1]), []);
    let phones: Vec<_> = (0..6)
        .map(|i| [f64::from(i), 1012345678.0 + f64::from(i)])
        .collect();
    assert_eq!(
        found(&["번호", "휴대폰"], &phones),
        [("kr_mobile".into(), 6)]
    );
    assert_eq!(found(&["번호", "자산번호"], &phones), []);
    // One that needs a password.
    let rep = scan(
        Options::default(),
        "a.xls",
        &xls(&[start(), record(0x2F, &[0; 6])]),
    );
    assert_eq!(rep.encrypted, ["첨부 a.xls: 암호가 설정된 문서"]);
    for (stream, mut b, at) in [
        ("WordDocument", vec![0xec, 0xa5], 11),
        ("Current User", vec![0; 2], 12),
    ] {
        b.resize(64, 0);
        let clear = super::ole::tests::ole_file(&[(stream, Some(&b))], &|_| {});
        b[at..at + 4].copy_from_slice(&if at == 11 {
            [1, 0, 0, 0]
        } else {
            [0xdf, 0xc4, 0xd1, 0xf3]
        });
        let locked = super::ole::tests::ole_file(&[(stream, Some(&b))], &|_| {});
        let of = |b: &[u8]| scan(Options::default(), "a", b).encrypted.len();
        assert_eq!((of(&clear), of(&locked)), (0, 1), "{stream}");
    }
}

#[test]
fn what_is_left_out_is_reported() {
    let problems = |o, name: &str, b: &[u8]| {
        let rep = scan(o, name, b);
        (rep.findings.len(), rep.uninspectable)
    };
    let rrn = "주민등록번호: 900101-1234568\n".repeat(3000);
    let plain = |name, b: &[u8]| problems(Options::default(), name, b);
    // A damaged file is read up to there; zeros that fill a block are not
    // damage.
    let z = miniz(rrn.as_bytes(), true);
    let cut = "첨부 a.txt.gz > a.txt: 압축 해제 실패 (일부 검사 불가)";
    assert_eq!(plain("a.txt.gz", &z), (1, vec![]));
    assert_eq!(
        plain("a.txt.gz", &[&z[..], &[0; 700]].concat()),
        (1, vec![])
    );
    assert_eq!(plain("a.txt.gz", &z[..z.len() - 20]), (1, vec![cut.into()]));
    assert_eq!(
        plain("a.txt.gz", &[&z[..], b"rest"].concat()),
        (1, vec![cut.into()])
    );
    // Files of a kind nobody knows are files, and a second archive is seen.
    let tar = tar_of(1, &|_| "a.txt".into(), rrn.as_bytes());
    let of_kind = |kind| {
        let mut b = tar.clone();
        b[156] = kind;
        b[148..156].fill(b' ');
        let sum: u32 = b[..512].iter().map(|&b| u32::from(b)).sum();
        b[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        plain("a.tar", &b)
    };
    assert_eq!((of_kind(b'0'), of_kind(b'7')), ((1, vec![]), (1, vec![])));
    assert_eq!((of_kind(b'Q'), of_kind(b'V')), ((1, vec![]), (0, vec![])));
    let two = [&tar_of(1, &|_| "b.txt".into(), b"b")[..], &tar].concat();
    let (_, said) = plain("a.tar", &two);
    assert_eq!(
        said,
        ["첨부 a.tar: tar 파일 끝 뒤에 다른 데이터가 있음 (검사 불가)"]
    );
    let (_, said) = plain("a.hwp", &hwp(&hwp_para(100)));
    assert_eq!(said, ["첨부 a.hwp: 손상된 HWP 본문 (일부 검사 불가)"]);
    // Photos, without text recognition.
    let heic = b"\0\0\0\x18ftypheic\0\0\0\0heicmif1";
    let (_, said) = plain("a.heic", heic);
    assert_eq!(said, ["첨부 a.heic: 이미지 (OCR 비활성화로 검사 불가)"]);
}

#[test]
fn icons_do_not_crowd_out_pictures() {
    let bmp = |w: u32, h: u32, c: u32| {
        let mut b = b"BM\0\0\0\0\0\0\0\0\x36\0\0\0\x28\0\0\0".to_vec();
        for n in [w, h, 1 | 24 << 16, 0, 0, 0, 0, 0, 0] {
            b.extend(n.to_le_bytes());
        }
        b.resize(
            b.len() + (w * 3).next_multiple_of(4) as usize * h as usize,
            0xff,
        );
        b[54..58].copy_from_slice(&c.to_le_bytes());
        b
    };
    let files = |icons: u32, same: u32, own: u32| {
        let icons = (0..icons).map(|i| bmp(16, 16, i));
        let same = (0..same).map(|_| bmp(200, 100, 0));
        let all = icons.chain(same).chain((1..=own).map(|i| bmp(200, 100, i)));
        let all: Vec<_> = all.collect();
        let mut tar = Vec::new();
        for (i, b) in all.iter().enumerate() {
            let one = tar_of(1, &|_| format!("{i}.bmp"), b);
            tar.extend(&one[..one.len() - 1024]);
        }
        tar.resize(tar.len() + 1024, 0);
        scan(Options::default(), "a.tar", &tar).uninspectable
    };
    // (Without text recognition, each picture that would be read is listed.)
    assert_eq!(files(250, 250, 5).len(), 1 + 5);
    let many = files(10, 10, 250);
    let last = "첨부 a.tar > 219.bmp: 첨부당 이미지 200개 초과 (이 이미지부터 미검사)";
    assert_eq!(many.len(), 200 + 1);
    assert!(many.contains(&last.to_string()), "{many:?}");
}

// ---- hostile files ----
// (Those of ZIP, office documents, text and mail are in tests/dlp_cost.rs.)

struct Hostile {
    file: &'static str,
    what: &'static str,
    /// n and 4n are tried; 0: one size.
    n: usize,
    make: Box<dyn Fn(usize) -> Vec<u8>>,
    /// Some of the larger one stays unread, which escalates; None where Go
    /// and this parser get differently far.
    escalates: Option<bool>,
}

fn deflated(b: &[u8]) -> Vec<u8> {
    miniz(b, false)
}

fn miniz(b: &[u8], gzip: bool) -> Vec<u8> {
    use std::io::Write;
    if gzip {
        let mut w = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        w.write_all(b).unwrap();
        return w.finish().unwrap();
    }
    let mut w = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
    w.write_all(b).unwrap();
    w.finish().unwrap()
}

fn hwp(section: &[u8]) -> Vec<u8> {
    let mut head = vec![0; 256];
    head[..17].copy_from_slice(b"HWP Document File");
    head[36] = 1;
    let streams: [(&str, Option<&[u8]>); 2] = [
        ("FileHeader", Some(&head)),
        ("BodyText/Section0", Some(&deflated(section))),
    ];
    super::ole::tests::ole_file(&streams, &|_| {})
}

fn hwp_para(size: u32) -> Vec<u8> {
    let mut b = (0x43u32 | 0xfff << 20).to_le_bytes().to_vec();
    b.extend(size.to_le_bytes());
    b.extend("가".encode_utf16().flat_map(u16::to_le_bytes));
    b
}

fn tar_of(n: usize, name: &dyn Fn(usize) -> String, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut put = |name: &str, kind: u8, data: &[u8]| {
        let mut h = [0u8; 512];
        let short = &name.as_bytes()[..name.len().min(100)];
        h[..short.len()].copy_from_slice(short);
        h[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        out.extend(h);
        out.extend(data);
        out.resize(out.len().next_multiple_of(512), 0);
    };
    for i in 0..n {
        let name = name(i);
        if name.len() > 100 {
            put("././@LongLink", b'L', &[name.as_bytes(), b"\0"].concat());
        }
        put(&name, b'0', data);
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn hostile() -> Vec<Hostile> {
    let mut out: Vec<Hostile> = Vec::new();
    let mut add = |file, what, n, escalates: Option<bool>, make: Box<dyn Fn(usize) -> Vec<u8>>| {
        out.push(Hostile {
            file,
            what,
            n,
            make,
            escalates,
        })
    };
    let (no, yes) = (Some(false), Some(true));
    // Old Excel files
    {
        use super::xls::tests::{cell, record, shared, start, strings};
        let text = "가나다라마바사아자차카타파하가나다라마바사";
        add(
            "a.xls",
            "one string everywhere, far apart",
            60_000,
            yes,
            Box::new(move |n| {
                let cells = (0..n).map(|i| shared(i as u16, 64, 0));
                let head = [start(), strings(&[text])];
                xls(&head.into_iter().chain(cells).collect::<Vec<_>>())
            }),
        );
        add(
            "a.xls",
            "long numbers",
            100,
            no,
            Box::new(|n| {
                let row = cell(0x00BD, 0, 0, &b"\xd1\x5a\x33\x3f\0\0".repeat(1300));
                xls(&[start(), row.repeat(n)])
            }),
        );
        add(
            "a.xls",
            "empty strings",
            1 << 20,
            no,
            Box::new(|n| {
                let more = record(0x003C, &[0; 8000]).repeat(n / 8000);
                xls(&[start(), strings(&[]), more])
            }),
        );
    }
    // tar, gzip, bzip2
    add(
        "a.tar",
        "many entries",
        700,
        no,
        Box::new(|n| tar_of(n, &|i| format!("{i}.txt"), b"x")),
    );
    add(
        "a.tar",
        "long names",
        3,
        no,
        Box::new(|n| {
            tar_of(
                n,
                &|i| format!("{i}{}", "n".repeat(200_000)),
                b"\0\x01\x02\xff",
            )
        }),
    );
    add(
        "a.tar",
        "a size past the end",
        0,
        None,
        Box::new(|_| {
            let mut b = tar_of(1, &|_| "a.txt".into(), b"x");
            b[124..136].copy_from_slice(b"77777777777\0");
            b[148..156].fill(b' ');
            let sum: u32 = b[..512].iter().map(|&b| u32::from(b)).sum();
            b[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            b
        }),
    );
    add(
        "a.gz",
        "many members",
        2000,
        no,
        Box::new(|n| miniz(b"a b\n", true).repeat(n)),
    );
    add(
        "a.bin.gz",
        "a bomb",
        9 << 20,
        yes,
        Box::new(|n| miniz(&vec![0; n], true)),
    );
    add(
        "a.zip.gz",
        "a zip directory of nothing",
        27_000,
        yes,
        Box::new(|n| {
            let entry = [b"PK\x01\x02".as_slice(), &[0; 42]].concat();
            miniz(&[b"PK\x03\x04".as_slice(), &entry.repeat(n)].concat(), true)
        }),
    );
    // HWP, doc, xls
    add(
        "a.hwp",
        "records",
        8000,
        no,
        Box::new(|n| hwp(&hwp_para(2).repeat(n))),
    );
    add(
        "a.hwp",
        "a record of 4 GB",
        0,
        no,
        Box::new(|_| hwp(&hwp_para(u32::MAX))),
    );
    add(
        "a.hwp",
        "a bomb",
        0,
        yes,
        Box::new(|_| hwp(&vec![0; 40 << 20])),
    );
    add(
        "a.doc",
        "streams",
        130,
        no,
        Box::new(|n| {
            let names: Vec<String> = (0..n).map(|i| i.to_string()).collect();
            let data: &[u8] = b"abcdefgh";
            let s: Vec<_> = names.iter().map(|n| (n.as_str(), Some(data))).collect();
            super::ole::tests::ole_file(&s, &|_| {})
        }),
    );
    add(
        "a.doc",
        "streams of 4 GB",
        0,
        None,
        Box::new(|_| {
            super::ole::tests::ole_file(&[("a", Some(b"abcdefgh"))], &|d| d[248..252].fill(0xff))
        }),
    );
    add(
        "a.doc",
        "directories in each other",
        0,
        None,
        Box::new(|_| {
            const N: usize = 20_000;
            let name = "d".repeat(30);
            super::ole::tests::ole_file(&vec![(name.as_str(), None); N], &|d| {
                for i in 1..N {
                    d[128 * i + 72..][..4].fill(0xff);
                    d[128 * i + 76..][..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
                }
            })
        }),
    );
    // PDF
    const FONT: &str = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
    const CID: &str =
        "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /ToUnicode 6 0 R \
                       /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 >>] >>";
    const SHOWN: &str = "BT /F1 10 Tf 50 700 Td (abc) Tj ET";
    fn with_xref(xref: &str) -> Vec<u8> {
        let head = format!(
            "%PDF-1.5\n1 0 obj\n<< /Type /Catalog >>\nendobj\n{}",
            "%\n".repeat(50)
        );
        format!("{head}{xref}\nstartxref\n{}\n%%EOF\n", head.len()).into_bytes()
    }
    fn codes(n: usize) -> String {
        format!("BT /F1 10 Tf <{}> Tj ET", "41".repeat(n))
    }
    for (what, xref) in [
        ("a cross-reference table of 400 million",
         "xref\n400000000 1\n0000000009 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>"),
        ("a cross-reference stream of 4 billion",
         "9 0 obj\n<< /Type /XRef /Size 4000000000 /W [1 4 1] /Root 1 0 R /Length 6 >>\nstream\nabcdef\nendstream\nendobj"),
        ("cross-reference fields of 4 GB",
         "9 0 obj\n<< /Type /XRef /Size 2 /W [1 4000000000 1] /Root 1 0 R /Length 6 >>\nstream\nabcdef\nendstream\nendobj"),
    ] {
        add("a.pdf", what, 0, None, Box::new(move |_| with_xref(xref)));
    }
    for (what, map) in [
        ("characters declared", "9000000000 beginbfchar endbfchar"),
        ("ranges declared", "9000000000 beginbfrange endbfrange"),
    ] {
        add(
            "a.pdf",
            what,
            0,
            None,
            Box::new(move |_| pdf_page(SHOWN.as_bytes(), CID, map.as_bytes())),
        );
    }
    add(
        "a.pdf",
        "operands",
        1 << 20,
        None,
        Box::new(|n| pdf_page("1 ".repeat(n).as_bytes(), FONT, b"")),
    );
    add(
        "a.pdf",
        "one array",
        1 << 20,
        None,
        Box::new(|n| pdf_page(format!("[{}", "1 ".repeat(n)).as_bytes(), FONT, b"")),
    );
    add(
        "a.pdf",
        "open strings",
        50_000,
        None,
        Box::new(|n| pdf_page("(".repeat(n).as_bytes(), FONT, b"")),
    );
    add(
        "a.pdf",
        "open dictionaries",
        50_000,
        None,
        Box::new(|n| pdf_page("<<".repeat(n).as_bytes(), FONT, b"")),
    );
    add(
        "a.pdf",
        "code spaces for each character",
        3000,
        None,
        Box::new(|n| {
            let spaces: String = (0..n).map(|i| format!("<f{i:07x}> <f{i:07x}> ")).collect();
            let map = format!(
                "begincodespacerange {spaces}endcodespacerange 1 beginbfchar <41> <0041> endbfchar"
            );
            pdf_page(codes(n).as_bytes(), CID, map.as_bytes())
        }),
    );
    add(
        "a.pdf",
        "ranges for each character",
        3000,
        None,
        Box::new(|n| {
            let ranges: String = (0..n)
                .map(|i| format!("<f{i:07x}> <f{i:07x}> <0041> "))
                .collect();
            let map = format!(
                "1 begincodespacerange <00> <ff> endcodespacerange beginbfrange {ranges}endbfrange"
            );
            pdf_page(codes(100 * n).as_bytes(), CID, map.as_bytes())
        }),
    );
    add(
        "a.pdf",
        "long texts for one character",
        700,
        yes,
        Box::new(|n| {
            let map = format!("1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <41> <{}> endbfchar",
                          "0041".repeat(20 * n));
            pdf_page(codes(4 * n).as_bytes(), CID, map.as_bytes())
        }),
    );
    add(
        "a.pdf",
        "widths",
        7000,
        no,
        Box::new(|n| {
            let w = "1 4000000000 5 ".repeat(n);
            let font = format!("<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts \
                            [<< /Type /Font /Subtype /CIDFontType2 /W [{w}] >>] >>");
            pdf_page(SHOWN.as_bytes(), &font, b"")
        }),
    );
    add(
        "a.pdf",
        "strings shown",
        7000,
        no,
        Box::new(|n| {
            let shown = "1 0 Td [(9) 5 (1)] TJ q ".repeat(n);
            pdf_page(format!("BT /F1 10 Tf {shown}ET").as_bytes(), FONT, b"")
        }),
    );
    add(
        "a.pdf",
        "a form that draws itself",
        0,
        no,
        Box::new(|_| pdf_page(format!("{SHOWN} /X Do").as_bytes(), FONT, b"/X Do /X Do")),
    );
    add(
        "a.pdf",
        "images without an end",
        3000,
        None,
        Box::new(|n| {
            [
                b"%PDF-1.4\n".to_vec(),
                b" obj << /Subtype /Image >> stream\n".repeat(n),
            ]
            .concat()
        }),
    );
    add(
        "a.pdf",
        "nothing but streams",
        80,
        None,
        Box::new(|n| {
            [
                b"%PDF-1.4\n".to_vec(),
                [b" obj /Subtype".to_vec(), b"stream".repeat(500)]
                    .concat()
                    .repeat(n),
            ]
            .concat()
        }),
    );
    // Pictures
    add(
        "a.heic",
        "nothing",
        0,
        None,
        Box::new(|_| b"\0\0\0\x18ftypheic\0\0\0\0heicmif1".to_vec()),
    );
    add(
        "a.png",
        "chunks",
        20_000,
        None,
        Box::new(|n| {
            let mut b = gray(60, 30, 9);
            b.truncate(33);
            b.extend(b"\0\0\0\0tEXt\0\0\0\0".repeat(n));
            b
        }),
    );
    add(
        "a.gif",
        "pictures",
        5000,
        None,
        Box::new(|n| {
            let mut b = b"GIF89a\x40\0\x40\0\x80\0\0\0\0\0\xff\xff\xff".to_vec();
            b.extend(b",\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0".repeat(n));
            b
        }),
    );
    // 7-Zip
    if find_program("7z").is_some() {
        add(
            "a.7z",
            "nesting",
            2,
            yes,
            Box::new(|n| nested_7z(n.min(7)).unwrap()),
        );
    }
    out
}

/// Four times the size takes about four times as long, and no file longer
/// than the parsers may take, or the scan.
#[test]
fn hostile_files_cost_little() {
    const SLOW: u32 = if cfg!(debug_assertions) { 10 } else { 1 };
    let with = |scan_timeout| {
        let mut o = with_ocr("true".into());
        o.scan_timeout = scan_timeout;
        o.parsers.memory_mb = 256;
        o.parsers.timeout = Duration::from_secs(3);
        o.limits.max_inflate = 32 << 20;
        o.limits.max_inflate_total = 64 << 20;
        Scanner::new(o).unwrap()
    };
    let (s, hurried) = (
        with(Duration::from_secs(60) * SLOW),
        with(Duration::from_millis(50)),
    );
    let scan = |s: &Scanner, msg: &[u8]| {
        let start = Instant::now();
        let rep = s.scan_message(msg);
        (rep, start.elapsed())
    };
    let mut failed = Vec::new();
    for h in hostile() {
        let small = mail(h.file, &(h.make)(h.n));
        let big = if h.n > 0 {
            mail(h.file, &(h.make)(4 * h.n))
        } else {
            small.clone()
        };
        let what = format!("{}: {} ({} bytes)", h.file, h.what, big.len());
        let mut tries = 0;
        let (rep, took) = loop {
            let (_, one) = scan(&s, &small);
            let (rep, took) = scan(&s, &big);
            // (Other work on the machine may have slowed one of them down.)
            tries += 1;
            if took <= 8 * one + Duration::from_millis(100) * SLOW {
                break (rep, took);
            }
            if tries == 3 {
                failed.push(format!("{what}: {took:?}, a quarter of it {one:?}"));
                break (rep, took);
            }
        };
        println!(
            "{took:>12?} {:5} {what}: {:.200?}",
            !rep.incomplete.is_empty(),
            rep.uninspectable
        );
        if h.escalates == Some(rep.incomplete.is_empty()) {
            failed.push(format!("{what}: incomplete {:.300?}", rep.incomplete));
        }
        if took > Duration::from_secs(4) * SLOW {
            failed.push(format!("{what}: {took:?}"));
        }
        if rep.uninspectable.iter().map(String::len).sum::<usize>() > 1 << 20 {
            failed.push(format!("{what}: a megabyte of problems"));
        }
        if took > Duration::from_millis(200) * SLOW {
            let (rep, took) = scan(&hurried, &big);
            if took > Duration::from_millis(400) * SLOW || rep.incomplete.is_empty() {
                failed.push(format!(
                    "{what}: {took:?} with 50 ms, {:.300?}",
                    rep.incomplete
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
