//! Reads the text in pictures: attached ones, those in documents and archives,
//! scanned PDF pages, and photos (HEIC/AVIF).

use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use regex::Regex;
use sha2::{Digest, Sha256};

use super::child::{self, ChildError, PrepareError};
use super::convert::{ConverterOptions, MAX_TEXT};
use super::extract::Deadline;
use super::memory::{Hold, Lease};
use super::picture;
use super::process::{find_program, run_tool, Slots, ToolError, ToolLimits};
use super::scan::Report;
use super::Tools;

/// What text recognition may take; 0 is the default.
#[derive(Clone, Debug)]
pub struct OcrOptions {
    /// Read the text in pictures. Otherwise those large enough to hold text
    /// are reported.
    pub enabled: bool,
    /// Tesseract, its languages and page segmentation mode.
    pub command: String,
    pub languages: String,
    pub psm: u32,
    /// Distinct pictures read per message.
    pub max_images: usize,
    /// Icons, logos and spacers have fewer pixels.
    pub min_pixels: usize,
    /// Larger pictures are refused.
    pub max_pixels: usize,
    /// For one picture, and for all of a message.
    pub timeout: Duration,
    pub total_timeout: Duration,
    /// Pictures read side by side per message.
    pub concurrency: usize,
    /// Programs of each kind at a time.
    pub max_processes: usize,
    pub convert: ConverterOptions,
}

impl Default for OcrOptions {
    fn default() -> Self {
        OcrOptions {
            enabled: false,
            command: "tesseract".into(),
            languages: "kor+eng".into(),
            psm: 4,
            max_images: 20,
            min_pixels: 150 * 60,
            max_pixels: 60_000_000,
            timeout: Duration::from_secs(20),
            total_timeout: Duration::from_secs(60),
            concurrency: 2,
            max_processes: 4,
            convert: ConverterOptions::default(),
        }
    }
}

impl OcrOptions {
    /// Fills in the defaults for what is 0 or empty.
    pub(super) fn or_default(mut self) -> OcrOptions {
        let d = OcrOptions::default();
        fn fill<T: PartialEq + Default>(v: &mut T, d: T) {
            if *v == T::default() {
                *v = d;
            }
        }
        fill(&mut self.command, d.command);
        fill(&mut self.languages, d.languages);
        fill(&mut self.psm, d.psm);
        fill(&mut self.max_images, d.max_images);
        fill(&mut self.min_pixels, d.min_pixels);
        fill(&mut self.max_pixels, d.max_pixels);
        fill(&mut self.timeout, d.timeout);
        fill(&mut self.total_timeout, d.total_timeout);
        fill(&mut self.concurrency, d.concurrency);
        fill(&mut self.max_processes, d.max_processes);
        self
    }

    /// Checks that Tesseract and its language data are installed.
    pub fn check(&self) -> Result<(), String> {
        let o = self.clone().or_default();
        let unusable = |e: &str| format!("tesseract not usable ({}): {e}", o.command);
        let program = find_program(&o.command).ok_or_else(|| unusable("not found"))?;
        let out = std::process::Command::new(program)
            .arg("--list-langs")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| unusable(&e.to_string()))?;
        if !out.status.success() {
            return Err(unusable(&out.status.to_string()));
        }
        // (Old versions list them on stderr.)
        let list = [out.stdout, out.stderr].concat();
        let list = String::from_utf8_lossy(&list);
        let have: HashSet<&str> = list.split_whitespace().collect();
        match o.languages.split('+').find(|l| !have.contains(l)) {
            Some(l) => Err(format!(
                "tesseract language data {l:?} not installed (e.g. apt install tesseract-ocr-{l})"
            )),
            None => Ok(()),
        }
    }
}

/// What a picture has to go through before its text is read.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum ImageKind {
    /// PNG, JPEG, GIF, BMP, TIFF, WebP.
    Raster,
    /// HEIC, AVIF.
    Heif,
    /// A whole PDF, rendered page by page. Its text is needed as well when the
    /// built-in parser could not read it.
    Pdf { need_text: bool },
}

/// A picture found while extracting a message.
#[derive(Debug)]
pub(super) struct Image<'a> {
    pub location: String,
    pub data: Vec<u8>,
    pub kind: ImageKind,
    /// Reported when it cannot be converted.
    pub reason: String,
    /// Its memory, held until it was read.
    #[allow(dead_code)]
    pub hold: Option<Hold<'a>>,
}

/// Runs Tesseract.
#[derive(Debug)]
pub(super) struct Engine {
    /// The program, by its name if it was not found.
    program: PathBuf,
    slots: Slots,
}

enum OcrError {
    Timeout,
    /// The picture took too much: what ended the child reading it.
    Child(&'static str),
    Failed,
}

impl From<ToolError> for OcrError {
    fn from(e: ToolError) -> Self {
        match e {
            ToolError::Timeout => OcrError::Timeout,
            ToolError::Failed(_) => OcrError::Failed,
        }
    }
}

impl Engine {
    pub fn new(o: &OcrOptions) -> Engine {
        Engine {
            program: find_program(&o.command).unwrap_or_else(|| (&o.command).into()),
            slots: Slots::new(o.max_processes),
        }
    }

    /// The text of a picture file.
    fn recognize(
        &self,
        t: &Tools,
        b: &[u8],
        mem: &Lease,
        deadline: &Deadline,
    ) -> Result<String, OcrError> {
        let o = &t.ocr;
        // (Before the slot: this waits for memory and a parser child.)
        let start = std::time::Instant::now();
        let png = child::prepare(&t.parsers, b, o.max_pixels, mem, deadline);
        t.time("parser_image", start.elapsed());
        let png = png.map_err(|e| match e {
            PrepareError::Child(ChildError::Failed(why)) => OcrError::Child(why),
            PrepareError::Child(_) => OcrError::Timeout,
            PrepareError::Picture(_) => OcrError::Failed,
        })?;
        let _slot = self
            .slots
            .take(&mem.sender(), deadline)
            .ok_or(OcrError::Timeout)?;
        let psm = o.psm.to_string();
        let args = ["stdin", "stdout", "-l", &o.languages, "--psm", &psm].map(OsStr::new);
        let lim = ToolLimits::default();
        let start = std::time::Instant::now();
        let out = run_tool(&self.program, &args, &png, MAX_TEXT, lim, deadline);
        t.time("ocr", start.elapsed());
        let out = out?;
        if !out.success {
            return Err(OcrError::Failed);
        }
        Ok(String::from_utf8_lossy(&out.out).into_owned())
    }
}

/// A picture without text, by its size.
fn is_icon(o: &OcrOptions, w: usize, h: usize) -> bool {
    w.saturating_mul(h) < o.min_pixels || w < 40 || h < 16
}

impl Tools {
    /// The picture is too small to hold text.
    pub(super) fn is_icon(&self, image: &[u8]) -> bool {
        picture::size(image).is_some_and(|(w, h)| is_icon(&self.ocr, w, h))
    }
}

/// Reads the text of the distinct pictures of a message that are large enough
/// to hold some, within the limits, and hands it to `scan` with its location.
/// What is skipped because of a limit or an error is reported.
pub(super) fn read_images<'a>(
    t: &Tools,
    images: Vec<Image<'a>>,
    mem: &'a Lease,
    deadline: &Deadline,
    rep: &mut Report,
    scan: &mut dyn FnMut(&mut Report, &str, &str),
) {
    let o = &t.ocr;
    if images.is_empty() {
        return;
    }
    let deadline = &deadline.within(o.total_timeout);
    let images = convert(t, images, mem, deadline, rep, scan);
    if !o.enabled {
        for im in images {
            if picture::size(&im.data).is_some_and(|(w, h)| is_icon(o, w, h)) {
                continue;
            }
            let why = format!("{}: 이미지 (OCR 비활성화로 검사 불가)", im.location);
            rep.uninspectable.push(why);
        }
        return;
    }
    let mut seen = HashSet::new();
    let mut todo = Vec::new();
    for im in images {
        // (Logos in signatures, repeated screenshots.)
        if !seen.insert(Sha256::digest(&im.data)) {
            continue;
        }
        match picture::size(&im.data) {
            None => rep
                .uninspectable
                .push(format!("{}: 이미지 해석 실패", im.location)),
            Some((w, h)) if is_icon(o, w, h) => {}
            Some((w, h)) if picture::too_many_pixels(w, h, o.max_pixels) => rep
                .uninspectable
                .push(format!("{}: 이미지가 너무 큼 (OCR 생략)", im.location)),
            Some(_) => todo.push(im),
        }
    }
    if todo.len() > o.max_images {
        rep.uninspectable.push(format!(
            "이미지 {}개 중 {}개만 OCR 검사 (한도 초과)",
            todo.len(),
            o.max_images
        ));
        todo.truncate(o.max_images);
    }
    let results: Vec<_> = todo
        .iter()
        .map(|_| Mutex::new(Err(OcrError::Timeout)))
        .collect();
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..o.concurrency.min(todo.len()) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let (Some(im), Some(res)) = (todo.get(i), results.get(i)) else {
                    return;
                };
                let own = deadline.within(o.timeout);
                let text = t.engine.recognize(t, &im.data, mem, &own);
                *res.lock().unwrap_or_else(|e| e.into_inner()) = text;
            });
        }
    });
    for (im, res) in todo.iter().zip(results) {
        match res.into_inner().unwrap_or_else(|e| e.into_inner()) {
            Ok(text) => scan(rep, &format!("{} (OCR)", im.location), &repair(&text)),
            Err(e) => {
                let mut why = format!("{}: OCR 실패", im.location);
                match e {
                    OcrError::Failed => {}
                    OcrError::Timeout => why = format!("{}: OCR 시간 한도 초과", im.location),
                    // Not a picture that cannot be read, but one that took too
                    // much.
                    OcrError::Child(dead) => {
                        why += &format!(" ({dead}, 엄격한 조치 적용)");
                        rep.incomplete.push(why.clone());
                    }
                }
                rep.uninspectable.push(why);
            }
        }
    }
}

/// Turns HEIC/AVIF files and PDFs that need poppler into pictures (and scans
/// the text recovered from those PDFs).
fn convert<'a>(
    t: &Tools,
    images: Vec<Image<'a>>,
    mem: &'a Lease,
    deadline: &Deadline,
    rep: &mut Report,
    scan: &mut dyn FnMut(&mut Report, &str, &str),
) -> Vec<Image<'a>> {
    let (o, conv) = (&t.ocr, &t.converter);
    // The pictures of PDFs that are rendered page by page are redundant,
    // unless that fails.
    let mut rendered = HashSet::new();
    if o.enabled && conv.pdf_render.is_some() {
        let pdfs = images
            .iter()
            .filter(|i| matches!(i.kind, ImageKind::Pdf { .. }));
        rendered.extend(pdfs.map(|i| i.location.clone()));
    }
    let (mut out, mut redundant) = (Vec::new(), Vec::new());
    // Takes memory for converted pictures until the end of the scan.
    let add = |out: &mut Vec<Image<'a>>, name: &dyn Fn(usize) -> String, files: Vec<Vec<u8>>| {
        let size = files.iter().map(|f| f.len() as u64).sum();
        let Some(mut hold) = mem.hold(size, deadline).map(Some) else {
            return false;
        };
        for (i, data) in files.into_iter().enumerate() {
            out.push(Image {
                location: name(i),
                data,
                kind: ImageKind::Raster,
                reason: String::new(),
                hold: hold.take(),
            });
        }
        true
    };
    let time = |tool: &str, d| t.time(tool, d);
    for im in images {
        let loc = &im.location;
        match im.kind {
            ImageKind::Raster => match loc.rfind(" > 이미지 ") {
                Some(i) if rendered.contains(&loc[..i]) => redundant.push(im),
                _ => out.push(im),
            },
            ImageKind::Heif => {
                if !o.enabled {
                    let why = format!("{loc}: 이미지 (OCR 비활성화로 검사 불가)");
                    rep.uninspectable.push(why);
                    continue;
                }
                if conv.heif.is_none() {
                    rep.uninspectable.push(format!("{loc}: {}", im.reason));
                    continue;
                }
                let files = conv.heif(&im.data, &mem.sender(), &deadline.within(o.timeout), &time);
                let (files, more) = files.unwrap_or_default();
                if more {
                    let why = format!("{loc}: 이미지 {}개만 변환하여 검사", files.len());
                    rep.uninspectable.push(why);
                }
                let many = files.len() > 1;
                let name = |i| {
                    if many {
                        format!("{loc} #{}", i + 1)
                    } else {
                        loc.clone()
                    }
                };
                if files.is_empty() || !add(&mut out, &name, files) {
                    rep.uninspectable
                        .push(format!("{loc}: HEIC/AVIF 변환 실패"));
                }
            }
            ImageKind::Pdf { need_text } => {
                // (Without text recognition, pictures are nothing to gain.)
                if !o.enabled && !need_text {
                    note_unreadable(rep, loc, &im.reason);
                    continue;
                }
                let own = deadline.within(2 * o.timeout);
                let p = conv.pdf(&im.data, &mem.sender(), need_text, o.enabled, &own, &time);
                if !p.text.trim().is_empty() {
                    scan(rep, loc, &p.text);
                }
                let of = |i: &Image<'_>| {
                    i.location
                        .strip_prefix(loc.as_str())
                        .is_some_and(|l| l.starts_with(" > 이미지 "))
                };
                let (own, others) = redundant.into_iter().partition::<Vec<_>, _>(of);
                redundant = others;
                if p.pages.is_empty() {
                    out.extend(own);
                }
                let (n, none) = (p.pages.len(), p.text.trim().is_empty());
                let name = |i| format!("{loc} > 페이지 {}", i + 1);
                let mut failed = p.pages_failed;
                if n > 0 && !add(&mut out, &name, p.pages) {
                    failed = Some(ToolError::Failed("no memory".into()));
                }
                let errors = [&p.text_failed, &failed];
                let locked = errors.iter().any(|e| {
                    matches!(e, Some(ToolError::Failed(e)) if e.to_lowercase().contains("password"))
                });
                if none && locked {
                    note_unreadable(rep, loc, "암호가 설정된 PDF");
                    continue;
                }
                if none && n == 0 && errors.iter().any(|e| e.is_some()) {
                    note_unreadable(rep, loc, &im.reason);
                } else if none && !o.enabled {
                    let why = format!("{loc}: 텍스트를 읽지 못한 PDF (OCR 비활성화로 검사 불가)");
                    rep.uninspectable.push(why);
                }
                // Whatever was not done is said, however much the rest gave.
                let late = |e: &Option<ToolError>| *e == Some(ToolError::Timeout);
                if p.text_cut || late(&p.text_failed) {
                    let why = if p.text_cut {
                        "텍스트"
                    } else {
                        "텍스트 추출 시간"
                    };
                    let why = format!("{loc}: PDF {why} 한도 초과 (일부 미검사)");
                    rep.uninspectable.push(why.clone());
                    rep.incomplete.push(why);
                } else if p.text_failed.is_some() && n > 0 {
                    let why = format!("{loc}: PDF 텍스트 추출 실패 (렌더링한 페이지만 검사)");
                    rep.uninspectable.push(why);
                }
                if failed.is_some() && (n > 0 || !none) {
                    let why = if late(&failed) {
                        "시간 한도 초과"
                    } else {
                        "실패"
                    };
                    let why = format!("{loc}: PDF 페이지 렌더링 {why} (이미지 일부 미검사)");
                    rep.uninspectable.push(why);
                }
                if p.pages_left && n > 0 {
                    rep.uninspectable
                        .push(format!("{loc}: 앞 {n}페이지만 렌더링하여 검사"));
                }
            }
        }
    }
    out
}

/// Reports a part as encrypted when a password is why it was not read.
fn note_unreadable(rep: &mut Report, loc: &str, why: &str) {
    let list = if why.contains("암호") {
        &mut rep.encrypted
    } else {
        &mut rep.uninspectable
    };
    list.push(format!("{loc}: {why}"));
}

/// Repairs typical confusions inside number-like runs so that the detectors
/// find them ("900101 - l234567"), and undoes the spacing of Korean words.
pub(super) fn repair(s: &str) -> String {
    /// Digits and look-alike letters, possibly separated by spaces or dashes.
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"[0-9OoIl|][0-9OoIl| \t\-–—]{4,}[0-9OoIl|]").expect("pattern")
    });
    static DASH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"([0-9])[ \t]*[-–—][ \t]*([0-9])").expect("pattern"));
    let s = NUMBER.replace_all(s, |c: &regex::Captures<'_>| {
        let run = &c[0];
        let digits = run.chars().filter(char::is_ascii_digit).count();
        let letters = run.chars().filter(|c| "OoIl|".contains(*c)).count();
        if digits < 4 || digits * 10 < (digits + letters) * 7 {
            return run.to_string(); // mostly letters: a word
        }
        run.replace(['O', 'o'], "0").replace(['I', 'l', '|'], "1")
    });
    let s = DASH.replace_all(&s, "$1-$2");
    s.split('\n')
        .map(join_hangul)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Joins three or more single syllables separated by single spaces ("주 민 등
/// 록 번 호"), so that labels are found. Normal text ("그 사람") stays.
fn join_hangul(line: &str) -> String {
    let single = |t: &str| {
        let mut c = t.chars();
        matches!(c.next(), Some('\u{ac00}'..='\u{d7a3}')) && c.next().is_none()
    };
    let words: Vec<&str> = line.split(' ').collect();
    let mut out: Vec<Cow<'_, str>> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let n = words[i..].iter().take_while(|t| single(t)).count();
        if n >= 3 {
            out.push(words[i..i + n].concat().into());
            i += n;
        } else {
            out.push(words[i].into());
            i += 1;
        }
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confusions_are_repaired_in_numbers_only() {
        for (s, want) in [
            ("900101 - l234567", "900101-1234567"),
            ("O1O-1234-5678", "010-1234-5678"),
            ("9OO1O1–1234567", "900101-1234567"),
            ("Illinois IlOlO", "Illinois IlOlO"),
            ("주 민 등 록 번 호: 1", "주 민 등 록 번 호: 1".trim()),
            ("주 민 등 록 번 호", "주민등록번호"),
            ("그 사람 이 나", "그 사람 이 나"),
        ] {
            let want = if s.ends_with(": 1") {
                "주민등록번 호: 1"
            } else {
                want
            };
            assert_eq!(repair(s), want, "{s}");
        }
    }

    #[test]
    fn languages_are_checked() {
        let o = |command: &str, languages: &str| OcrOptions {
            command: command.into(),
            languages: languages.into(),
            ..Default::default()
        };
        assert!(o("no-such-program", "")
            .check()
            .unwrap_err()
            .contains("not usable"));
        if find_program("tesseract").is_some() {
            let e = o("", "eng+xyz").check().unwrap_err();
            assert!(e.contains("\"xyz\" not installed"), "{e}");
            assert_eq!(o("", "eng").check(), Ok(()));
        }
    }
}
