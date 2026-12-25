//! Reads the text and the pictures of PDF files. It runs in a parser child
//! ([`super::child`]).

mod charsets;
mod cmap;
mod font;
mod image;
mod object;
#[cfg(test)]
pub(super) mod tests;
mod text;

pub(super) use image::MAX_IMAGES;
use object::{Doc, Fail};

/// What a file may still take, and what was reported about it.
#[derive(Default)]
pub(super) struct Meter {
    /// The inflate budget left, and what it was when the scan of the
    /// attachment began.
    pub budget: i64,
    pub start: i64,
    /// Bytes of the attachment.
    pub size: i64,
    /// The budget ran out (reported).
    pub over: bool,
    /// Bytes left to decompress for pictures.
    pub image_budget: i64,
    /// Pictures of a size to hold text decoded so far, and at most.
    pub decoded: usize,
    pub max_decoded: usize,
    /// Pictures inside the pages: their dictionaries and data.
    pub inline: Vec<(Vec<u8>, std::rc::Rc<[u8]>)>,
    /// Pictures kept of the attachment.
    pub images: usize,
    /// Pictures are decoded; otherwise only counted.
    pub ocr: bool,
    /// Smaller pictures (width * height) are icons.
    pub min_pixels: usize,
    /// Parts left unread, and those for a limit.
    pub problems: Vec<String>,
    pub limits: Vec<String>,
}

/// Decompressed bytes per byte of the attachment from which running out of the
/// budget is called a suspected bomb.
const BOMB_RATIO: i64 = 100;

/// How running out of the inflate budget is reported, after `used` bytes for
/// an attachment of `size`.
pub(super) fn over_budget(used: i64, size: i64) -> &'static str {
    if used >= size.max(1).saturating_mul(BOMB_RATIO) {
        "압축 해제 한도 초과 (압축폭탄 의심, 일부 미검사)"
    } else {
        "압축 해제 한도 초과 (일부 미검사)"
    }
}

impl Meter {
    fn problem(&mut self, why: impl Into<String>) {
        self.problems.push(why.into());
    }

    fn limit(&mut self, why: impl Into<String>) {
        self.limits.push(why.into());
    }

    fn run_out(&mut self, more: i64) {
        if !std::mem::replace(&mut self.over, true) {
            let used = self.start.saturating_sub(self.budget).saturating_add(more);
            self.limit(over_budget(used, self.size));
        }
    }

    /// Takes `n` bytes of the budget; false when it ran out.
    pub fn charge(&mut self, n: i64) -> bool {
        self.budget = self.budget.saturating_sub(n);
        if self.budget < 0 {
            self.run_out(0);
        }
        self.budget >= 0
    }

    fn exhausted(&mut self) -> bool {
        if self.budget <= 0 {
            self.run_out(1);
        }
        self.budget <= 0
    }
}

/// Receives what is read.
pub(super) trait Output {
    /// A piece of the text, or of the reading in which split values are
    /// joined.
    fn text(&mut self, joined: bool, text: &str);
    /// A picture (a file), and its number.
    fn image(&mut self, number: usize, data: &[u8]);
    /// A file attached to the document.
    fn file(&mut self, name: &str, data: &[u8]);
    /// The file is to be rendered by poppler: why, and whether it is to read
    /// the text as well.
    fn render(&mut self, why: &str, need_text: bool);
}

const LOOP: &str = "PDF 구조 반복 해석 한도 초과 (순환 참조 의심, 일부 미검사)";

/// Bytes in front of a file that readers skip.
const MAX_PREAMBLE: usize = 1024;

/// Where the PDF in `data` starts: at once, or after something else within the
/// first kilobyte (a byte order mark, empty lines, the header of a download),
/// which readers skip. Then it has to have objects too: a text may mention
/// "%PDF-1.4".
pub(super) fn start(data: &[u8]) -> Option<usize> {
    if data.starts_with(b"%PDF") {
        return Some(0);
    }
    let head = &data[..data.len().min(MAX_PREAMBLE + 5)];
    let at = head.windows(5).position(|w| w == b"%PDF-")?;
    let objects = || data[at..].windows(6).any(|w| w == b"endobj");
    (data.get(at + 5).is_some_and(u8::is_ascii_digit) && objects()).then_some(at)
}

/// Reads the text of every page, then the pictures. A file that cannot be read
/// (a password, an unusual structure) is handed to poppler as a whole.
pub(super) fn read(data: &[u8], m: &mut Meter, out: &mut dyn Output) {
    object::no_memory();
    // The offsets in a file count from its header, or from the first byte of
    // what is in front of it. (Both can be made to lead somewhere.)
    let at = start(data).unwrap_or(0);
    let (mut docs, mut refused) = (Vec::new(), None);
    for from in [Some(at), (at > 0).then_some(0)].into_iter().flatten() {
        match Doc::open(&data[from..]) {
            Ok(d) => docs.push(d),
            Err(e) => drop(refused.get_or_insert(e)),
        }
    }
    let (mut errors, mut found) = (Vec::new(), None);
    if let Some(e) = refused.filter(|_| docs.is_empty()) {
        let encrypted = || data.windows(8).any(|w| w == b"/Encrypt");
        let why = if e == Fail::Password || encrypted() {
            "암호가 설정된 PDF"
        } else {
            "PDF 해석 실패"
        };
        // Poppler gets it, but does not read comments: here is read what can
        // be found.
        if let (Fail::Bad(_), Ok(d)) = (&e, Doc::rebuild(data)) {
            let _ = text::read(&d, m, out);
            found = Some(d);
        }
        errors.push((e, why));
    }
    for d in &docs {
        if let Err(e) = text::read(d, m, out) {
            errors.push((e, "PDF 텍스트 추출 실패"));
        }
    }
    if object::no_memory() {
        return m.limit("분석 프로세스 메모리 한도 초과 (검사 불가)");
    }
    let mut failed: Option<&str> = None;
    for (e, why) in errors {
        match e {
            Fail::Stop => {}
            Fail::Loop => m.limit(LOOP),
            _ => drop(failed.get_or_insert(why)),
        }
    }
    if let Some(why) = failed {
        out.render(why, true);
        m.images += 1;
    }
    if let Some(why) = image::read(data, docs.first().or(found.as_ref()), m, out) {
        if failed.is_none() {
            out.render(&why, false);
        }
    }
}
