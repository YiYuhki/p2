//! Reads the text and the pictures of PDF files. It runs in a parser child
//! ([`super::child`]).

mod charsets;
mod cmap;
mod font;
mod image;
mod object;
#[cfg(test)]
mod tests;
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
    /// The file is to be rendered by poppler: why, and whether it is to read
    /// the text as well.
    fn render(&mut self, why: &str, need_text: bool);
}

const LOOP: &str = "PDF 구조 반복 해석 한도 초과 (순환 참조 의심, 일부 미검사)";

/// Reads the text of every page, then the pictures. A file that cannot be read
/// (a password, an unusual structure) is handed to poppler as a whole.
pub(super) fn read(data: &[u8], m: &mut Meter, out: &mut dyn Output) {
    object::no_memory();
    let res = Doc::open(data).map_err(|e| {
        // (An allowance that ran out while opening is reported below.)
        let encrypted = || data.windows(8).any(|w| w == b"/Encrypt");
        match e {
            Fail::Password => (e, "암호가 설정된 PDF"),
            _ if encrypted() => (e, "암호가 설정된 PDF"),
            _ => (e, "PDF 해석 실패"),
        }
    });
    let res = res.and_then(|doc| text::read(&doc, m, out).map_err(|e| (e, "PDF 텍스트 추출 실패")));
    if object::no_memory() {
        return m.limit("분석 프로세스 메모리 한도 초과 (검사 불가)");
    }
    let failed = match res {
        Ok(()) | Err((Fail::Stop, _)) => None,
        Err((Fail::Loop, _)) => {
            m.limit(LOOP);
            None
        }
        Err((_, why)) => Some(why),
    };
    if let Some(why) = failed {
        out.render(why, true);
        m.images += 1;
    }
    if let Some(why) = image::read(data, m, out) {
        if failed.is_none() {
            out.render(&why, false);
        }
    }
}
