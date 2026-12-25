//! The pictures of a PDF, so that scanned pages can be read. Their streams are
//! always objects of their own, so looking for "obj ... stream" is enough and
//! works on damaged files too.

use std::borrow::Cow;
use std::io::Read;
use std::sync::LazyLock;

use png::ColorType;
use regex::bytes::Regex;

use super::object::{Doc, Ptr};
use super::{Meter, Output};
use crate::dlp::inflate::Zlib;
use crate::dlp::picture::{self, fax};

/// Pictures kept of an attachment.
pub(in crate::dlp) const MAX_IMAGES: usize = 200;

/// Reads the pictures: JPEG, Flate data of 1 and 8 bits (with PNG predictors),
/// ASCII85/ASCIIHex, and fax data. Returns why the file is to be rendered as a
/// whole when some are in another format (JBIG2, JPEG 2000, ...).
///
/// They have a budget of their own: pixels never take from that for text, and
/// running out only leaves the other pictures unread, which is no sign of
/// evasion. Without text recognition nothing is decoded: pictures of a size to
/// hold text are counted. `doc` decrypts them.
pub(super) fn read(
    data: &[u8],
    doc: Option<&Doc<'_>>,
    m: &mut Meter,
    out: &mut dyn Output,
) -> Option<String> {
    let (mut n, mut counted, mut unsupported) = (0, 0, 0);
    let min = m.min_pixels;
    let icon = |w, h| is_small(min, w, h);
    let mut inline = std::mem::take(&mut m.inline).into_iter();
    let mut scan = Scan {
        data,
        at: 0,
        no_end: false,
        work: 64 * data.len() as i64 + (64 << 20),
    };
    loop {
        // Those that are objects, then those in the pages.
        let own;
        let (ptr, dict, raw) = match scan.next() {
            Some((ptr, dict, raw)) => (Some(ptr), dict, raw),
            None => match inline.next() {
                Some(i) => {
                    own = i;
                    (None, Cow::from(&own.0[..]), &own.1[..])
                }
                None => break,
            },
        };
        let dict = &dict[..];
        n += 1;
        if !m.ocr {
            let size = (int(dict, &WIDTH), int(dict, &HEIGHT));
            if !matches!(size, (Some(w), Some(h)) if icon(w, h)) {
                counted += 1;
            }
            continue;
        }
        if m.decoded >= m.max_decoded || m.images >= MAX_IMAGES {
            m.problem(format!(
                "이미지 일부 미검사 (첨부당 OCR 이미지 한도 {}개)",
                m.max_decoded
            ));
            break;
        }
        let mut left = m.image_budget.max(0);
        let raw = match (doc, ptr) {
            (Some(d), Some(ptr)) if !is_plain(dict) => d.decrypt(ptr, raw),
            _ => raw.into(),
        };
        let image = decode(dict, &raw, &mut left);
        m.image_budget = left;
        if left < 0 {
            m.problem("이미지 일부 미검사 (이미지 압축 해제 한도 초과)");
            break;
        }
        let Some(image) = image else {
            unsupported += 1;
            continue;
        };
        if !picture::size(&image).is_some_and(|(w, h)| icon(w, h)) {
            m.decoded += 1;
        }
        m.images += 1;
        out.image(n, &image);
    }
    if scan.work < 0 {
        m.limit("PDF 이미지 탐색 한도 초과 (일부 미검사)");
    }
    if counted > 0 {
        m.problem(format!("이미지 {counted}개 (OCR 비활성화로 검사 불가)"));
    }
    (unsupported > 0).then(|| {
        format!("이미지 {unsupported}개가 JBIG2/JPEG2000 등 형식 (렌더링 도구 없음, 검사 불가)")
    })
}

fn is_small(min: usize, w: usize, h: usize) -> bool {
    w * h < min || w < 40 || h < 16
}

/// A picture of this size holds no text.
pub(super) fn is_icon(m: &Meter, w: usize, h: usize) -> bool {
    is_small(m.min_pixels, w, h)
}

/// It says that it is not encrypted, whatever the rest of the file is.
fn is_plain(dict: &[u8]) -> bool {
    let c = FILTER.captures(dict);
    c.is_some_and(|c| c[1].windows(6).any(|w| w == b"/Crypt"))
}

/// The number of the object that starts with the end of `b` ("7 0", without
/// the " obj" after it).
fn number(b: &[u8]) -> Ptr {
    let mut words = b.rsplit(|c| !c.is_ascii_digit());
    let mut next = || std::str::from_utf8(words.next()?).ok();
    let gen = next().and_then(|w| w.parse().ok()).unwrap_or(0);
    let id = next().and_then(|w| w.parse().ok()).unwrap_or(0);
    Ptr { id, gen }
}

/// The number, the dictionary and the data of a picture.
type Found<'a> = (Ptr, Cow<'a, [u8]>, &'a [u8]);

/// Finds the picture streams of a file.
struct Scan<'a> {
    data: &'a [u8],
    at: usize,
    /// No "endstream" follows, for any stream from here on.
    no_end: bool,
    /// Bounds the bytes looked at: the dictionary of a stream is searched for
    /// in what precedes it, and every "stream" may be one.
    work: i64,
}

type Lazy = LazyLock<Regex>;

macro_rules! re {
    ($($name:ident = $re:literal;)*) => {
        $(static $name: Lazy = LazyLock::new(|| Regex::new(concat!("(?-u)", $re)).expect("pattern"));)*
    };
}

re! {
    STREAM = "stream";
    END_STREAM = "endstream";
    IS_IMAGE = r"/Subtype[\t\n\f\r ]*/Image";
    FILTER = r"/Filter[\t\n\f\r ]*(\[[^\]]*\]|/\w+)";
    FILTER_NAME = r"/(\w+)";
    LENGTH = r"/Length[\t\n\f\r ]+(\d+)([\t\n\f\r ]+\d+[\t\n\f\r ]+R)?";
    WIDTH = r"/Width[\t\n\f\r ]+(\d+)";
    HEIGHT = r"/Height[\t\n\f\r ]+(\d+)";
    BITS = r"/BitsPerComponent[\t\n\f\r ]+(\d+)";
    PREDICTOR = r"/Predictor[\t\n\f\r ]+(\d+)";
    COLUMNS = r"/Columns[\t\n\f\r ]+(\d+)";
    ROWS = r"/Rows[\t\n\f\r ]+(\d+)";
    FAX_KIND = r"/K[\t\n\f\r ]+(-?\d+)";
    FAX_ALIGN = r"/EncodedByteAlign[\t\n\f\r ]+(true|false)";
}

impl<'a> Scan<'a> {
    /// The number and the dictionary of the next picture, and its (still
    /// encoded) data.
    fn next(&mut self) -> Option<Found<'a>> {
        let data = self.data;
        while self.work >= 0 {
            let start = STREAM.find_at(data, self.at)?.start();
            self.at = start + 6;
            if data[..start].ends_with(b"end") {
                continue;
            }
            // (The word is mostly in a text or in data, unless this is the end
            // of a dictionary.)
            let is_dict = data[..start].trim_ascii_end().ends_with(b">>");
            let most = if is_dict { 64 << 10 } else { 4096 };
            let before = &data[start.saturating_sub(most)..start];
            let is_obj = |w: &[u8]| &w[1..] == b"obj" && w[0].is_ascii_whitespace();
            let Some(at) = before.windows(4).rposition(is_obj) else {
                self.work -= before.len() as i64 / 4; // faster than the patterns
                continue;
            };
            let (head, dict) = before.split_at(at);
            self.work -= dict.len() as i64;
            let dict = plain_names(dict);
            if !IS_IMAGE.is_match(&dict) {
                continue;
            }
            self.work -= 2 * dict.len() as i64;
            let mut body = start + 6;
            if data.get(body) == Some(&b'\r') {
                body += 1;
            }
            if data.get(body) == Some(&b'\n') {
                body += 1;
            }
            // (A length that is another object's: up to the end mark.)
            let length = LENGTH.captures(&dict).filter(|c| c.get(2).is_none());
            let length = length.and(int(&dict, &LENGTH)).map(|n| body + n);
            let end = match length.filter(|&e| e > body && e <= data.len()) {
                Some(e) => e,
                None => {
                    let from = body.min(data.len());
                    let e = (!self.no_end).then(|| END_STREAM.find_at(data, from));
                    match e.flatten() {
                        Some(e) => e.start(),
                        // Cut off, or without the mark: others may follow.
                        None => {
                            self.no_end = true;
                            self.work -= (data.len() - from) as i64;
                            return Some((number(head), dict, &data[from..]));
                        }
                    }
                }
            };
            self.at = end;
            return Some((number(head), dict, &data[body.min(end)..end]));
        }
        None
    }
}

/// A dictionary without escapes in its names ("/Subtype/#49mage").
fn plain_names(dict: &[u8]) -> Cow<'_, [u8]> {
    if !dict.contains(&b'#') {
        return dict.into();
    }
    let hex = |c: u8| char::from(c).to_digit(16);
    let (mut out, mut at) = (Vec::with_capacity(dict.len()), 0);
    while at < dict.len() {
        match dict[at..] {
            [b'#', a, b, ..] if hex(a).is_some() && hex(b).is_some() => {
                out.push((hex(a).unwrap_or(0) * 16 + hex(b).unwrap_or(0)) as u8);
                at += 3;
            }
            _ => {
                out.push(dict[at]);
                at += 1;
            }
        }
    }
    out.into()
}

/// The first number of a pattern, at most 2^30 (the product of any two fits).
fn int(dict: &[u8], re: &Lazy) -> Option<usize> {
    let c = re.captures(dict)?;
    let n = std::str::from_utf8(&c[1]).ok()?.parse::<i64>().ok()?;
    usize::try_from(n).ok().map(|n| n.min(1 << 30))
}

/// Pixels of a picture.
const MAX_PIXELS: usize = 60_000_000;

/// Undoes the filters of a stream and returns a picture file (JPEG as it is,
/// or PNG made from the pixels). What it decompresses is taken from `left`,
/// which is negative when that ran out.
fn decode(dict: &[u8], raw: &[u8], left: &mut i64) -> Option<Vec<u8>> {
    let mut filters = Vec::new();
    if let Some(c) = FILTER.captures(dict) {
        let list = c.get(1)?.as_bytes();
        filters.extend(
            FILTER_NAME
                .captures_iter(list)
                .filter_map(|c| Some(c.get(1)?.as_bytes())),
        );
    }
    let mut data = std::borrow::Cow::Borrowed(raw);
    for (i, &f) in filters.iter().enumerate() {
        let last = i + 1 == filters.len();
        match f {
            b"ASCII85Decode" | b"A85" => data = ascii85(&data)?.into(),
            b"ASCIIHexDecode" | b"AHx" => data = ascii_hex(&data).into(),
            b"FlateDecode" | b"Fl" => {
                let z = Zlib::new(&data[..]).ok()?;
                let mut out = Vec::new();
                let res = z.take((*left).max(0) as u64 + 1).read_to_end(&mut out);
                *left -= out.len() as i64;
                if *left < 0 || res.is_err() && out.is_empty() {
                    return None;
                }
                data = out.into();
            }
            b"DCTDecode" | b"DCT" => {
                let whole = last && data.starts_with(b"\xff\xd8");
                return whole.then(|| data.into_owned());
            }
            b"Crypt" => {}
            b"CCITTFaxDecode" | b"CCF" if last => {
                let (w, h, page) = fax_page(dict, &data)?;
                return picture::encode(&page, w, h, ColorType::Grayscale).ok();
            }
            _ => return None,
        }
    }
    pixels(dict, &data)
}

/// Dark text on a light page: inverted when more of it is dark. Flags in the
/// file can say so, but documents are mostly white.
fn light(mut page: Vec<u8>) -> Vec<u8> {
    let sum: usize = page.iter().map(|&v| usize::from(v)).sum();
    if sum / page.len().max(1) < 128 {
        for v in &mut page {
            *v = !*v;
        }
    }
    page
}

fn fax_page(dict: &[u8], data: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let kind = FAX_KIND.captures(dict);
    let kind = kind.and_then(|c| std::str::from_utf8(&c[1]).ok()?.parse::<i64>().ok());
    let group = match kind.unwrap_or(0) {
        0 => fax::Group::G3,
        k if k < 0 => fax::Group::G4,
        _ => return None, // rows of both kinds
    };
    let columns = int(dict, &COLUMNS).or_else(|| int(dict, &WIDTH));
    let w = columns.unwrap_or(1728);
    let rows = int(dict, &ROWS).or_else(|| int(dict, &HEIGHT));
    let h = rows.unwrap_or(0);
    if w == 0 || h == 0 || w * h > MAX_PIXELS {
        return None;
    }
    let align = FAX_ALIGN.captures(dict).is_some_and(|c| &c[1] == b"true");
    let o = fax::Options {
        group,
        lsb: false,
        align,
    };
    Some((w, h, light(fax::decode(data, w, h, &o)?)))
}

fn ascii85(b: &[u8]) -> Option<Vec<u8>> {
    let b = b.trim_ascii();
    let b = b.strip_prefix(b"<~").unwrap_or(b);
    let b = &b[..b.windows(2).position(|w| w == b"~>").unwrap_or(b.len())];
    let mut out = Vec::with_capacity(b.len() / 5 * 4 + 4);
    let (mut v, mut n) = (0u32, 0);
    for &c in b {
        match c {
            c if c <= b' ' => continue,
            b'z' if n == 0 => {
                out.extend([0; 4]);
                continue;
            }
            b'!'..=b'u' => v = v.wrapping_mul(85).wrapping_add(u32::from(c - b'!')),
            _ => return None,
        }
        n += 1;
        if n == 5 {
            out.extend(v.to_be_bytes());
            (v, n) = (0, 0);
        }
    }
    if n == 1 {
        return None;
    }
    if n > 0 {
        for _ in n..5 {
            v = v.wrapping_mul(85).wrapping_add(84);
        }
        out.extend(&v.to_be_bytes()[..n - 1]);
    }
    Some(out)
}

fn ascii_hex(b: &[u8]) -> Vec<u8> {
    let digits = b.iter().take_while(|&&c| c != b'>');
    let digits: Vec<u8> = digits
        .filter_map(|&c| (c as char).to_digit(16).map(|d| d as u8))
        .collect();
    digits
        .chunks(2)
        .map(|p| p[0] << 4 | p.get(1).unwrap_or(&0))
        .collect()
}

/// A picture of 1 or 8 bits, gray or RGB.
fn pixels(dict: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (w, h) = (int(dict, &WIDTH)?, int(dict, &HEIGHT)?);
    let bits = int(dict, &BITS).unwrap_or(8);
    if w == 0 || h == 0 || w * h > MAX_PIXELS || bits != 8 && bits != 1 {
        return None;
    }
    let predictor = int(dict, &PREDICTOR).unwrap_or(1) >= 10;
    if bits == 1 {
        let row = w.div_ceil(8);
        let data = if predictor {
            unfilter(data, row, 1, h)?.into()
        } else {
            std::borrow::Cow::Borrowed(data)
        };
        let data = data.get(..row * h)?;
        let mut page = Vec::with_capacity(w * h);
        for line in data.chunks_exact(row) {
            let bit = |x: usize| line[x / 8] & 0x80 >> (x % 8) != 0;
            page.extend((0..w).map(|x| if bit(x) { 0xff } else { 0 }));
        }
        let white = page.iter().filter(|&&v| v != 0).count();
        if 2 * white < w * h {
            page.iter_mut().for_each(|v| *v = !*v);
        }
        return picture::encode(&page, w, h, ColorType::Grayscale).ok();
    }
    // Filtered rows start with the kind of filter.
    let samples = if predictor {
        (data.len() / h).checked_sub(1)?
    } else {
        data.len() / h
    };
    let colours = if samples == w {
        1
    } else if samples == 3 * w {
        3
    } else {
        return None;
    };
    if !predictor && data.len() != w * h * colours {
        return None;
    }
    let data = if predictor {
        if int(dict, &COLUMNS).is_some_and(|c| c != w) {
            return None;
        }
        unfilter(data, w * colours, colours, h)?.into()
    } else {
        std::borrow::Cow::Borrowed(data)
    };
    let color = if colours == 1 {
        ColorType::Grayscale
    } else {
        ColorType::Rgb
    };
    picture::encode(&data, w, h, color).ok()
}

/// Undoes the row filters of PNG.
fn unfilter(data: &[u8], row: usize, step: usize, rows: usize) -> Option<Vec<u8>> {
    let data = data.get(..rows * (row + 1))?;
    let mut out = Vec::with_capacity(rows * row);
    let mut above = vec![0u8; row];
    let mut line = vec![0u8; row];
    for r in data.chunks_exact(row + 1) {
        for i in 0..row {
            let b = above[i];
            let (a, c) = if i >= step {
                (line[i - step], above[i - step])
            } else {
                (0, 0)
            };
            let by = match r[0] {
                0 => 0,
                1 => a,
                2 => b,
                3 => ((u16::from(a) + u16::from(b)) / 2) as u8,
                4 => paeth(a, b, c),
                _ => return None,
            };
            line[i] = r[i + 1].wrapping_add(by);
        }
        out.extend(&line);
        std::mem::swap(&mut above, &mut line);
    }
    Some(out)
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let p = i32::from(a) + i32::from(b) - i32::from(c);
    let far = |v: u8| (p - i32::from(v)).abs();
    if far(a) <= far(b) && far(a) <= far(c) {
        a
    } else if far(b) <= far(c) {
        b
    } else {
        c
    }
}
