//! Fonts: what their character codes mean, and how wide the glyphs are.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::OnceLock;

use super::charsets::{MAC_ROMAN, PDF_DOC, WIN_ANSI};
use super::cmap::CMap;
use super::object::{interpret, too_large, Fail, Kind, Obj, Res, Value};

/// The characters named in /Differences.
fn glyph(name: &[u8]) -> Option<char> {
    static NAMES: OnceLock<HashMap<&'static [u8], char>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let line = |l: &'static str| {
            let (name, code) = l.split_once(' ')?;
            let c = char::from_u32(u32::from_str_radix(code, 16).ok()?)?;
            Some((name.as_bytes(), c))
        };
        include_str!("glyphs.txt")
            .lines()
            .filter_map(line)
            .collect()
    });
    names.get(name).copied()
}

/// `s` as UTF-16BE; an odd byte is an error.
fn utf16(s: &[u8]) -> Res<String> {
    if !s.len().is_multiple_of(2) {
        return Err(Fail::Bad("odd UTF-16"));
    }
    let u: Vec<u16> = (s.chunks_exact(2))
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&u))
}

// ---- the encodings of the parser ----

/// How the PDF library of the Go gateway reads codes. Where it reads the
/// /ToUnicode map itself it does so in its own way ([`Plain`]).
enum Encoder<'d> {
    Bytes(&'static [u16; 256]),
    Ucs2,
    /// Codes stand for themselves.
    None,
    Differences(Value<'d>),
    Map(Plain<'d>),
}

/// The bytes of a character code, or those it stands for.
type Code = Rc<[u8]>;

/// A character map as the library reads it.
#[derive(Default)]
struct Plain<'d> {
    spaces: [Vec<(Code, Code)>; 4],
    chars: Vec<(Code, Code)>,
    ranges: Vec<(Code, Code, Value<'d>)>,
}

/// Whether there may be so many more, which the file only declares.
fn room<T>(v: &[T], more: i64) -> Res<()> {
    const MOST: i64 = 1 << 22;
    if more.saturating_add(v.len() as i64) > MOST {
        return Err(too_large());
    }
    Ok(())
}

impl<'d> Plain<'d> {
    fn read(v: &Value<'d>) -> Res<Option<Plain<'d>>> {
        let mut m = Plain::default();
        let mut n: Option<i64> = None;
        let mut ok = true;
        interpret(v, &mut |stack, op| {
            fn string(stack: &mut Vec<Value<'_>>) -> Rc<[u8]> {
                stack.pop().unwrap_or_else(Value::null).string()
            }
            if !ok {
                return Ok(());
            }
            match op {
                b"findresource" => {
                    stack.pop();
                    stack.pop();
                    stack.push(Value::of(Obj::new_dict()));
                }
                b"begincmap" => stack.push(Value::of(Obj::new_dict())),
                b"endcmap" => {
                    stack.pop();
                }
                b"begincodespacerange" | b"beginbfchar" | b"beginbfrange" => {
                    let count = stack.pop().map_or(0, |v| v.int());
                    n = Some(count).filter(|&n| n >= 0);
                }
                b"endcodespacerange" => {
                    let Some(count) = n.take() else {
                        ok = false;
                        return Ok(());
                    };
                    for _ in 0..count {
                        let (hi, lo) = (string(stack), string(stack));
                        if lo.is_empty() || lo.len() != hi.len() {
                            ok = false;
                            return Ok(());
                        }
                        m.spaces
                            .get_mut(lo.len() - 1)
                            .ok_or(Fail::Bad("code space of more than 4 bytes"))?
                            .push((lo, hi));
                    }
                }
                // (Their count stays, to be used again.)
                b"endbfchar" => {
                    let count = n.ok_or(Fail::Bad("missing beginbfchar"))?;
                    room(&m.chars, count)?;
                    for _ in 0..count {
                        let (dst, code) = (string(stack), string(stack));
                        m.chars.push((code, dst));
                    }
                }
                b"endbfrange" => {
                    let count = n.ok_or(Fail::Bad("missing beginbfrange"))?;
                    room(&m.ranges, count)?;
                    for _ in 0..count {
                        let dst = stack.pop().unwrap_or_else(Value::null);
                        let (hi, lo) = (string(stack), string(stack));
                        m.ranges.push((lo, hi, dst));
                    }
                }
                b"defineresource" => {
                    stack.pop();
                    let v = stack.pop().unwrap_or_else(Value::null);
                    stack.pop();
                    stack.push(v);
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(ok.then_some(m))
    }

    fn decode(&self, mut raw: &[u8]) -> Res<String> {
        let mut out = String::new();
        while !raw.is_empty() {
            let n = (1..=raw.len().min(4)).find(|&n| {
                let c = &raw[..n];
                self.spaces[n - 1]
                    .iter()
                    .any(|(lo, hi)| **lo <= *c && *c <= **hi)
            });
            match n {
                Some(n) => out.push_str(&self.code(&raw[..n])?),
                None => out.push('\u{FFFD}'),
            }
            raw = &raw[n.unwrap_or(1)..];
        }
        Ok(out)
    }

    fn code(&self, c: &[u8]) -> Res<String> {
        if let Some((_, dst)) = self.chars.iter().find(|(code, _)| **code == *c) {
            return utf16(dst);
        }
        let mut ranges = self.ranges.iter();
        let range = ranges.find(|(lo, hi, _)| lo.len() == c.len() && **lo <= *c && *c <= **hi);
        let Some((lo, _, dst)) = range else {
            return Ok('\u{FFFD}'.into());
        };
        // Only the low byte counts.
        let d = c[c.len() - 1].wrapping_sub(lo[lo.len() - 1]);
        match dst.kind() {
            Kind::Str => {
                let mut s = dst.string().to_vec();
                if **lo != *c {
                    let last = s.last_mut().ok_or(Fail::Bad("empty range"))?;
                    *last = last.wrapping_add(d);
                }
                utf16(&s)
            }
            Kind::Array => {
                let v = dst.index(d.into())?;
                if v.kind() == Kind::Str {
                    return utf16(&v.string());
                }
                Ok('\u{FFFD}'.into())
            }
            _ => Ok('\u{FFFD}'.into()),
        }
    }
}

impl<'d> Encoder<'d> {
    fn of(font: &Value<'d>) -> Res<Encoder<'d>> {
        let enc = font.key("Encoding")?;
        Ok(match enc.kind() {
            Kind::Name => match &*enc.name() {
                b"WinAnsiEncoding" => Encoder::Bytes(&WIN_ANSI),
                b"MacRomanEncoding" => Encoder::Bytes(&MAC_ROMAN),
                b"Identity-H" => Self::map(font)?,
                b"UniGB-UCS2-H" => Encoder::Ucs2,
                _ => Encoder::None,
            },
            Kind::Dict => Encoder::Differences(enc.key("Differences")?),
            Kind::Null => Self::map(font)?,
            _ => Encoder::None,
        })
    }

    fn map(font: &Value<'d>) -> Res<Encoder<'d>> {
        let map = font.key("ToUnicode")?;
        if map.kind() != Kind::Stream {
            return Ok(Encoder::Bytes(&PDF_DOC));
        }
        Ok(Plain::read(&map)?.map_or(Encoder::None, Encoder::Map))
    }

    fn decode(&self, raw: &[u8]) -> Res<Vec<u8>> {
        let s = match self {
            Encoder::None => return Ok(raw.to_vec()),
            Encoder::Ucs2 => utf16(raw)?,
            Encoder::Map(m) => m.decode(raw)?,
            Encoder::Bytes(t) => {
                let c = |&c: &u8| char::from_u32(t[usize::from(c)].into());
                raw.iter().filter_map(c).collect()
            }
            Encoder::Differences(d) => {
                let mut out = String::new();
                for &c in raw {
                    out.push(named(d, c)?.unwrap_or(c as char));
                }
                out
            }
        };
        Ok(s.into_bytes())
    }
}

/// The character /Differences gives the code `c`.
fn named(d: &Value<'_>, c: u8) -> Res<Option<char>> {
    let mut n = -1;
    for i in 0..d.len() {
        let e = d.index(i)?;
        match e.kind() {
            Kind::Int => n = e.int(),
            Kind::Name => {
                if n == i64::from(c) {
                    if let Some(g) = glyph(&e.name()) {
                        return Ok(Some(g));
                    }
                }
                n = n.wrapping_add(1);
            }
            _ => {}
        }
    }
    Ok(None)
}

// ---- fonts ----

/// An entry of a /W array: the widths of the codes from `first` on, or one
/// width for `first` to `last`.
struct CidWidth {
    first: i64,
    last: i64,
    each: Option<Vec<f32>>,
    all: f32,
}

/// Elements of a /W array that are read.
const MAX_WIDTHS: usize = 1 << 17;

/// Bytes per character code.
#[derive(Clone, Copy, PartialEq)]
enum Codes {
    One,
    Two,
    /// 1 for ASCII, else 2.
    Mixed,
}

#[derive(Clone, Copy)]
enum Legacy {
    Utf16,
    EucKr,
}

/// A width that is not known.
const UNKNOWN: f32 = -1.0;

/// A font with its encoding and glyph widths.
pub(super) struct Font<'d> {
    v: Option<Value<'d>>,
    loaded: bool,
    encoder: Option<Encoder<'d>>,
    /// Steps the encoder takes per byte; 0: a few.
    pub cost: i64,
    /// What the encoder makes of each byte, where that is all there is to it.
    bytes: Option<Box<[Option<Vec<u8>>; 256]>>,
    /// /ToUnicode, when [`Font::decode`] uses it.
    map: Option<CMap>,
    /// The codes `map` decides; None: all.
    named: Option<Box<[bool; 256]>>,
    /// A predefined CMap.
    legacy: Option<Legacy>,
    /// Nominal glyph height for a font size of 1.
    pub em: f64,
    pub vertical: bool,
    codes: Codes,
    simple: Box<[f32; 256]>,
    /// Sorted by `first`.
    cid: Vec<CidWidth>,
    cid_other: f32,
}

impl<'d> Font<'d> {
    pub fn new(v: Option<Value<'d>>) -> Self {
        Font {
            loaded: v.is_none(),
            v,
            encoder: None,
            cost: 0,
            bytes: None,
            map: None,
            named: None,
            legacy: None,
            em: 1.0,
            vertical: false,
            codes: Codes::One,
            simple: Box::new([UNKNOWN; 256]),
            cid: Vec::new(),
            cid_other: 0.0,
        }
    }

    /// The first character code of `s` and its length in bytes.
    pub fn next(&self, s: &[u8]) -> (usize, usize) {
        let one = s.len() == 1
            || match self.codes {
                Codes::One => true,
                Codes::Two => false,
                Codes::Mixed => s[0] < 0x80,
            };
        if one {
            return (s[0].into(), 1);
        }
        (usize::from(s[0]) << 8 | usize::from(s[1]), 2)
    }

    /// The advance of a code for a font size of 1, estimated when the font
    /// does not say (false).
    pub fn width(&self, code: usize) -> (f64, bool) {
        let mut guess = 0.5;
        let w = if self.codes == Codes::One {
            self.simple[code]
        } else {
            if code >= 0x80 {
                guess = 1.0;
            }
            let c = code as i64;
            // The first entry that starts there, or else the last before.
            let at = self.cid.partition_point(|e| e.first < c);
            let exact = self.cid.get(at).filter(|e| e.first == c);
            let e = exact.or_else(|| self.cid.get(at.checked_sub(1)?));
            match e.filter(|e| c <= e.last) {
                Some(e) => match &e.each {
                    Some(each) => each[(c - e.first) as usize],
                    None => e.all,
                },
                None => self.cid_other,
            }
        };
        // A width of 0 is no width for text that is read.
        if !(w > 0.01 && w < 100.0) {
            return (guess * self.em, false);
        }
        (w.into(), true)
    }

    /// Reads the encoding and the widths, when the font is first selected;
    /// false when its map is too large.
    pub fn load(&mut self) -> Res<bool> {
        if !self.loaded {
            if let Some(v) = self.v.clone() {
                // (Once, also when it fails.)
                self.loaded = true;
                self.read(&v)?;
            }
        }
        Ok(!self.map.as_ref().is_some_and(|m| m.over))
    }

    fn read(&mut self, v: &Value<'d>) -> Res<()> {
        let subtype = v.key("Subtype")?;
        if subtype.is_name("Type0") {
            self.read_cid(v)?;
            return self.read_encoding(v);
        }
        self.read_encoding(v)?;
        let mut unit = 0.001;
        let type3 = subtype.is_name("Type3");
        if type3 {
            let m = v.key("FontMatrix")?;
            if m.len() == 6 {
                unit = m.index(0)?.float().abs();
            }
        }
        let (first, ws) = (v.key("FirstChar")?.int(), v.key("Widths")?);
        let (mut sum, mut n) = (0.0, 0);
        for i in 0..ws.len().min(256) {
            let Ok(c) = usize::try_from(first.wrapping_add(i as i64)) else {
                continue;
            };
            if let Some(e) = self.simple.get_mut(c) {
                let w = ws.index(i)?.float() * unit;
                *e = w as f32;
                if w > 0.0 {
                    sum += w;
                    n += 1;
                }
            }
        }
        if type3 && n > 0 {
            // Its size is in units of its own: take glyphs to be half as wide
            // as high.
            self.em = 2.0 * sum / f64::from(n);
        } else if ws.len() == 0 {
            if let Some(t) = standard_widths(&v.key("BaseFont")?.name()) {
                self.simple[0x20..0x20 + t.len()].copy_from_slice(&t);
            }
        }
        Ok(())
    }

    fn read_cid(&mut self, v: &Value<'d>) -> Res<()> {
        let enc = v.key("Encoding")?;
        let name = String::from_utf8_lossy(&enc.name()).into_owned();
        self.vertical = name.ends_with("-V");
        if enc.kind() == Kind::Stream {
            self.vertical = enc.key("WMode")?.int() == 1;
        }
        (self.codes, self.cid_other) = (Codes::Two, UNKNOWN);
        if enc.kind() == Kind::Name && !name.starts_with("Identity") {
            // Predefined CMaps: widths are by CID, and the CMap is not at
            // hand.
            if !name.contains("UCS2") && !name.contains("UTF16") {
                self.codes = Codes::Mixed;
            }
            return Ok(());
        }
        let d = v.key("DescendantFonts")?.index(0)?;
        let dw = d.key("DW")?;
        self.cid_other = if dw.is_null() {
            1.0
        } else {
            (dw.float() / 1000.0) as f32
        };
        let w = d.key("W")?;
        let (mut read, mut i) = (0, 0);
        while i + 1 < w.len() && read < MAX_WIDTHS {
            let (first, second) = (w.index(i)?.int(), w.index(i + 1)?);
            if second.kind() == Kind::Array {
                let n = second.len().min(MAX_WIDTHS - read);
                let mut each = Vec::with_capacity(n);
                for k in 0..n {
                    each.push((second.index(k)?.float() / 1000.0) as f32);
                }
                self.cid.push(CidWidth {
                    first,
                    last: first.saturating_add(n as i64 - 1),
                    each: Some(each),
                    all: 0.0,
                });
                read += n + 2;
                i += 2;
                continue;
            }
            if i + 2 >= w.len() {
                break;
            }
            self.cid.push(CidWidth {
                first,
                last: second.int(),
                each: None,
                all: (w.index(i + 2)?.float() / 1000.0) as f32,
            });
            read += 3;
            i += 3;
        }
        self.cid.sort_by_key(|e| e.first);
        Ok(())
    }

    /// Decides how [`Font::decode`] reads the font's codes.
    fn read_encoding(&mut self, v: &Value<'d>) -> Res<()> {
        let (enc, map) = (v.key("Encoding")?, v.key("ToUnicode")?);
        if enc.kind() == Kind::Dict {
            self.bytes = Some(Box::new([const { None }; 256]));
        }
        let has_map = map.kind() == Kind::Stream;
        let mut size = None;
        self.choose_map(&enc, &map, &mut size)?;
        // The parser reads the map itself for these encodings, and looks
        // through all of it for every code.
        if has_map
            && self.map.is_none()
            && self.legacy.is_none()
            && (enc.is_null() || enc.is_name("Identity-H"))
        {
            let size = match size {
                Some(n) => n,
                None => CMap::read(&map)?.size(),
            };
            self.cost = 1 + size as i64;
        }
        Ok(())
    }

    fn choose_map(
        &mut self,
        enc: &Value<'d>,
        map: &Value<'d>,
        size: &mut Option<usize>,
    ) -> Res<()> {
        let mut read = || {
            let m = CMap::read(map)?;
            *size = Some(m.size());
            Ok::<_, Fail>(Some(m).filter(|m| !m.is_empty()))
        };
        if self.codes == Codes::One {
            if map.kind() != Kind::Stream || enc.kind() == Kind::Name {
                return Ok(());
            }
            if enc.kind() == Kind::Dict {
                // The codes named "g12" and the like: the name says nothing.
                let (d, mut code) = (enc.key("Differences")?, 0);
                for i in 0..d.len().min(1024) {
                    let e = d.index(i)?;
                    match e.kind() {
                        Kind::Int => code = e.int(),
                        Kind::Name => {
                            let name = e.name();
                            let digits = name.iter().any(u8::is_ascii_digit);
                            if (0..256).contains(&code) && digits && !name.starts_with(b"uni") {
                                let n = self.named.get_or_insert_with(|| Box::new([false; 256]));
                                n[code as usize] = true;
                            }
                            code = code.wrapping_add(1);
                        }
                        _ => {}
                    }
                }
                if self.named.is_none() {
                    return Ok(());
                }
            }
            self.map = read()?;
            return Ok(());
        }
        if map.kind() == Kind::Stream {
            self.map = read()?;
        }
        if self.map.is_none() && enc.kind() == Kind::Name {
            let name = String::from_utf8_lossy(&enc.name()).into_owned();
            if name.contains("UCS2") || name.contains("UTF16") {
                self.legacy = Some(Legacy::Utf16);
            } else if name.starts_with("KSC") {
                self.legacy = Some(Legacy::EucKr);
            }
        }
        Ok(())
    }

    /// Maps the character codes of `raw` to text. The parser's encoders are
    /// used where they apply; they do not read the /ToUnicode map of a font
    /// whose encoding only holds made-up glyph names (Ghostscript's Type 3
    /// fonts), miscount its ranges past the low byte, and leave the Korean
    /// predefined CMaps undecoded. `more` is asked on the way whether to go
    /// on, with the length of the text so far.
    pub fn decode(&mut self, mut raw: &[u8], more: &dyn Fn(usize) -> bool) -> Res<Vec<u8>> {
        /// Codes decoded between two checks.
        const STEP: usize = 1 << 10;
        match self.legacy {
            Some(Legacy::Utf16) => {
                let mut s = utf16(&raw[..raw.len() & !1])?;
                if !raw.len().is_multiple_of(2) {
                    s.push('\u{FFFD}');
                }
                return Ok(s.into_bytes());
            }
            Some(Legacy::EucKr) => {
                let (s, _) = encoding_rs::EUC_KR.decode_without_bom_handling(raw);
                return Ok(s.into_owned().into_bytes());
            }
            None => {}
        }
        if self.map.is_none() && self.bytes.is_none() {
            return self.plain(raw);
        }
        let mut out: Vec<u8> = Vec::new();
        let mut i = 1;
        while let Some(&c) = raw.first() {
            if i % STEP == 0 && !more(out.len()) {
                break;
            }
            i += 1;
            let by_byte = match &self.named {
                Some(n) => !n[usize::from(c)],
                None => self.map.is_none(),
            };
            let Some(m) = self.map.as_mut() else {
                out.extend(self.by_byte(c)?);
                raw = &raw[1..];
                continue;
            };
            let n = match self.codes {
                Codes::One => 1,
                _ => m.code_len(raw),
            };
            if by_byte {
                out.extend(self.by_byte(c)?);
            } else if let Some(s) = m.lookup(&raw[..n]) {
                out.extend(s.as_bytes());
            } else if n == 1 && (b' '..0x7f).contains(&c) {
                out.push(c);
            } else {
                out.extend("\u{FFFD}".as_bytes());
            }
            raw = &raw[n..];
        }
        Ok(out)
    }

    /// What the parser's encoder makes of `raw`.
    fn plain(&mut self, raw: &[u8]) -> Res<Vec<u8>> {
        if self.encoder.is_none() {
            let v = self.v.as_ref();
            self.encoder = Some(v.map_or(Ok(Encoder::None), Encoder::of)?);
        }
        match &self.encoder {
            Some(e) => e.decode(raw),
            None => Ok(raw.to_vec()),
        }
    }

    /// [`Font::plain`] for one byte. For a font with /Differences it goes
    /// through all of them.
    fn by_byte(&mut self, c: u8) -> Res<Vec<u8>> {
        if let Some(Some(s)) = self.bytes.as_ref().map(|b| &b[usize::from(c)]) {
            return Ok(s.clone());
        }
        let s = self.plain(&[c])?;
        if let Some(b) = &mut self.bytes {
            b[usize::from(c)] = Some(s.clone());
        }
        Ok(s)
    }
}

/// The widths of the characters 0x20-0x7E of the standard fonts (Adobe font
/// metrics, WinAnsiEncoding), three hexadecimal digits each: a PDF may use
/// these fonts without giving their widths.
const HELVETICA: &str = "11611616322c22c37929b0bf14d14d18524811614d11611622c22c22c22c22c22c22c22c22c22c11611624824824822c3f729b29b2d22d229b26330a2d21161f429b22c3412d230a29b30a2d229b2632d229b3b029b29b2631161161161d522c14d22c22c1f422c22c11622c22c0de0de1f40de34122c22c22c22c14d1f411622c1f42d21f41f41f414e10414e248";
const HELVETICA_BOLD: &str = "11614d1da22c22c3792d20ee14d14d18524811614d11611622c22c22c22c22c22c22c22c22c22c14d14d2482482482633cf2d22d22d22d229b26330a2d211622c2d22633412d230a29b30a2d229b2632d229b3b029b29b26314d11614d24822c14d22c26322c26322c14d26326311611622c11637926326326326318522c14d26322c30a22c22c1f4185118185248";
const TIMES: &str = "0fa14d1981f41f434130a0b414d14d1f42340fa14d0fa1161f41f41f41f41f41f41f41f41f41f41161162342342341bc3992d229b29b2d226322c2d22d214d1852d22633792d22d222c2d229b22c2632d22d23b02d22d226314d11614d1d51f414d1bc1f41bc1f41bc14d1f41f41161161f411630a1f41f41f41f414d1851161f41f42d21f41f41bc1e00c81e021d";
const TIMES_BOLD: &str = "0fa14d22b1f41f43e834111614d14d1f423a0fa14d0fa1161f41f41f41f41f41f41f41f41f41f414d14d23a23a23a1f43a22d229b2d22d229b26330a30a1851f430a29b3b02d230a26330a2d222c29b2d22d23e82d22d229b14d11614d2451f414d1f422c1bc22c1bc14d1f422c11614d22c11634122c1f422c22c1bc18514d22c1f42d21f41f41bc18a0dc18a208";

/// The widths of the characters from ' ' on of a standard font (or one of its
/// usual names).
fn standard_widths(base: &[u8]) -> Option<Vec<f32>> {
    let n = String::from_utf8_lossy(base).to_lowercase();
    if n.contains("courier") {
        return Some(vec![0.6; 0x5f]);
    }
    let bold = n.contains("bold");
    let sans = n.starts_with("helvetica") || n.starts_with("arial") && !n.contains("narrow");
    let table = match (sans, n.starts_with("times")) {
        (true, _) if bold => HELVETICA_BOLD,
        (true, _) => HELVETICA,
        (_, true) if bold => TIMES_BOLD,
        (_, true) => TIMES,
        _ => return None,
    };
    let width = |w: &[u8]| {
        let digit = |n: u32, c: &u8| n << 4 | (*c as char).to_digit(16).unwrap_or(0);
        w.iter().fold(0, digit) as f32 / 1000.0
    };
    Some(table.as_bytes().chunks_exact(3).map(width).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables() {
        assert_eq!(glyph(b"Aacute"), Some('Á'));
        assert_eq!(glyph(b"hyphen"), Some('-'));
        assert_eq!(glyph(b"g12"), None);
        for t in [HELVETICA, HELVETICA_BOLD, TIMES, TIMES_BOLD] {
            assert_eq!(t.len(), 3 * 0x5f);
        }
        let w = standard_widths(b"ArialMT").unwrap();
        assert_eq!((w[0], w[0x5e]), (0.278, 0.584));
        assert!(standard_widths(b"Malgun").is_none());
    }
}
