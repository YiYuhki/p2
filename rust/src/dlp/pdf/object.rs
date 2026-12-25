//! Reads the objects and streams of a PDF file, after
//! github.com/ledongthuc/pdf (BSD licence, The Go Authors), whose readings
//! the Go gateway gives. What it cannot read, poppler gets (see
//! [`crate::dlp::convert`]). The crates that read text from PDFs do not say
//! where it stands.
//!
//! The file is not trusted: nothing here recurses deeper than
//! [`MAX_NESTING`], and every object is looked up through [`Doc::read_at`],
//! which ends loops ([`Fail::Stop`]).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufReader, Read};
use std::rc::Rc;

use aes::cipher::{BlockDecrypt, KeyInit};
use md5::{Digest, Md5};

use crate::dlp::inflate::Zlib;

/// Why reading ended.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Fail {
    /// The file is malformed, or needs what is not supported.
    Bad(&'static str),
    /// It needs a password.
    Password,
    /// The read allowance ran out (see [`Doc::read_at`]).
    Loop,
    /// A limit that is reported already.
    Stop,
}

pub(super) type Res<T> = Result<T, Fail>;

/// Nesting of dictionaries, arrays and object definitions.
const MAX_NESTING: usize = 1000;
/// Object streams that lie in object streams.
const MAX_LOOKUPS: usize = 32;

/// The allowance for reading a file: far more than reading every object many
/// times over. Each read is charged what it returns and [`READ_COST`] on top,
/// so a loop over a tiny section runs out too. Files of a hundred thousand
/// small objects, each looked up several times, take 11 to 18 times their
/// size.
const READ_FACTOR: i64 = 64;
const READ_FLOOR: i64 = 256 << 20;
const READ_COST: i64 = 256;

/// Object streams kept decompressed: every object in one is looked up by
/// itself. Of what is larger, or more than fits, each lookup reads the stream
/// again.
const MAX_KEPT_STREAM: usize = 4 << 20;
const MAX_KEPT: usize = 32 << 20;
/// What an object listed in one takes of that.
const KEPT_ENTRY: usize = 32;

/// A size no memory has: asking for it is an error of the file.
const ABSURD: i64 = 1 << 42;
/// More than any child process has: the file is given up, as it is when the
/// memory for less than that runs out, which ends the process.
const TOO_LARGE: i64 = 1 << 30;

thread_local! {
    /// The file needed more than [`TOO_LARGE`].
    static NO_MEMORY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Gives the file up for the memory it needs.
pub(super) fn too_large() -> Fail {
    NO_MEMORY.set(true);
    Fail::Stop
}

/// Whether the memory did not suffice since the last call.
pub(super) fn no_memory() -> bool {
    NO_MEMORY.replace(false)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) struct Ptr {
    pub id: u32,
    pub gen: u16,
}

pub(super) type Dict = BTreeMap<Rc<[u8]>, Obj>;

#[derive(Clone)]
pub(super) enum Obj {
    Null,
    Bool,
    Int(i64),
    Real(f64),
    Str(Rc<[u8]>),
    Name(Rc<[u8]>),
    /// (PostScript programs change dictionaries they refer to.)
    Dict(Rc<RefCell<Dict>>),
    Array(Rc<[Obj]>),
    Stream(Rc<Stream>),
    Ptr(Ptr),
    Def(Ptr, Rc<Obj>),
    Keyword(Rc<[u8]>),
    Eof,
}

impl Obj {
    fn is_keyword(&self, k: &str) -> bool {
        matches!(self, Obj::Keyword(b) if **b == *k.as_bytes())
    }

    fn is_name(&self, k: &str) -> bool {
        matches!(self, Obj::Name(b) if **b == *k.as_bytes())
    }

    fn int(&self) -> Option<i64> {
        match self {
            Obj::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn new_dict() -> Obj {
        Obj::Dict(Rc::default())
    }
}

type DictRef = Rc<RefCell<Dict>>;

fn entry(d: &DictRef, key: &str) -> Obj {
    let d = d.borrow();
    d.get(key.as_bytes()).cloned().unwrap_or(Obj::Null)
}

pub(super) struct Stream {
    dict: DictRef,
    ptr: Ptr,
    offset: i64,
}

#[derive(Clone, Copy, Default)]
struct Xref {
    ptr: Ptr,
    /// The object stream that holds the object.
    stream: Option<Ptr>,
    offset: i64,
}

/// The error of [`Doc::read_at`] when the allowance has run out.
#[derive(Debug)]
struct Exhausted;

impl std::fmt::Display for Exhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("read allowance exhausted")
    }
}

impl std::error::Error for Exhausted {}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Fail {
        match e.get_ref() {
            Some(e) if e.is::<Exhausted>() => Fail::Loop,
            _ => Fail::Bad("malformed stream"),
        }
    }
}

/// A file.
pub(super) struct Doc<'a> {
    data: &'a [u8],
    left: Cell<i64>,
    lookups: Cell<usize>,
    kept: RefCell<Kept>,
    xref: Vec<Xref>,
    trailer: Obj,
    trailer_ptr: Ptr,
    /// The key of an encrypted file, and whether it is for AES.
    key: Option<(Vec<u8>, bool)>,
}

/// The object streams kept (see [`MAX_KEPT`]); None: read it each time.
#[derive(Default)]
struct Kept {
    streams: HashMap<Ptr, Option<Rc<ObjStream>>>,
    size: usize,
}

/// A decompressed object stream.
struct ObjStream {
    data: Rc<[u8]>,
    /// Where each object is.
    index: HashMap<u32, i64>,
}

/// Part of the file.
struct Section<'d> {
    doc: &'d Doc<'d>,
    at: i64,
    end: i64,
}

impl Read for Section<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.at >= self.end {
            return Ok(0);
        }
        let n = (self.end - self.at).min(out.len() as i64) as usize;
        let n = self.doc.read_at(&mut out[..n], self.at)?;
        self.at += n as i64;
        Ok(n)
    }
}

// ---- tokens and objects ----

const BUF: usize = 4096;
/// What is read first where an object is looked up: most are shorter.
const FIRST: usize = 256;

struct Buffer<'d> {
    r: Box<dyn Read + 'd>,
    buf: Vec<u8>,
    pos: usize,
    /// The size of the next read.
    step: usize,
    /// The offset of the end of `buf`.
    offset: i64,
    unread: Vec<Obj>,
    allow_eof: bool,
    allow_ptr: bool,
    allow_stream: bool,
    eof: bool,
    key: Option<&'d (Vec<u8>, bool)>,
    /// The object being defined.
    ptr: Ptr,
    depth: usize,
}

fn is_space(c: u8) -> bool {
    matches!(c, 0 | b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

fn is_delim(c: u8) -> bool {
    b"<>()[]{}/%".contains(&c)
}

fn unhex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Integers and reals; an error for numbers out of range.
fn number(s: &[u8]) -> Option<Res<Obj>> {
    let digits = s.strip_prefix(b"+").or(s.strip_prefix(b"-")).unwrap_or(s);
    let dots = digits.iter().filter(|&&c| c == b'.').count();
    if digits.is_empty() || dots > 1 || !digits.iter().all(|c| c.is_ascii_digit() || *c == b'.') {
        return None;
    }
    let s = std::str::from_utf8(s).ok()?;
    let n = if dots == 0 {
        s.parse().ok().map(Obj::Int)
    } else {
        let f = s.parse().ok();
        f.filter(|f: &f64| f.is_finite()).map(Obj::Real)
    };
    Some(n.ok_or(Fail::Bad("invalid number")))
}

impl<'d> Buffer<'d> {
    fn new(r: impl Read + 'd, offset: i64) -> Self {
        Buffer {
            r: Box::new(r),
            buf: Vec::new(),
            pos: 0,
            step: BUF,
            offset,
            unread: Vec::new(),
            allow_eof: false,
            allow_ptr: true,
            allow_stream: true,
            eof: false,
            key: None,
            ptr: Ptr::default(),
            depth: 0,
        }
    }

    /// Reads on; false at the end.
    fn reload(&mut self) -> Res<bool> {
        if self.offset < 0 {
            return Err(Fail::Bad("negative offset"));
        }
        self.buf.resize(self.step, 0);
        self.step = (2 * self.step).min(BUF);
        self.pos = 0;
        let res = self.r.read(&mut self.buf);
        self.buf.truncate(*res.as_ref().unwrap_or(&0));
        match res? {
            0 if self.allow_eof => {
                self.eof = true;
                Ok(false)
            }
            0 => Err(Fail::Bad("unexpected end")),
            n => {
                self.offset += n as i64;
                Ok(true)
            }
        }
    }

    /// The next byte, a line end after the last one.
    fn byte(&mut self) -> Res<u8> {
        if self.pos >= self.buf.len() {
            self.reload()?;
        }
        let Some(&c) = self.buf.get(self.pos) else {
            return Ok(b'\n');
        };
        self.pos += 1;
        Ok(c)
    }

    fn unbyte(&mut self) {
        self.pos = self.pos.saturating_sub(1);
    }

    fn seek_forward(&mut self, to: i64) -> Res<()> {
        while self.offset < to {
            if !self.reload()? {
                return Ok(());
            }
        }
        let back = usize::try_from(self.offset - to).ok();
        let pos = back.and_then(|b| self.buf.len().checked_sub(b));
        self.pos = pos.ok_or(Fail::Bad("offset in an object stream"))?;
        Ok(())
    }

    fn token(&mut self) -> Res<Obj> {
        if let Some(t) = self.unread.pop() {
            return Ok(t);
        }
        let mut c = self.byte()?;
        loop {
            if is_space(c) {
                if self.eof {
                    return Ok(Obj::Eof);
                }
                c = self.byte()?;
            } else if c == b'%' {
                while c != b'\r' && c != b'\n' {
                    c = self.byte()?;
                }
            } else {
                break;
            }
        }
        match c {
            b'<' | b'>' => {
                if self.byte()? == c {
                    return Ok(Obj::Keyword([c, c].into()));
                }
                self.unbyte();
                if c == b'<' {
                    return self.hex_string();
                }
                Err(Fail::Bad("unexpected delimiter"))
            }
            b'(' => self.literal_string(),
            b'[' | b']' | b'{' | b'}' => Ok(Obj::Keyword([c].into())),
            b'/' => self.name(),
            _ if is_delim(c) => Err(Fail::Bad("unexpected delimiter")),
            _ => {
                self.unbyte();
                self.keyword()
            }
        }
    }

    fn hex_string(&mut self) -> Res<Obj> {
        let mut out = Vec::new();
        let mut digit = || loop {
            let c = self.byte()?;
            if self.eof {
                return Err(Fail::Bad("open string"));
            }
            if !is_space(c) {
                return Ok(c);
            }
        };
        loop {
            let a = digit()?;
            if a == b'>' {
                return Ok(Obj::Str(out.into()));
            }
            match (unhex(a), unhex(digit()?)) {
                (Some(a), Some(b)) => out.push(a << 4 | b),
                _ => return Err(Fail::Bad("malformed hex string")),
            }
        }
    }

    fn literal_string(&mut self) -> Res<Obj> {
        let mut out = Vec::new();
        let mut depth = 1;
        while !self.eof {
            let mut c = self.byte()?;
            match c {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                b'\\' => {
                    c = match self.byte()? {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b'b' => 8,
                        b't' => b'\t',
                        b'f' => 12,
                        c @ (b'(' | b')' | b'\\') => c,
                        b'\r' => {
                            if self.byte()? != b'\n' {
                                self.unbyte();
                            }
                            continue;
                        }
                        b'\n' => continue,
                        c @ b'0'..=b'7' => {
                            let mut x = u32::from(c - b'0');
                            for _ in 0..2 {
                                let c = self.byte()?;
                                if !(b'0'..=b'7').contains(&c) {
                                    self.unbyte();
                                    break;
                                }
                                x = 8 * x + u32::from(c - b'0');
                            }
                            u8::try_from(x).map_err(|_| Fail::Bad("invalid octal escape"))?
                        }
                        _ => return Err(Fail::Bad("invalid escape sequence")),
                    }
                }
                _ => {}
            }
            out.push(c);
        }
        Ok(Obj::Str(out.into()))
    }

    fn name(&mut self) -> Res<Obj> {
        let mut out = Vec::new();
        loop {
            let c = self.byte()?;
            if is_delim(c) || is_space(c) {
                self.unbyte();
                return Ok(Obj::Name(out.into()));
            }
            if c != b'#' {
                out.push(c);
                continue;
            }
            match (unhex(self.byte()?), unhex(self.byte()?)) {
                (Some(a), Some(b)) => out.push(a << 4 | b),
                _ => return Err(Fail::Bad("malformed name")),
            }
        }
    }

    fn keyword(&mut self) -> Res<Obj> {
        let mut out = Vec::new();
        loop {
            let c = self.byte()?;
            if is_delim(c) || is_space(c) {
                self.unbyte();
                break;
            }
            out.push(c);
        }
        if out == b"true" || out == b"false" {
            return Ok(Obj::Bool);
        }
        number(&out).unwrap_or_else(|| Ok(Obj::Keyword(out.into())))
    }

    fn object(&mut self) -> Res<Obj> {
        if self.depth >= MAX_NESTING {
            return Err(Fail::Bad("object nesting"));
        }
        self.depth += 1;
        let res = self.object_inner();
        self.depth -= 1;
        res
    }

    fn object_inner(&mut self) -> Res<Obj> {
        let t = self.token()?;
        let n = match &t {
            Obj::Keyword(k) => {
                return match &**k {
                    // (The last two end a dictionary or an array.)
                    b"null" | b">>" | b"]" => Ok(Obj::Null),
                    b"<<" => self.dict(),
                    b"[" => self.array(),
                    _ => Err(Fail::Bad("unexpected keyword")),
                };
            }
            Obj::Str(s) => {
                if let Some((key, aes)) = self.key.filter(|_| self.ptr.id != 0) {
                    return decrypt_string(key, *aes, self.ptr, s);
                }
                return Ok(t);
            }
            Obj::Int(n) if self.allow_ptr => u32::try_from(*n),
            _ => return Ok(t),
        };
        let Ok(id) = n else {
            return Ok(t);
        };
        let t2 = self.token()?;
        if let Some(gen) = t2.int().and_then(|n| u16::try_from(n).ok()) {
            let ptr = Ptr { id, gen };
            let t3 = self.token()?;
            if t3.is_keyword("R") {
                return Ok(Obj::Ptr(ptr));
            }
            if t3.is_keyword("obj") {
                let old = std::mem::replace(&mut self.ptr, ptr);
                let obj = self.object()?;
                if !matches!(obj, Obj::Stream(_)) && !self.token()?.is_keyword("endobj") {
                    return Err(Fail::Bad("missing endobj"));
                }
                self.ptr = old;
                return Ok(Obj::Def(ptr, Rc::new(obj)));
            }
            self.unread.push(t3);
        }
        self.unread.push(t2);
        Ok(t)
    }

    fn array(&mut self) -> Res<Obj> {
        let mut out = Vec::new();
        loop {
            let t = self.token()?;
            if matches!(t, Obj::Eof) || t.is_keyword("]") {
                return Ok(Obj::Array(out.into()));
            }
            self.unread.push(t);
            out.push(self.object()?);
        }
    }

    fn dict(&mut self) -> Res<Obj> {
        let mut out = Dict::new();
        loop {
            match self.token()? {
                Obj::Eof => break,
                Obj::Name(n) => {
                    let v = self.object()?;
                    out.insert(n, v);
                }
                t if t.is_keyword(">>") => break,
                _ => return Err(Fail::Bad("unexpected key in a dictionary")),
            }
        }
        let dict = Rc::new(RefCell::new(out));
        if !self.allow_stream {
            return Ok(Obj::Dict(dict));
        }
        let t = self.token()?;
        if !t.is_keyword("stream") {
            self.unread.push(t);
            return Ok(Obj::Dict(dict));
        }
        match self.byte()? {
            b'\r' => {
                if self.byte()? != b'\n' {
                    self.unbyte();
                }
            }
            b'\n' => {}
            _ => return Err(Fail::Bad("stream not followed by a line end")),
        }
        Ok(Obj::Stream(Rc::new(Stream {
            dict,
            ptr: self.ptr,
            offset: self.offset - self.buf.len() as i64 + self.pos as i64,
        })))
    }
}

// ---- the file ----

/// `n` as a length to allocate.
fn length(n: i64) -> Res<usize> {
    if !(0..ABSURD).contains(&n) {
        return Err(Fail::Bad("absurd size"));
    }
    if n > TOO_LARGE {
        return Err(too_large());
    }
    Ok(n as usize)
}

/// The entry `x` of a table, which grows to hold it.
fn slot(table: &mut Vec<Xref>, x: i64) -> Res<&mut Xref> {
    let x = length(x)?;
    if x >= table.len() {
        length((x * size_of::<Xref>()) as i64)?;
        table.resize(x + 1, Xref::default());
    }
    Ok(&mut table[x])
}

/// Where the line `s` starts, the last one in `b`.
fn last_line(b: &[u8], s: &[u8]) -> Option<usize> {
    let line_end = |c: u8| c == b'\n' || c == b'\r';
    let mut max = b.len();
    loop {
        let i = b[..max].windows(s.len()).rposition(|w| w == s)?;
        if i == 0 || i + s.len() >= b.len() {
            return None;
        }
        if line_end(b[i - 1]) && line_end(b[i + s.len()]) {
            return Some(i);
        }
        max = i;
    }
}

/// A cross-reference table, the object its trailer is in, and the trailer.
type Section0 = (Vec<Xref>, Ptr, DictRef);

impl<'a> Doc<'a> {
    /// Opens a file: reads its cross-reference tables, and works out the key
    /// if it is encrypted without a password.
    pub fn open(data: &'a [u8]) -> Res<Doc<'a>> {
        let mut doc = Doc {
            data,
            left: Cell::new((READ_FACTOR * data.len() as i64).max(READ_FLOOR)),
            lookups: Cell::new(0),
            kept: RefCell::default(),
            xref: Vec::new(),
            trailer: Obj::Null,
            trailer_ptr: Ptr::default(),
            key: None,
        };
        let version = data.get(..9).is_some_and(|h| {
            h.starts_with(b"%PDF-1.")
                && (b'0'..=b'7').contains(&h[7])
                && matches!(h[8], b'\r' | b'\n')
        });
        const TAIL: usize = 100;
        if !version || data.len() < TAIL {
            return Err(Fail::Bad("invalid header"));
        }
        let start = data.len() - TAIL;
        let end = data[start..]
            .iter()
            .rposition(|c| !b"\r\n\t ".contains(c))
            .map_or(0, |i| i + 1);
        let tail = &data[start..start + end];
        if !tail.ends_with(b"%%EOF") {
            return Err(Fail::Bad("missing %%EOF"));
        }
        let at = last_line(tail, b"startxref").ok_or(Fail::Bad("missing startxref"))?;
        let (xref, ptr, trailer) = doc.first_section((start + at) as i64)?;
        let encrypted = !matches!(entry(&trailer, "Encrypt"), Obj::Null);
        doc.xref = xref;
        doc.trailer_ptr = ptr;
        doc.trailer = Obj::Dict(trailer);
        if encrypted {
            let key = doc.find_key()?;
            doc.key = Some(key);
        }
        Ok(doc)
    }

    fn first_section(&self, startxref: i64) -> Res<Section0> {
        let mut b = self.buffer(startxref);
        if !b.token()?.is_keyword("startxref") {
            return Err(Fail::Bad("missing startxref"));
        }
        let at = b.token()?.int().ok_or(Fail::Bad("startxref"))?;
        let mut b = self.buffer(at);
        let t = b.token()?;
        if t.is_keyword("xref") {
            self.xref_table(b)
        } else if t.int().is_some() {
            b.unread.push(t);
            self.xref_stream(b)
        } else {
            Err(Fail::Bad("cross-reference table not found"))
        }
    }

    /// Reads from the file. Every lookup of an object reads the file again,
    /// so a loop over cyclic references shows up as reading without end.
    fn read_at(&self, out: &mut [u8], at: i64) -> io::Result<usize> {
        self.charge(0)?;
        let at = usize::try_from(at).map_err(|_| io::ErrorKind::InvalidInput)?;
        let rest = self.data.get(at..).unwrap_or(&[]);
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        self.left.set(self.left.get() - n as i64);
        Ok(n)
    }

    /// Takes a read of `n` bytes from the allowance.
    fn charge(&self, n: usize) -> io::Result<()> {
        let left = self.left.get();
        if left <= 0 {
            return Err(io::Error::other(Exhausted));
        }
        self.left.set(left - READ_COST - n as i64);
        Ok(())
    }

    fn section(&self, at: i64, len: i64) -> Section<'_> {
        Section {
            doc: self,
            at,
            end: at.saturating_add(len),
        }
    }

    /// The tokens of the file from offset `at` on.
    fn buffer(&self, at: i64) -> Buffer<'_> {
        let end = self.data.len() as i64;
        let mut b = Buffer::new(self.section(at, end.saturating_sub(at)), at);
        b.step = FIRST;
        b
    }

    /// The share of the allowance that was used.
    #[cfg(test)]
    pub fn used(&self) -> f64 {
        let all = (READ_FACTOR * self.data.len() as i64).max(READ_FLOOR);
        1.0 - self.left.get() as f64 / all as f64
    }

    pub fn trailer(&self) -> Value<'_> {
        Value {
            doc: Some(self),
            ptr: self.trailer_ptr,
            obj: self.trailer.clone(),
        }
    }

    fn xref_table(&self, mut b: Buffer<'_>) -> Res<Section0> {
        let mut table = Vec::new();
        let trailer = xref_section(&mut b, &mut table)?;
        let mut prev = entry(&trailer, "Prev");
        while !matches!(prev, Obj::Null) {
            let at = prev.int().ok_or(Fail::Bad("xref Prev is no integer"))?;
            let mut b = self.buffer(at);
            if !b.token()?.is_keyword("xref") {
                return Err(Fail::Bad("xref Prev does not point to xref"));
            }
            prev = entry(&xref_section(&mut b, &mut table)?, "Prev");
        }
        let size = entry(&trailer, "Size").int();
        let size = size.ok_or(Fail::Bad("trailer without Size"))?;
        if size < table.len() as i64 {
            table.truncate(length(size)?);
        }
        Ok((table, Ptr::default(), trailer))
    }

    fn xref_stream(&self, mut b: Buffer<'_>) -> Res<Section0> {
        const NONE: Fail = Fail::Bad("cross-reference stream not found");
        let read = |b: &mut Buffer<'_>| {
            let Obj::Def(ptr, o) = b.object()? else {
                return Err(NONE);
            };
            let Obj::Stream(s) = &*o else {
                return Err(NONE);
            };
            if !entry(&s.dict, "Type").is_name("XRef") {
                return Err(Fail::Bad("xref stream without type XRef"));
            }
            Ok((ptr, s.clone()))
        };
        let (ptr, first) = read(&mut b)?;
        let size = entry(&first.dict, "Size").int();
        let size = size.ok_or(Fail::Bad("xref stream without Size"))?;
        length(size.saturating_mul(size_of::<Xref>() as i64))?;
        let mut table = vec![Xref::default(); length(size)?];
        self.xref_data(&first, &mut table, size)?;
        let mut prev = entry(&first.dict, "Prev");
        while !matches!(prev, Obj::Null) {
            let at = prev.int().ok_or(Fail::Bad("xref Prev is no integer"))?;
            let (_, s) = read(&mut self.buffer(at))?;
            let n = entry(&s.dict, "Size").int().unwrap_or(0);
            if n > size {
                return Err(Fail::Bad("xref prev stream larger than the last one"));
            }
            self.xref_data(&s, &mut table, n)?;
            prev = entry(&s.dict, "Prev");
        }
        Ok((table, ptr, first.dict.clone()))
    }

    fn xref_data(&self, s: &Rc<Stream>, table: &mut Vec<Xref>, size: i64) -> Res<()> {
        const BAD: Fail = Fail::Bad("malformed Index or W array");
        let ints = |o: &Obj| match o {
            Obj::Array(a) => a.iter().map(Obj::int).collect::<Option<Vec<i64>>>(),
            _ => None,
        };
        let index = match entry(&s.dict, "Index") {
            o @ Obj::Array(_) => ints(&o).ok_or(BAD)?,
            _ => vec![0, size],
        };
        let w = ints(&entry(&s.dict, "W")).ok_or(BAD)?;
        if index.len() % 2 != 0
            || !(3..=8).contains(&w.len())
            || w.iter().any(|n| !(0..ABSURD).contains(n))
        {
            return Err(BAD);
        }
        let mut row = vec![0u8; length(w.iter().sum())?];
        let value = Value {
            doc: Some(self),
            ptr: Ptr::default(),
            obj: Obj::Stream(s.clone()),
        };
        let mut data = value.reader()?;
        for pair in index.chunks_exact(2) {
            for i in 0..pair[1] {
                if read_full(&mut *data, &mut row)? < row.len() {
                    return Err(Fail::Bad("unexpected end of an xref stream"));
                }
                let (mut at, mut v) = (0, [0i64; 3]);
                for (v, &w) in v.iter_mut().zip(&w) {
                    let f = &row[at..at + w as usize];
                    *v = f.iter().fold(0, |x, &c| x << 8 | i64::from(c));
                    at += w as usize;
                }
                if w[0] == 0 {
                    v[0] = 1;
                }
                let x = pair[0].checked_add(i).ok_or(BAD)?;
                let e = slot(table, x)?;
                if e.ptr != Ptr::default() {
                    continue;
                }
                let ptr = |id: i64, gen: i64| Ptr {
                    id: id as u32,
                    gen: gen as u16,
                };
                let (ptr, stream, offset) = match v[0] {
                    0 => (ptr(0, 65535), None, 0),
                    1 => (ptr(x, v[2]), None, v[1]),
                    2 => (ptr(x, 0), Some(ptr(v[1], 0)), v[2]),
                    _ => continue,
                };
                *e = Xref {
                    ptr,
                    stream,
                    offset,
                };
            }
        }
        Ok(())
    }

    /// The value of `obj`, found in the object `parent`.
    fn resolve<'d>(&'d self, parent: Ptr, obj: &Obj) -> Res<Value<'d>> {
        let value = |ptr, obj| match obj {
            Obj::Ptr(_) | Obj::Def(..) | Obj::Keyword(_) | Obj::Eof => {
                Err(Fail::Bad("unexpected value"))
            }
            obj => Ok(Value {
                doc: Some(self),
                ptr,
                obj,
            }),
        };
        let Obj::Ptr(ptr) = *obj else {
            return value(parent, obj.clone());
        };
        let Some(x) = self.xref.get(ptr.id as usize) else {
            return Ok(Value::null());
        };
        if x.ptr != ptr || x.stream.is_none() && x.offset == 0 {
            return Ok(Value::null());
        }
        let Some(holder) = x.stream else {
            let mut b = self.buffer(x.offset);
            b.key = self.key.as_ref();
            return match b.object()? {
                Obj::Def(p, o) if p == ptr => value(ptr, (*o).clone()),
                _ => Err(Fail::Bad("not the object looked for")),
            };
        };
        if self.lookups.get() >= MAX_LOOKUPS {
            return Err(Fail::Loop);
        }
        self.lookups.set(self.lookups.get() + 1);
        let res = self.in_stream(parent, holder, ptr.id);
        self.lookups.set(self.lookups.get() - 1);
        value(ptr, res?)
    }

    /// The object `id` in the object stream `holder`.
    fn in_stream(&self, parent: Ptr, holder: Ptr, id: u32) -> Res<Obj> {
        let known = self.kept.borrow().streams.get(&holder).cloned();
        let kept = match known {
            Some(k) => k,
            None => {
                let s = self.resolve(parent, &Obj::Ptr(holder))?;
                let k = self.keep(&s)?.map(Rc::new);
                self.kept.borrow_mut().streams.insert(holder, k.clone());
                k
            }
        };
        if let Some((s, &at)) = kept.as_ref().and_then(|s| Some((s, s.index.get(&id)?))) {
            let data = usize::try_from(at).ok().and_then(|at| s.data.get(at..));
            let data = data.ok_or(Fail::Bad("unexpected end"))?;
            self.charge(0)?;
            let mut b = Buffer::new(data, at);
            b.step = FIRST;
            b.allow_eof = true;
            let obj = b.object();
            self.charge(usize::try_from(b.offset - at).unwrap_or(0))?;
            return obj;
        }
        // (One that extends another, or that is broken or large.)
        let s = self.resolve(parent, &Obj::Ptr(holder))?;
        find_in_stream(s, id)
    }

    /// Decompresses an object stream if it is whole and there is room.
    fn keep(&self, s: &Value<'_>) -> Res<Option<ObjStream>> {
        if s.kind() != Kind::Stream || !s.key("Type")?.is_name("ObjStm") {
            return Ok(None);
        }
        let (n, first) = (s.key("N")?.int(), s.key("First")?.int());
        let room = MAX_KEPT.saturating_sub(self.kept.borrow().size);
        let most = room.min(MAX_KEPT_STREAM);
        let mut data = Vec::new();
        let read = s.reader()?.take(most as u64 + 1).read_to_end(&mut data);
        match read.map_err(Fail::from) {
            Err(Fail::Bad(_)) => return Ok(None),
            Err(e) => return Err(e),
            Ok(_) if data.len() > most || first <= 0 => return Ok(None),
            Ok(_) => {}
        }
        // (The table of contents is in front of the first object.)
        let mut index = HashMap::new();
        let mut b = Buffer::new(&data[..], 0);
        for _ in 0..n {
            let (Ok(id), Ok(at)) = (b.token(), b.token()) else {
                return Ok(None);
            };
            if data.len() + KEPT_ENTRY * index.len() > most {
                return Ok(None);
            }
            let (id, at) = (id.int().unwrap_or(0) as u32, at.int().unwrap_or(0));
            index.entry(id).or_insert(first.wrapping_add(at));
        }
        drop(b);
        self.kept.borrow_mut().size += data.len() + KEPT_ENTRY * index.len();
        Ok(Some(ObjStream {
            data: data.into(),
            index,
        }))
    }

    // ---- encryption (PDF 32000-1:2008, 7.6) ----

    /// The key for the empty user password: RC4 up to 128 bits, and AES-128.
    fn find_key(&self) -> Res<(Vec<u8>, bool)> {
        let Obj::Dict(trailer) = &self.trailer else {
            return Err(Fail::Bad("trailer"));
        };
        let enc = self.resolve(Ptr::default(), &entry(trailer, "Encrypt"))?;
        let Obj::Dict(enc) = enc.obj else {
            return Err(Fail::Bad("unsupported encryption"));
        };
        if !entry(&enc, "Filter").is_name("Standard") {
            return Err(Fail::Bad("unsupported encryption filter"));
        }
        let int = |k: &str| entry(&enc, k).int().unwrap_or(0);
        let bits = match int("Length") {
            0 => 40,
            n => n,
        };
        if bits % 8 != 0 || !(40..=128).contains(&bits) {
            return Err(Fail::Bad("malformed encryption key length"));
        }
        let v = int("V");
        if v != 1 && v != 2 && (v != 4 || !is_aes_v2(&enc)) {
            return Err(Fail::Bad("unsupported encryption version"));
        }
        let ids = entry(trailer, "ID");
        let id = match &ids {
            Obj::Array(a) => match a.first() {
                Some(Obj::Str(s)) => s,
                _ => return Err(Fail::Bad("missing ID in trailer")),
            },
            _ => return Err(Fail::Bad("missing ID in trailer")),
        };
        let r = int("R");
        if !(2..=4).contains(&r) {
            return Err(Fail::Bad("unsupported encryption revision"));
        }
        let (Obj::Str(o), Obj::Str(u)) = (entry(&enc, "O"), entry(&enc, "U")) else {
            return Err(Fail::Bad("missing O or U"));
        };
        if o.len() != 32 || u.len() != 32 {
            return Err(Fail::Bad("missing O or U"));
        }
        let hash = |parts: &[&[u8]]| {
            let mut h = Md5::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        };
        let access = (int("P") as u32).to_le_bytes();
        let mut key = hash(&[&PASSWORD_PAD, &o, &access, id]);
        let check = if r == 2 {
            key.truncate(5);
            let mut c = PASSWORD_PAD.to_vec();
            Rc4::new(&key).apply(&mut c);
            c
        } else {
            let n = bits as usize / 8;
            for _ in 0..50 {
                key = hash(&[&key[..n]]);
            }
            key.truncate(n);
            let mut c = hash(&[&PASSWORD_PAD, id]);
            for i in 0..=19 {
                let k: Vec<u8> = key.iter().map(|b| b ^ i).collect();
                Rc4::new(&k).apply(&mut c);
            }
            c
        };
        if !u.starts_with(&check) {
            return Err(Fail::Password);
        }
        Ok((key, v == 4))
    }
}

/// The object `id` of an object stream, or of those it extends.
fn find_in_stream(mut s: Value<'_>, id: u32) -> Res<Obj> {
    loop {
        if s.kind() != Kind::Stream || !s.key("Type")?.is_name("ObjStm") {
            return Err(Fail::Bad("not an object stream"));
        }
        let (n, first) = (s.key("N")?.int(), s.key("First")?.int());
        if first == 0 {
            return Err(Fail::Bad("missing First"));
        }
        let mut b = Buffer::new(s.reader()?, 0);
        b.allow_eof = true;
        for _ in 0..n {
            let t = b.token()?;
            let found = t.int().unwrap_or(0) as u32;
            let at = b.token()?.int().unwrap_or(0);
            if found == id {
                b.seek_forward(first.wrapping_add(at))?;
                return b.object();
            }
            if matches!(t, Obj::Eof) {
                break;
            }
        }
        let ext = s.key("Extends")?;
        if ext.kind() != Kind::Stream {
            return Err(Fail::Bad("cannot find object in stream"));
        }
        s = ext;
    }
}

/// Reads the entries of a cross-reference section and its trailer.
fn xref_section(b: &mut Buffer<'_>, table: &mut Vec<Xref>) -> Res<DictRef> {
    const BAD: Fail = Fail::Bad("malformed xref table");
    loop {
        let t = b.token()?;
        if t.is_keyword("trailer") {
            break;
        }
        let start = t.int().ok_or(BAD)?;
        let n = b.token()?.int().ok_or(BAD)?;
        for i in 0..n {
            let offset = b.token()?.int().ok_or(BAD)?;
            let gen = b.token()?.int().ok_or(BAD)? as u16;
            let kind = b.token()?;
            let used = kind.is_keyword("n");
            if !used && !kind.is_keyword("f") {
                return Err(BAD);
            }
            let x = start.checked_add(i).ok_or(BAD)?;
            let e = slot(table, x)?;
            if used && e.offset == 0 {
                *e = Xref {
                    ptr: Ptr { id: x as u32, gen },
                    stream: None,
                    offset,
                };
            }
        }
    }
    match b.object()? {
        Obj::Dict(d) => Ok(d),
        _ => Err(Fail::Bad("xref table without a trailer")),
    }
}

/// The parameters of AES-128 are as they must be.
fn is_aes_v2(enc: &DictRef) -> bool {
    let (Obj::Dict(cf), Obj::Name(stream), Obj::Name(string)) =
        (entry(enc, "CF"), entry(enc, "StmF"), entry(enc, "StrF"))
    else {
        return false;
    };
    let filter = cf.borrow().get(&stream).cloned();
    let Some(Obj::Dict(f)) = filter.filter(|_| stream == string) else {
        return false;
    };
    let event = entry(&f, "AuthEvent");
    (matches!(event, Obj::Null) || event.is_name("DocOpen"))
        && matches!(entry(&f, "Length"), Obj::Null | Obj::Int(16))
        && entry(&f, "CFM").is_name("AESV2")
}

const PASSWORD_PAD: [u8; 32] = [
    0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01, 0x08,
    0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A,
];

struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Rc4 {
        let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j.into());
        }
        Rc4 { s, i: 0, j: 0 }
    }

    fn apply(&mut self, b: &mut [u8]) {
        for c in b {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[usize::from(self.i)]);
            self.s.swap(self.i.into(), self.j.into());
            let k = self.s[usize::from(self.i)].wrapping_add(self.s[usize::from(self.j)]);
            *c ^= self.s[usize::from(k)];
        }
    }
}

/// The key of one object.
fn object_key(key: &[u8], aes: bool, ptr: Ptr) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(key);
    h.update(&ptr.id.to_le_bytes()[..3]);
    h.update(ptr.gen.to_le_bytes());
    if aes {
        h.update(b"sAlT");
    }
    h.finalize().into()
}

/// AES-128 in CBC mode; the padding stays.
struct Cbc {
    aes: aes::Aes128,
    last: [u8; 16],
}

impl Cbc {
    fn new(key: &[u8; 16], iv: [u8; 16]) -> Cbc {
        Cbc {
            aes: aes::Aes128::new(key.into()),
            last: iv,
        }
    }

    fn block(&mut self, b: &mut [u8; 16]) {
        let next = *b;
        self.aes.decrypt_block(b.into());
        for (c, k) in b.iter_mut().zip(self.last) {
            *c ^= k;
        }
        self.last = next;
    }
}

fn decrypt_string(key: &[u8], aes: bool, ptr: Ptr, s: &[u8]) -> Res<Obj> {
    let key = object_key(key, aes, ptr);
    let mut out = s.to_vec();
    if !aes {
        Rc4::new(&key).apply(&mut out);
        return Ok(Obj::Str(out.into()));
    }
    let Some((iv, body)) = out.split_first_chunk_mut::<16>() else {
        return Err(Fail::Bad("encrypted text too short"));
    };
    let mut cbc = Cbc::new(&key, *iv);
    let mut blocks = body.chunks_exact_mut(16);
    for b in &mut blocks {
        if let Ok(b) = b.try_into() {
            cbc.block(b);
        }
    }
    if !blocks.into_remainder().is_empty() {
        return Err(Fail::Bad("encrypted text is not full blocks"));
    }
    Ok(Obj::Str(out[16..].into()))
}

struct Rc4Reader<R>(Rc4, R);

impl<R: Read> Read for Rc4Reader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.1.read(out)?;
        self.0.apply(&mut out[..n]);
        Ok(n)
    }
}

struct CbcReader<R> {
    cbc: Cbc,
    r: R,
    block: [u8; 16],
    used: usize,
}

impl<R: Read> Read for CbcReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.used == 16 {
            match read_full(&mut self.r, &mut self.block)? {
                0 => return Ok(0),
                16 => {}
                _ => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
            self.cbc.block(&mut self.block);
            self.used = 0;
        }
        let n = out.len().min(16 - self.used);
        out[..n].copy_from_slice(&self.block[self.used..self.used + n]);
        self.used += n;
        Ok(n)
    }
}

/// Reads until `out` is full or the end.
fn read_full(r: &mut dyn Read, out: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < out.len() {
        match r.read(&mut out[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

// ---- values ----

/// A value, and the object it was found in: the one a reference named, or the
/// one that holds a direct value.
#[derive(Clone)]
pub(super) struct Value<'d> {
    doc: Option<&'d Doc<'d>>,
    pub ptr: Ptr,
    obj: Obj,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Kind {
    Null,
    Bool,
    Int,
    Real,
    Str,
    Name,
    Dict,
    Array,
    Stream,
}

impl<'d> Value<'d> {
    pub fn null() -> Self {
        Self::of(Obj::Null)
    }

    /// A value that is in no file.
    pub fn of(obj: Obj) -> Self {
        Value {
            doc: None,
            ptr: Ptr::default(),
            obj,
        }
    }

    pub fn kind(&self) -> Kind {
        match self.obj {
            Obj::Bool => Kind::Bool,
            Obj::Int(_) => Kind::Int,
            Obj::Real(_) => Kind::Real,
            Obj::Str(_) => Kind::Str,
            Obj::Name(_) => Kind::Name,
            Obj::Dict(_) => Kind::Dict,
            Obj::Array(_) => Kind::Array,
            Obj::Stream(_) => Kind::Stream,
            _ => Kind::Null,
        }
    }

    pub fn is_null(&self) -> bool {
        self.kind() == Kind::Null
    }

    pub fn is_name(&self, n: &str) -> bool {
        self.obj.is_name(n)
    }

    /// An integer, 0 for anything else.
    pub fn int(&self) -> i64 {
        self.obj.int().unwrap_or(0)
    }

    /// A number, 0 for anything else.
    pub fn float(&self) -> f64 {
        match self.obj {
            Obj::Real(f) => f,
            Obj::Int(n) => n as f64,
            _ => 0.0,
        }
    }

    /// A string, "" for anything else.
    pub fn string(&self) -> Rc<[u8]> {
        match &self.obj {
            Obj::Str(s) => s.clone(),
            _ => Rc::new([]),
        }
    }

    /// A name, "" for anything else.
    pub fn name(&self) -> Rc<[u8]> {
        match &self.obj {
            Obj::Name(s) => s.clone(),
            _ => Rc::new([]),
        }
    }

    fn dict(&self) -> Option<&DictRef> {
        match &self.obj {
            Obj::Dict(d) => Some(d),
            Obj::Stream(s) => Some(&s.dict),
            _ => None,
        }
    }

    fn find(&self, obj: &Obj) -> Res<Value<'d>> {
        match self.doc {
            Some(doc) => doc.resolve(self.ptr, obj),
            None => Ok(Value::of(obj.clone())),
        }
    }

    /// The entry of a dictionary (that of a stream too).
    pub fn key(&self, key: &str) -> Res<Value<'d>> {
        self.key_of(key.as_bytes())
    }

    pub fn key_of(&self, key: &[u8]) -> Res<Value<'d>> {
        let obj = self.dict().and_then(|d| d.borrow().get(key).cloned());
        match obj {
            Some(obj) => self.find(&obj),
            None => Ok(Value::null()),
        }
    }

    /// The keys of a dictionary, in order.
    pub fn keys(&self) -> Vec<Rc<[u8]>> {
        let keys = self.dict().map(|d| d.borrow().keys().cloned().collect());
        keys.unwrap_or_default()
    }

    /// The elements of an array.
    pub fn len(&self) -> usize {
        match &self.obj {
            Obj::Array(a) => a.len(),
            _ => 0,
        }
    }

    pub fn index(&self, i: usize) -> Res<Value<'d>> {
        match &self.obj {
            Obj::Array(a) if i < a.len() => self.find(&a[i]),
            _ => Ok(Value::null()),
        }
    }

    /// The data of a stream, decrypted and decompressed as it is read.
    pub fn reader(&self) -> Res<Box<dyn Read + 'd>> {
        let (Obj::Stream(s), Some(doc)) = (&self.obj, self.doc) else {
            return Ok(Box::new(NoStream));
        };
        let len = self.key("Length")?.int();
        if len == 0 {
            return Ok(Box::new(io::empty()));
        }
        let mut r: Box<dyn Read + 'd> = Box::new(doc.section(s.offset, len));
        if let Some((key, aes)) = &doc.key {
            let key = object_key(key, *aes, s.ptr);
            if *aes {
                let mut iv = [0; 16];
                read_full(&mut r, &mut iv)?;
                r = Box::new(CbcReader {
                    cbc: Cbc::new(&key, iv),
                    r,
                    block: [0; 16],
                    used: 16,
                });
            } else {
                r = Box::new(Rc4Reader(Rc4::new(&key), r));
            }
        }
        let (filter, param) = (self.key("Filter")?, self.key("DecodeParms")?);
        match filter.kind() {
            Kind::Null => Ok(r),
            Kind::Name => apply_filter(r, &filter.name(), &param),
            Kind::Array => {
                for i in 0..filter.len() {
                    r = apply_filter(r, &filter.index(i)?.name(), &param.index(i)?)?;
                }
                Ok(r)
            }
            _ => Err(Fail::Bad("unsupported filter")),
        }
    }
}

struct NoStream;

impl Read for NoStream {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("stream not present"))
    }
}

fn apply_filter<'d>(
    r: Box<dyn Read + 'd>,
    name: &[u8],
    param: &Value<'d>,
) -> Res<Box<dyn Read + 'd>> {
    match name {
        b"FlateDecode" => {
            let z = Zlib::new(BufReader::with_capacity(BUF, r))?;
            let predictor = param.key("Predictor")?;
            if predictor.is_null() {
                return Ok(Box::new(z));
            }
            if predictor.int() != 12 {
                return Err(Fail::Bad("unsupported predictor"));
            }
            let row = length(param.key("Columns")?.int().saturating_add(1))?;
            Ok(Box::new(PngUp {
                r: z,
                used: row,
                tmp: vec![0; row],
                row: vec![0; row],
            }))
        }
        b"ASCII85Decode" if param.dict().is_none() => Ok(Box::new(Ascii85 {
            r: BufReader::with_capacity(BUF, r),
            out: [0; 4],
            have: 0,
            used: 0,
            state: Reading::Data,
        })),
        _ => Err(Fail::Bad("unknown filter")),
    }
}

/// Undoes the PNG "up" predictor.
struct PngUp<R> {
    r: R,
    row: Vec<u8>,
    tmp: Vec<u8>,
    used: usize,
}

impl<R: Read> Read for PngUp<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        // (Again for rows of nothing.)
        while self.used >= self.row.len() {
            match read_full(&mut self.r, &mut self.tmp)? {
                0 => return Ok(0),
                n if n < self.tmp.len() => return Err(io::ErrorKind::UnexpectedEof.into()),
                _ if self.tmp[0] != 2 => return Err(io::ErrorKind::InvalidData.into()),
                _ => {}
            }
            for (h, t) in self.row.iter_mut().zip(&self.tmp) {
                *h = h.wrapping_add(*t);
            }
            self.used = 1;
        }
        let n = out.len().min(self.row.len() - self.used);
        out[..n].copy_from_slice(&self.row[self.used..self.used + n]);
        self.used += n;
        Ok(n)
    }
}

#[derive(PartialEq)]
enum Reading {
    Data,
    End,
    Broken,
}

/// ASCII85 data, up to "~"; other characters are skipped.
struct Ascii85<R> {
    r: BufReader<R>,
    out: [u8; 4],
    have: usize,
    used: usize,
    state: Reading,
}

impl<R: Read> Ascii85<R> {
    fn group(&mut self) -> io::Result<()> {
        let (mut v, mut n) = (0u32, 0);
        while n < 5 {
            let mut c = [0];
            if self.r.read(&mut c)? == 0 || c[0] == b'~' {
                self.state = Reading::End;
                break;
            }
            match c[0] {
                b'z' if n == 0 => n = 5,
                b'z' => return Err(io::ErrorKind::InvalidData.into()),
                c @ b'!'..=b'u' => {
                    v = v.wrapping_mul(85).wrapping_add(u32::from(c - b'!'));
                    n += 1;
                }
                _ => {}
            }
        }
        if n == 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        for _ in n..5 {
            v = v.wrapping_mul(85).wrapping_add(84);
        }
        self.out = v.to_be_bytes();
        (self.used, self.have) = (0, if n == 0 { 0 } else { n - 1 });
        Ok(())
    }
}

impl<R: Read> Read for Ascii85<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < out.len() {
            if self.used < self.have {
                out[n] = self.out[self.used];
                self.used += 1;
                n += 1;
                continue;
            }
            match self.state {
                Reading::End => break,
                Reading::Broken if n == 0 => return Err(io::ErrorKind::InvalidData.into()),
                Reading::Broken => break,
                Reading::Data => {
                    if let Err(e) = self.group() {
                        if e.get_ref().is_some() {
                            return Err(e); // (the allowance ran out)
                        }
                        self.state = Reading::Broken;
                    }
                }
            }
        }
        Ok(n)
    }
}

// ---- PostScript ----

/// Gets the stack and the name of the operator.
type Operator<'o, 'd> = &'o mut dyn FnMut(&mut Vec<Value<'d>>, &[u8]) -> Res<()>;

/// Reads a content stream or character map (a stream, or an array of them) as
/// a PostScript program of a very limited kind: operands go on a stack, and
/// `op` is called for each operator but those for dictionaries.
pub(super) fn interpret<'d>(strm: &Value<'d>, op: Operator<'_, 'd>) -> Res<()> {
    let r: Box<dyn Read + 'd> = if strm.kind() == Kind::Array {
        let mut parts = Vec::with_capacity(strm.len());
        for i in 0..strm.len() {
            parts.push(strm.index(i)?.reader()?);
        }
        Box::new(Parts(parts.into_iter()))
    } else {
        strm.reader()?
    };
    let mut b = Buffer::new(r, 0);
    b.allow_eof = true;
    b.allow_ptr = false;
    b.allow_stream = false;
    let mut stack: Vec<Value<'d>> = Vec::new();
    let mut dicts: Vec<DictRef> = Vec::new();
    loop {
        let t = b.token()?;
        if matches!(t, Obj::Eof) {
            return Ok(());
        }
        if let Obj::Keyword(k) = &t {
            match &**k {
                b"null" | b"[" | b"]" | b"<<" | b">>" => {}
                b"dict" => {
                    stack.pop();
                    stack.push(Value::of(Obj::new_dict()));
                    continue;
                }
                b"currentdict" => {
                    let d = dicts.last().ok_or(Fail::Bad("no current dictionary"))?;
                    stack.push(Value::of(Obj::Dict(d.clone())));
                    continue;
                }
                b"begin" => {
                    match stack.pop().map(|v| v.obj) {
                        Some(Obj::Dict(d)) => dicts.push(d),
                        _ => return Err(Fail::Bad("cannot begin non-dict")),
                    }
                    continue;
                }
                b"end" => {
                    dicts.pop().ok_or(Fail::Bad("mismatched begin/end"))?;
                    continue;
                }
                b"def" => {
                    let v = stack.pop().map_or(Obj::Null, |v| v.obj);
                    if let Some(d) = dicts.last() {
                        if let Some(Obj::Name(n)) = stack.pop().map(|v| v.obj) {
                            d.borrow_mut().insert(n, v);
                        }
                    }
                    continue;
                }
                b"pop" => {
                    stack.pop();
                    continue;
                }
                _ => {
                    let mut known = dicts.iter().rev();
                    match known.find_map(|d| d.borrow().get(k).cloned()) {
                        Some(v) => stack.push(Value::of(v)),
                        None => op(&mut stack, k)?,
                    }
                    continue;
                }
            }
        }
        b.unread.push(t);
        // An operand that cannot be read is dropped.
        match b.object() {
            Ok(o) => stack.push(Value::of(o)),
            Err(Fail::Bad(_)) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Streams, one after the other.
struct Parts<'d>(std::vec::IntoIter<Box<dyn Read + 'd>>);

impl Read for Parts<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while let Some(r) = self.0.as_mut_slice().first_mut() {
            match r.read(out)? {
                0 if !out.is_empty() => drop(self.0.next()),
                n => return Ok(n),
            }
        }
        Ok(0)
    }
}
