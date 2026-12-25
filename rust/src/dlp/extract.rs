//! Attachment extraction for DLP: ZIP archives (nested) and ZIP-packaged
//! documents — OOXML (docx/xlsx/pptx), ODF and HWPX — whose XML parts are
//! reduced to text. The bounds: a total inflate budget, an entry count and a
//! nesting depth. Entry names are only used as location labels, never as paths.
//!
//! Password-protected entries are reported as encrypted; anything that cannot
//! be read (corrupt archive) as a problem, which the policy treats as
//! uninspectable; programs, media and the like in an archive are not reported
//! (see [`super::formats`]). The limits are far above what real mail needs,
//! so hitting one is itself a sign of evasion: nesting depth, entry count,
//! the message's inflate budget or the scan deadline make the part incomplete, which the policy escalates to its strictest action.

use std::collections::HashSet;
use std::io::{Cursor, Read};

use sha2::{Digest, Sha256};

use super::bunzip::Bunzip;
use super::child::{frame, Answer, ChildError, Kind, Request, BAD_ANSWER, TOO_MUCH};
use super::inflate::{Gzip, Inflate};
use super::memory::{Hold, Lease, MemBudget};
use super::ocr::{Image, ImageKind};
use super::scan::{decode_entities, CELL, TABLE as TABLE_MARK, TEXT_EXTS};

use super::sevenzip::{self, Refused};
use super::untar::{Tar, TarData};
use super::{formats, ole, pdf, picture, xls, Tools};

/// Stands where a table or a worksheet starts or ends.
const TABLE: &str = "\u{FDD0}";

/// Extraction bounds. Whenever one of them stops extraction the part is
/// reported as incomplete (and uninspectable), never silently skipped.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Nesting depth of archives (an archive inside an archive is depth 1).
    pub max_depth: usize,
    /// Entries read per archive.
    pub max_entries: usize,
    /// Inflated bytes per attachment: at least this much, and
    /// [`Limits::inflate_per_byte`] times its size when that is more.
    pub max_inflate: u64,
    /// Inflated bytes allowed per byte of an attachment (ordinary office
    /// documents inflate about 5-10x).
    pub inflate_per_byte: u64,
    /// Inflated bytes of all attachments of one message (bounds scan time on
    /// large mail).
    pub max_inflate_total: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_depth: 5,
            max_entries: 10_000,
            max_inflate: 200 << 20,
            inflate_per_byte: 40,
            max_inflate_total: 512 << 20,
        }
    }
}

impl Limits {
    /// The inflate budget of an attachment of `size` bytes when `left` bytes
    /// remain of the message's.
    fn attachment_budget(&self, size: u64, left: u64) -> u64 {
        self.max_inflate
            .max(size.saturating_mul(self.inflate_per_byte))
            .min(left)
    }
}

/// The end of one message's scan time ([`super::Options::scan_timeout`]).
/// Extraction and scanning loops check it and stop once it has passed;
/// [`Deadline::hit`] then tells the caller to report the message as
/// incomplete.
#[derive(Debug, Default)]
pub struct Deadline {
    at: Option<std::time::Instant>,
    hit: std::sync::atomic::AtomicBool,
}

impl Deadline {
    /// `timeout` from now (zero: none).
    pub fn after(timeout: std::time::Duration) -> Self {
        Deadline {
            at: (!timeout.is_zero()).then(|| std::time::Instant::now() + timeout),
            hit: Default::default(),
        }
    }

    /// The earlier of this and `time` from now.
    pub(super) fn within(&self, time: std::time::Duration) -> Self {
        let own = std::time::Instant::now() + time;
        Deadline {
            at: Some(self.at.map_or(own, |at| at.min(own))),
            hit: Default::default(),
        }
    }

    /// The time left (None: no deadline).
    pub fn left(&self) -> Option<std::time::Duration> {
        self.at
            .map(|at| at.saturating_duration_since(std::time::Instant::now()))
    }

    /// The deadline has passed (remembered, see [`Deadline::hit`]).
    pub fn expired(&self) -> bool {
        if self.hit() {
            return true;
        }
        let e = self.at.is_some_and(|at| std::time::Instant::now() >= at);
        self.hit.store(e, std::sync::atomic::Ordering::Relaxed);
        e
    }

    /// Some work was skipped because the deadline had passed.
    pub fn hit(&self) -> bool {
        self.hit.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Receives the text of each extracted document as it is read: `begin`,
/// any number of `text` pieces (one document's text continues across
/// them), `end`. Documents nest (an office package's embedded files are
/// reported between its `begin` and `end`); `text` always continues the
/// innermost open one.
pub trait TextSink {
    fn begin(&mut self, loc: &str);
    fn text(&mut self, t: &str);
    fn end(&mut self);
}

/// What was pulled out of one attachment.
#[derive(Debug, Default)]
pub struct Extracted {
    /// (location, text) pairs (only filled by [`extract`]; see [`TextSink`]).
    pub texts: Vec<(String, String)>,
    /// Parts that could not be inspected ("location: why").
    pub problems: Vec<String>,
    /// Parts not fully inspected because a limit was hit (also listed in
    /// `problems`).
    pub incomplete: Vec<String>,
    /// Parts that need a password ("location: why").
    pub encrypted: Vec<String>,
}

/// The data is a ZIP archive (local file header or empty archive).
pub fn is_zip(d: &[u8]) -> bool {
    d.starts_with(b"PK\x03\x04") || d.starts_with(b"PK\x05\x06")
}

/// Collects documents into [`Extracted::texts`].
#[derive(Default)]
pub(super) struct Collect {
    open: Vec<(String, String)>,
    pub done: Vec<(String, String)>,
}

impl TextSink for Collect {
    fn begin(&mut self, loc: &str) {
        self.open.push((loc.to_string(), String::new()));
    }
    fn text(&mut self, t: &str) {
        if let Some(o) = self.open.last_mut() {
            o.1.push_str(&t.replace(super::scan::TABLE, ""));
        }
    }
    fn end(&mut self) {
        if let Some(o) = self.open.pop() {
            if !o.1.trim().is_empty() {
                self.done.push(o);
            }
        }
    }
}

/// Extracts the text of a file.
pub fn extract(loc: &str, data: &[u8], lim: &Limits) -> Extracted {
    let mut budget = lim.max_inflate_total;
    let mut c = Collect::default();
    let mem = MemBudget::new(u64::MAX).lease("");
    let cx = Context {
        tools: &Tools::new(&Default::default()),
        lim,
        deadline: &Deadline::default(),
        mem: &mem,
    };
    let (mut x, _) = inspect(&cx, loc, loc, data, &mut budget, &mut c);
    x.texts = c.done;
    x
}

/// What the scan of a message gives to each of its files.
#[derive(Clone, Copy)]
pub(super) struct Context<'a> {
    pub tools: &'a Tools,
    pub lim: &'a Limits,
    /// The scan stops (incomplete) once it has passed.
    pub deadline: &'a Deadline,
    /// Gives the memory for the data unpacked.
    pub mem: &'a Lease,
}

/// Reads the files embedded in a text attachment, whose text was read.
pub(super) fn inspect_embedded<'a>(
    cx: &Context<'a>,
    loc: &str,
    data: &[u8],
    left: &mut u64,
    sink: &mut dyn TextSink,
) -> (Extracted, Vec<Image<'a>>) {
    let size = data.len() as u64;
    let budget = cx.lim.attachment_budget(size, *left);
    let mut x = Extractor::new(cx, budget, size, sink);
    x.files_in_text(loc, data, 0);
    *left -= budget - x.budget;
    (x.out, x.images)
}

/// What is embedded in a text and shorter is read as text.
const MIN_ENCODED_FILE: usize = 16;

/// The data is in a format [`inspect`] reads (not text).
pub(super) fn is_container(d: &[u8]) -> bool {
    is_zip(d)
        || d.starts_with(ole::MAGIC)
        || d.starts_with(b"%PDF")
        || d.starts_with(b"\x1f\x8b")
        || is_bzip2(d)
        || is_tar(d)
        || sevenzip::is_archive(d)
}

fn is_bzip2(d: &[u8]) -> bool {
    d.len() > 4 && d.starts_with(b"BZh") && (b'1'..=b'9').contains(&d[3])
}

fn is_tar(d: &[u8]) -> bool {
    d.len() >= 512 && &d[257..262] == b"ustar"
}

/// Reads the file `data` called `name`, handing its text to `sink` as it is
/// read. Draws on what is `left` of the message's inflate budget, which is
/// reduced by what was inflated. Returns the pictures as well.
pub(super) fn inspect<'a>(
    cx: &Context<'a>,
    loc: &str,
    name: &str,
    data: &[u8],
    left: &mut u64,
    sink: &mut dyn TextSink,
) -> (Extracted, Vec<Image<'a>>) {
    let size = data.len() as u64;
    let budget = cx.lim.attachment_budget(size, *left);
    let mut x = Extractor::new(cx, budget, size, sink);
    x.file(loc, name, data, 0, true);
    let unread = std::mem::take(&mut x.unread);
    for loc in &unread.first {
        x.problem(loc, NO_TEXT);
    }
    let more = unread.count - unread.first.len();
    if more > 0 {
        x.problem(loc, &format!("그 밖의 {NO_TEXT} {more}개"));
    }
    if x.unlisted > 0 {
        let more = format!("{loc}: 그 밖의 검사 불가 항목 {}개", x.unlisted);
        x.out.problems.push(more);
    }
    *left -= budget - x.budget;
    (x.out, x.images)
}

struct Extractor<'a, 's> {
    tools: &'a Tools,
    lim: &'a Limits,
    deadline: &'a Deadline,
    /// Memory for what is unpacked.
    mem: &'a Lease,
    /// Inflate budget left for this attachment of `size` bytes, and what it
    /// was.
    budget: u64,
    start: u64,
    size: u64,
    sink: &'s mut dyn TextSink,
    out: Extracted,
    /// Pictures for text recognition, and PDFs to render.
    images: Vec<Image<'a>>,
    /// Once there are too many of them: the hashes of those kept.
    full: Option<HashSet<[u8; 32]>>,
    /// Some were not kept, which was reported.
    crowded: bool,
    /// The last file read was only read up to an error.
    cut: bool,
    /// Bytes left to decompress for the pictures of PDFs, and how many of
    /// them were decoded.
    image_budget: i64,
    decoded: usize,
    /// The inflate budget ran out.
    over: bool,
    /// Problems past [`MAX_PROBLEMS`].
    unlisted: usize,
    /// Files of the archive being read that are in no known format.
    unread: Unread,
}

/// Files of an archive in no known format.
#[derive(Default)]
struct Unread {
    /// The locations of the first ones.
    first: Vec<String>,
    count: usize,
    /// The archive holds a program or its source, which these belong to.
    software: bool,
    /// It is a document of Apple's, which was reported.
    iwork: bool,
}

impl Unread {
    /// Files listed for one attachment; the others are counted.
    const LISTED: usize = 5;
}

/// Bytes decompressed for the pictures of the PDFs of one attachment. Running
/// out of it only leaves the other pictures unread.
const MAX_IMAGE_INFLATE: i64 = 256 << 20;
/// The largest stream of an OLE file that is read.
const MAX_STREAM: u64 = 100 << 20;

/// Problems listed for one attachment; the others are counted.
const MAX_PROBLEMS: usize = 1000;

/// Entries of the directory of a ZIP file, which is read whole (a few hundred
/// bytes of memory for 46 bytes that compress to nothing).
/// [`Limits::max_entries`] of them are read.
const MAX_DIRECTORY: usize = 100_000;

/// Plain text entries from this size on are read twice, first to look at them
/// and then piece by piece, instead of being held in memory.
const STREAM_MIN: u64 = 1 << 20;

/// An unpacked entry, and the memory it takes.
struct Entry<'a> {
    data: Vec<u8>,
    _hold: Hold<'a>,
}

impl std::ops::Deref for Entry<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.data
    }
}

/// A file that can be read more than once.
trait Source {
    fn open(&mut self) -> Result<Box<dyn Read + '_>, ReadErr>;
    /// Its size, if known (it may be a lie).
    fn size(&self) -> u64;
    /// What there is before an error is read.
    fn salvage(&self) -> bool {
        false
    }
}

struct ZipEntry<'z, 'd> {
    za: &'z mut Archive<'d>,
    i: usize,
    size: u64,
}

impl<'z, 'd> ZipEntry<'z, 'd> {
    fn new(za: &'z mut Archive<'d>, i: usize) -> Self {
        let size = za.by_index_raw(i).map(|f| f.size()).unwrap_or_default();
        ZipEntry { za, i, size }
    }
}

impl Source for ZipEntry<'_, '_> {
    fn open(&mut self) -> Result<Box<dyn Read + '_>, ReadErr> {
        let f = self.za.by_index(self.i);
        Ok(Box::new(
            f.map_err(|_| ReadErr::Broken("압축 해제 실패".into()))?,
        ))
    }
    fn size(&self) -> u64 {
        self.size
    }
}

/// A compressed stream, opened by a function.
struct Stream<'f, 'a>(&'f mut dyn FnMut() -> std::io::Result<Box<dyn Read + 'a>>);

impl Source for Stream<'_, '_> {
    fn open(&mut self) -> Result<Box<dyn Read + '_>, ReadErr> {
        match (self.0)() {
            Ok(r) => Ok(r),
            Err(_) => Err(ReadErr::Broken("압축 해제 실패".into())),
        }
    }
    fn size(&self) -> u64 {
        0
    }
    fn salvage(&self) -> bool {
        true
    }
}

/// A file 7-Zip unpacked.
struct OnDisk {
    path: std::path::PathBuf,
    size: u64,
}

impl Source for OnDisk {
    fn open(&mut self) -> Result<Box<dyn Read + '_>, ReadErr> {
        let f = std::fs::File::open(&self.path);
        let f = f.map_err(|_| ReadErr::Broken("압축 해제 실패".into()))?;
        Ok(Box::new(f))
    }
    fn size(&self) -> u64 {
        self.size
    }
}

type Archive<'d> = zip::ZipArchive<Cursor<&'d [u8]>>;

/// Entry name as a location label: control characters dropped, bounded.
fn label(name: &str) -> String {
    let mut chars = name.chars().filter(|c| !c.is_control());
    let mut out: String = chars.by_ref().take(200).collect();
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

/// Why reading an entry failed.
enum ReadErr {
    /// The entry is unreadable (corrupt): uninspectable.
    Broken(String),
    /// A limit stopped inflation (message budget, archive or entry ratio
    /// cap) or the deadline passed: incomplete.
    Limit(String),
}

impl<'a, 's> Extractor<'a, 's> {
    fn new(cx: &Context<'a>, budget: u64, size: u64, sink: &'s mut dyn TextSink) -> Self {
        Extractor {
            tools: cx.tools,
            lim: cx.lim,
            deadline: cx.deadline,
            mem: cx.mem,
            budget,
            start: budget,
            size,
            sink,
            out: Extracted::default(),
            images: Vec::new(),
            image_budget: MAX_IMAGE_INFLATE,
            decoded: 0,
            over: false,
            unlisted: 0,
            full: None,
            crowded: false,
            cut: false,
            unread: Unread::default(),
        }
    }

    /// Reads an archive; what is unknown in it is reported unless it is that
    /// of a program.
    fn archive(&mut self, read: impl FnOnce(&mut Self)) {
        let outer = std::mem::take(&mut self.unread);
        read(self);
        let inner = std::mem::replace(&mut self.unread, outer);
        if !inner.software {
            let room = Unread::LISTED - self.unread.first.len();
            self.unread.first.extend(inner.first.into_iter().take(room));
            self.unread.count += inner.count;
        }
    }

    /// A file of `size` bytes, starting with `head`, that is in no format read
    /// here.
    fn unread(&mut self, loc: &str, name: &str, head: &[u8], size: u64) {
        match formats::kind(name, head, size) {
            formats::Kind::Data(what) => self.problem(loc, &format!("{what} (검사 불가)")),
            formats::Kind::Program => self.unread.software = true,
            formats::Kind::Other => {}
            formats::Kind::Unknown if self.unread.iwork => {}
            // (Too short to hold anything.)
            formats::Kind::Unknown if size < MIN_ENCODED_FILE as u64 => {}
            formats::Kind::Unknown => {
                self.unread.count += 1;
                if self.unread.first.len() < Unread::LISTED {
                    self.unread.first.push(loc.to_string());
                }
            }
        }
    }

    fn problem(&mut self, loc: &str, why: &str) {
        if self.out.problems.len() >= MAX_PROBLEMS {
            self.unlisted += 1;
            return;
        }
        self.out.problems.push(format!("{loc}: {why}"));
    }

    /// A limit or the deadline kept part of the content from being
    /// inspected (incomplete: escalated by the policy).
    fn limit(&mut self, loc: &str, why: &str) {
        if why.starts_with("압축 해제 한도 초과") && std::mem::replace(&mut self.over, true)
        {
            return; // said where it first ran out
        }
        self.problem(loc, why);
        if self.out.incomplete.len() < MAX_PROBLEMS {
            self.out.incomplete.push(format!("{loc}: {why}"));
        }
    }

    fn read_failed(&mut self, loc: &str, e: ReadErr) {
        match e {
            ReadErr::Broken(why) => self.problem(loc, &why),
            ReadErr::Limit(why) => self.limit(loc, &why),
        }
    }

    /// The message budget is used up, or the deadline has passed: nothing more of this archive can be read.
    fn exhausted(&self) -> bool {
        self.budget == 0 || self.deadline.expired()
    }

    /// One whole document's text (HTML markup when `html`).
    fn add_as(&mut self, loc: &str, text: &str, html: bool) {
        self.sink.begin(loc);
        self.sink.text(&super::scan::normalize_text(text, html));
        self.sink.end();
    }

    /// Reads a file whole, within the message budget.
    fn read(&mut self, src: &mut dyn Source) -> Result<Entry<'a>, ReadErr> {
        let allowed = self.allowed()?;
        let (size, salvage) = (src.size(), src.salvage());
        self.cut = false;
        let mut f = src.open()?.take(allowed + 1);
        let mut hold = self.memory(0)?;
        let mut data = Vec::new();
        // The declared size may lie: the caps are enforced on what inflates.
        loop {
            let len = data.len() as u64;
            let mut more = (len / 2).max(64 << 10);
            if size > len && size <= allowed {
                more = (size - len + 1).min(16 << 20); // what it says is left
            }
            if !hold.grow(len + more, self.deadline) {
                self.deadline.expired();
                return Err(ReadErr::Limit(MEMORY_MSG.into()));
            }
            data.reserve_exact(more as usize);
            let n = match (&mut f).take(more).read_to_end(&mut data) {
                Err(_) if salvage && !data.is_empty() => {
                    self.cut = true;
                    break;
                }
                Err(_) if salvage => return Err(ReadErr::Broken("압축 해제 실패".into())),
                Err(_) => return Err(ReadErr::Broken("압축 해제 실패".into())),
                Ok(n) => n,
            };
            if (n as u64) < more {
                break;
            }
            if self.deadline.expired() {
                return Err(ReadErr::Limit(DEADLINE_MSG.into()));
            }
        }
        drop(f);
        self.charge(data.len() as u64, allowed)?;
        Ok(Entry { data, _hold: hold })
    }

    /// Takes `n` bytes of the memory all scans share, waiting for them until
    /// the deadline.
    fn memory(&self, n: usize) -> Result<Hold<'a>, ReadErr> {
        self.mem.hold(n as u64, self.deadline).ok_or_else(|| {
            self.deadline.expired();
            ReadErr::Limit(MEMORY_MSG.into())
        })
    }

    /// Reports that the file just read was damaged.
    fn report_cut(&mut self, loc: &str) {
        if std::mem::take(&mut self.cut) {
            self.problem(loc, "압축 해제 실패 (일부 검사 불가)");
        }
    }

    /// How many bytes may be inflated of a file.
    fn allowed(&self) -> Result<u64, ReadErr> {
        if self.budget == 0 {
            return Err(ReadErr::Limit(self.over_budget(1).into()));
        }
        if self.deadline.expired() {
            return Err(ReadErr::Limit(DEADLINE_MSG.into()));
        }
        Ok(self.budget)
    }

    /// How running out of the budget is reported, when `more` than is left
    /// would be needed.
    fn over_budget(&self, more: u64) -> &'static str {
        let used = (self.start - self.budget).saturating_add(more);
        pdf::over_budget(used as i64, self.size as i64)
    }

    /// Charges `n` inflated bytes of an entry that was allowed `allowed`.
    fn charge(&mut self, n: u64, allowed: u64) -> Result<(), ReadErr> {
        if n > allowed {
            let why = self.over_budget(n);
            self.budget = 0;
            return Err(ReadErr::Limit(why.into()));
        }
        self.budget -= n;
        Ok(())
    }

    /// Reads entry `i` piece by piece if it is a long plain text (UTF-8 or
    /// EUC-KR) that [`Self::file`] would read as such and nothing else; false
    /// if it is to be read whole.
    fn stream(&mut self, src: &mut dyn Source, loc: &str, name: &str) -> Result<bool, ReadErr> {
        if name.to_ascii_lowercase().ends_with("html")
            || matches!(ext_of(name).as_str(), "htm" | "xhtml")
        {
            return Ok(false);
        }
        let salvage = src.salvage();
        let allowed = self.allowed()?;
        if !salvage && src.size() < STREAM_MIN {
            return Ok(false);
        }
        let mut f = src.open()?;
        let mut head = vec![0; 64 << 10];
        let n = match read_full(&mut f, &mut head) {
            Err(_) if salvage => return Ok(false),
            n => n?,
        };
        if n < head.len() {
            return Ok(false);
        }
        if crate::mimetree::has_encoded_line(&head)
            || is_container(&head)
            || picture::magic(&head)
            || picture::is_heif(&head)
            || super::scan::encrypted_payload(&head).is_some()
            || super::scan::is_pgp_message(&head)
            || crate::mimeproc::looks_like_message(name, &head)
        {
            return Ok(false);
        }
        // Look at all of it: does it decode, and what does it hold?
        let mut f = Read::take(head.as_slice().chain(f), allowed + 1);
        let mut utf8 = Decoding::new(encoding_rs::UTF_8);
        let mut euc_kr = Decoding::new(encoding_rs::EUC_KR);
        // Without its NULs.
        let mut bare = Decoding::new(encoding_rs::UTF_8);
        let mut nuls = false;
        let (mut size, mut line) = (0u64, Vec::new());
        let mut buf = vec![0; PIECE];
        loop {
            let n = match read_full(&mut f, &mut buf) {
                Err(_) if salvage => return Ok(false),
                n => n?,
            };
            let b = &buf[..n];
            let last = n < buf.len();
            for d in [&mut utf8, &mut euc_kr] {
                if !d.errors {
                    d.decode(b, last);
                }
            }
            if !bare.errors {
                bare.decode(&without_nuls(b), last);
            }
            nuls |= b.contains(&0);
            line.extend_from_slice(b);
            if crate::mimetree::has_encoded_line(&line) {
                return Ok(false);
            }
            line.drain(..line.len().saturating_sub(64));
            size += n as u64;
            if last {
                break;
            }
            if self.deadline.expired() {
                return Err(ReadErr::Limit(DEADLINE_MSG.into()));
            }
        }
        drop(f);
        if salvage && size < STREAM_MIN {
            return Ok(false);
        }
        self.charge(size, allowed)?;
        // The readings of [`crate::mimeproc::decode_text_all`].
        let read = |encoding, skip, nuls| Reading {
            encoding,
            skip,
            nuls,
        };
        let (plain, korean) = (encoding_rs::UTF_8, encoding_rs::EUC_KR);
        let mut readings = Vec::new();
        if let Some((enc, n)) = encoding_rs::Encoding::for_bom(&head) {
            readings.push(read(enc, n, Nuls::Kept));
        } else if let Some(enc) = crate::mimeproc::utf16_guess(&head) {
            readings.push(read(enc, 0, Nuls::Kept));
        } else if !utf8.errors {
            readings.push(read(plain, 0, Nuls::Kept));
        } else if !euc_kr.errors {
            readings.push(read(korean, 0, Nuls::Kept));
        } else if !looks_like_text(name, &head) {
            self.unread(loc, name, &head, size);
            return Ok(true);
        } else {
            readings.push(read(plain, 0, Nuls::After));
        }
        if bare.errors && (nuls || euc_kr.errors) {
            readings.push(read(korean, 0, Nuls::Before));
        }
        let first = &readings[0];
        if nuls || first.skip > 0 || bare.errors && first.nuls == Nuls::Kept {
            readings.push(read(plain, 0, Nuls::Before));
        }
        self.sink.begin(loc);
        let done = self.stream_readings(src, &readings, &mut buf);
        self.sink.end();
        done.map(|()| true)
    }

    fn stream_readings(
        &mut self,
        src: &mut dyn Source,
        readings: &[Reading],
        buf: &mut [u8],
    ) -> Result<(), ReadErr> {
        for (k, reading) in readings.iter().enumerate() {
            if k > 0 {
                self.sink.text("\n");
            }
            let mut d = Decoding::new(reading.encoding);
            let mut f = src.open()?;
            read_full(&mut f, &mut buf[..reading.skip])?;
            loop {
                let n = read_full(&mut f, buf)?;
                let b = &buf[..n];
                if reading.nuls == Nuls::Before {
                    d.decode(&without_nuls(b), n < buf.len());
                } else {
                    d.decode(b, n < buf.len());
                }
                if reading.nuls == Nuls::After {
                    d.text.retain(|c| c != '\0');
                }
                self.sink.text(&super::scan::normalize_text(&d.text, false));
                if n < buf.len() {
                    break;
                }
                if self.deadline.expired() {
                    return Err(ReadErr::Limit(DEADLINE_MSG.into()));
                }
            }
        }
        Ok(())
    }

    /// A ZIP archive or ZIP-packaged document at nesting `depth`. The depth
    /// limit is checked here, before anything else, so it bounds every kind
    /// of nesting (archives and office packages in any mix): `zip` is the
    /// only way back into extraction from a member.
    fn zip(&mut self, loc: &str, data: &[u8], depth: usize) {
        if depth >= self.lim.max_depth {
            return self.limit(loc, DEPTH_MSG);
        }
        let entries = count_of(data, b"PK\x01\x02");
        if entries > MAX_DIRECTORY.max(self.lim.max_entries) {
            return self.limit(loc, "압축파일 내 파일 수 한도 초과 (일부 미검사)");
        }
        let mut za = match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(z) => z,
            Err(_) => return self.problem(loc, "손상된 압축파일"),
        };
        if self.is_office_package(&mut za) {
            return self.office(loc, &mut za, depth);
        }
        let n = za.len();
        self.unread.iwork = za
            .file_names()
            .any(|n| n.is_ok_and(|n| n.ends_with(".iwa")));
        if self.unread.iwork {
            self.problem(loc, "Apple iWork 문서 (Numbers·Pages·Keynote, 검사 불가)");
        }
        for i in 0..n.min(self.lim.max_entries) {
            let (name, is_dir, encrypted) = match za.by_index_raw(i) {
                Ok(f) => match f.name() {
                    Ok(name) => (name.into_owned(), f.is_dir(), f.encrypted()),
                    Err(_) => {
                        self.problem(loc, "손상된 압축파일 항목");
                        continue;
                    }
                },
                Err(_) => {
                    self.problem(loc, "손상된 압축파일 항목");
                    continue;
                }
            };
            if is_dir {
                continue;
            }
            let sub = format!("{loc} > {}", label(&name));
            if encrypted {
                self.out
                    .encrypted
                    .push(format!("{sub}: 암호가 설정된 압축파일"));
                continue;
            }
            if !self.member(&mut ZipEntry::new(&mut za, i), &sub, &name, depth) {
                return;
            }
        }
        if n > self.lim.max_entries {
            self.limit(loc, "압축파일 내 파일 수 한도 초과 (일부 미검사)");
        }
        let marked = ["[Content_Types].xml", "mimetype", "META-INF/manifest.xml"];
        if marked.iter().any(|m| za.index_for_name(m).is_some()) {
            self.loose_office(loc, &mut za);
        }
    }

    /// A file of an archive; false when nothing more can be read.
    fn member(&mut self, src: &mut dyn Source, loc: &str, name: &str, depth: usize) -> bool {
        self.unread.software |= formats::is_source(name);
        let read = match self.stream(src, loc, name) {
            Ok(true) => return true,
            Ok(false) => self.read(src),
            Err(e) => Err(e),
        };
        match read {
            Ok(b) => {
                self.report_cut(loc);
                if !self.file(loc, name, &b, depth + 1, true) {
                    self.unread(loc, name, &b, b.len() as u64);
                }
            }
            Err(e) => {
                self.read_failed(loc, e);
                return !self.exhausted();
            }
        }
        true
    }

    /// One archive member: a nested archive, a text file, or uninspectable
    /// (false: in no format that is read).
    /// A member that is a message is unpacked too, unless `unpack` is false
    /// (a message [`crate::mimeproc::parse`] has already unpacked: only its
    /// raw text is read).
    fn file(&mut self, loc: &str, name: &str, data: &[u8], depth: usize, unpack: bool) -> bool {
        let known = self.binary(loc, name, data, depth);
        if known {
            return true;
        }
        if let Some(why) = super::scan::encrypted_payload(data) {
            self.out.encrypted.push(format!("{loc}: {why}"));
            return true;
        }
        if super::scan::is_pgp_message(data) && super::scan::is_pgp_encrypted(data) {
            self.out.encrypted.push(format!("{loc}: PGP 암호화 메시지"));
        }
        // A message's raw text is always read (verbatim nested messages
        // rely on it, see message()).
        let is_msg = !unpack || crate::mimeproc::looks_like_message(name, data);
        if unpack && is_msg {
            self.message(loc, data, depth, ext_of(name) == "eml");
        }
        let ext = ext_of(name);
        let ext = ext.as_str();
        // The readings, what is joined of them and normalized, are copies.
        let _copies = match self.memory(4 * data.len()) {
            Ok(h) => h,
            Err(e) => {
                self.read_failed(loc, e);
                return true;
            }
        };
        // Every reading of the bytes (declared none: the heuristic and the
        // plain ones); an HTML file as the browser renders it and its source.
        let html = ext == "html" || ext == "htm" || ext == "xhtml";
        match crate::mimeproc::decode_text_all(data, None) {
            crate::mimeproc::Decoded::Text(t) => self.add_as(loc, &t, html),
            other if is_msg || looks_like_text(name, data) => {
                self.add_as(loc, &other.into_string(), html)
            }
            _ => return false,
        }
        if !is_msg {
            self.files_in_text(loc, data, depth);
        }
        true
    }

    /// The files embedded in a text, uuencoded or as yEnc.
    fn files_in_text(&mut self, loc: &str, data: &[u8], depth: usize) {
        use crate::mimetree::{encoded_blocks, has_encoded_line, EncodedKind, MAX_ATTACHMENTS};
        if !has_encoded_line(data) {
            return;
        }
        let (blocks, more) = encoded_blocks(data, MAX_ATTACHMENTS);
        for b in blocks {
            if b.kind == EncodedKind::BinHex {
                if b.well_formed {
                    self.problem(loc, "BinHex로 인코딩된 파일이 포함되어 검사할 수 없음");
                }
                continue;
            }
            let n = b.data.len() as u64;
            let taken = self.allowed().and_then(|a| self.charge(n, a));
            if let Err(e) = taken {
                return self.read_failed(loc, e);
            }
            let name = crate::mimeproc::sanitize_filename(&b.name);
            let sub = format!("{loc} > {}", label(&name));
            if b.data.len() < MIN_ENCODED_FILE || looks_like_text("", &b.data) {
                let text = crate::mimeproc::decode_text_all(&b.data, None).into_string();
                self.add_as(&sub, &text, false);
                continue;
            }
            if self.too_deep(&sub, depth + 1) {
                return;
            }
            if !self.file(&sub, &name, &b.data, depth + 1, true) && b.well_formed {
                self.unread(&sub, &name, &b.data, n);
            }
        }
        if more.is_some() {
            let why =
                format!("uuencode 파일이 {MAX_ATTACHMENTS}개를 초과하여 나머지를 검사할 수 없음");
            self.limit(loc, &why);
        }
    }

    /// Reads a file in a format other than text (false: it is none). A picture
    /// with text after its header is both.
    fn binary(&mut self, loc: &str, name: &str, data: &[u8], depth: usize) -> bool {
        if is_zip(data) {
            self.archive(|x| x.zip(loc, data, depth));
        } else if data.starts_with(ole::MAGIC) {
            self.ole(loc, data, depth);
        } else if data.starts_with(b"%PDF") {
            self.pdf(loc, data);
        } else if data.starts_with(b"\x1f\x8b") {
            self.gzip(loc, name, data, depth);
        } else if is_bzip2(data) {
            let inner = without_ext(name);
            let mut open = || Ok(Box::new(Bunzip::new(data)) as Box<dyn Read>);
            self.compressed(loc, inner, &mut Stream(&mut open), depth);
        } else if is_tar(data) {
            self.archive(|x| x.tar(loc, data, depth));
        } else if sevenzip::is_archive(data) {
            self.archive(|x| x.seven_zip(loc, name, data, depth));
        } else if picture::is_picture(data) {
            self.image(loc, data, ImageKind::Raster, "");
            return !looks_like_text(name, data);
        } else if picture::is_heif(data) {
            self.image(loc, data, ImageKind::Heif, NO_HEIF);
        } else {
            return false;
        }
        true
    }

    /// Keeps a picture for text recognition, or a PDF to render.
    fn image(&mut self, loc: &str, data: &[u8], kind: ImageKind, reason: &str) {
        if kind == ImageKind::Raster
            && (self.full.is_some() || self.images.len() >= pdf::MAX_IMAGES)
        {
            // Icons and repeated pictures, which are not read, make room.
            let o = &self.tools.ocr;
            let full = self.full.get_or_insert_with(|| {
                let mut seen = HashSet::new();
                self.images.retain(|i| {
                    i.kind != ImageKind::Raster
                        || !super::ocr::is_blank(o, &i.data)
                            && seen.insert(Sha256::digest(&i.data).into())
                });
                seen
            });
            if super::ocr::is_blank(o, data) || full.contains(&Sha256::digest(data)[..]) {
                return;
            }
            if self.images.len() >= pdf::MAX_IMAGES {
                if !std::mem::replace(&mut self.crowded, true) {
                    let why = format!(
                        "첨부당 이미지 {}개 초과 (이 이미지부터 미검사)",
                        pdf::MAX_IMAGES
                    );
                    self.problem(loc, &why);
                }
                return;
            }
            full.insert(Sha256::digest(data).into());
        }
        match self.memory(data.len()) {
            Ok(hold) => self.images.push(Image {
                location: loc.to_string(),
                data: data.to_vec(),
                kind,
                reason: reason.to_string(),
                hold: Some(hold),
            }),
            Err(e) => self.read_failed(loc, e),
        }
    }

    fn too_deep(&mut self, loc: &str, depth: usize) -> bool {
        let deep = depth >= self.lim.max_depth;
        if deep {
            self.limit(loc, DEPTH_MSG);
        }
        deep
    }

    fn gzip(&mut self, loc: &str, name: &str, data: &[u8], depth: usize) {
        if self.too_deep(loc, depth) {
            return;
        }
        let Ok((_, inner)) = Gzip::new(data) else {
            return self.problem(loc, "손상된 gzip 파일");
        };
        let inner = if inner.is_empty() {
            without_ext(name)
        } else {
            &inner
        };
        let mut open = || Ok(Box::new(Gzip::new(data)?.0) as Box<dyn Read>);
        self.compressed(loc, inner, &mut Stream(&mut open), depth);
    }

    /// The file in a compressed stream.
    fn compressed(&mut self, loc: &str, name: &str, src: &mut dyn Source, depth: usize) {
        if self.too_deep(loc, depth) {
            return;
        }
        let sub = format!("{loc} > {}", label(name));
        // (Nothing of it can be read.)
        let mut one = [0];
        if src
            .open()
            .and_then(|mut r| read_full(&mut r, &mut one))
            .is_err()
        {
            return self.problem(loc, "압축 해제 실패");
        }
        if !name.to_ascii_lowercase().ends_with(".tar") {
            self.member(src, &sub, name, depth);
            return;
        }
        match self.read(src) {
            Ok(b) => {
                self.report_cut(&sub);
                self.archive(|x| x.tar(&sub, &b, depth + 1));
            }
            Err(e) => self.read_failed(&sub, e),
        }
    }

    fn tar(&mut self, loc: &str, data: &[u8], depth: usize) {
        if self.too_deep(loc, depth) {
            return;
        }
        let mut tar = Tar::new(data);
        let mut files = 0;
        loop {
            if self.deadline.expired() {
                return self.limit(loc, DEADLINE_MSG);
            }
            let f = match tar.next() {
                Ok(Some(f)) => f,
                Ok(None) if tar.rest().iter().any(|&b| b != 0) => {
                    return self.problem(loc, "tar 파일 끝 뒤에 다른 데이터가 있음 (검사 불가)");
                }
                Ok(None) => return,
                Err(_) => return self.problem(loc, "손상된 tar 파일"),
            };
            if f.size == 0 {
                continue;
            }
            files += 1;
            if files > self.lim.max_entries {
                return self.limit(loc, "압축파일 내 파일 수 한도 초과 (일부 미검사)");
            }
            let sub = format!("{loc} > {}", label(&f.name));
            self.unread.software |= formats::is_source(&f.name);
            let name = f.name.trim_end_matches('/').rsplit('/').next();
            let name = name.unwrap_or("").to_string();
            match f.data {
                // As it is in the archive, which is in memory.
                TarData::Plain(b) => {
                    let n = b.len() as u64;
                    let taken = self.allowed().and_then(|a| self.charge(n, a));
                    if let Err(e) = taken {
                        return self.read_failed(&sub, e);
                    }
                    if !self.file(&sub, &name, b, depth + 1, true) {
                        self.unread(&sub, &name, b, n);
                    }
                }
                TarData::Read(r) => {
                    let mut once = Some(Box::new(r) as Box<dyn Read>);
                    let gone = || std::io::Error::from(std::io::ErrorKind::NotFound);
                    let mut open = || once.take().ok_or_else(gone);
                    match self.read(&mut Stream(&mut open)) {
                        Ok(b) => {
                            self.report_cut(&sub);
                            if !self.file(&sub, &name, &b, depth + 1, true) {
                                self.unread(&sub, &name, &b, b.len() as u64);
                            }
                        }
                        Err(e) => {
                            self.read_failed(&sub, e);
                            if self.exhausted() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    /// An archive 7-Zip unpacks.
    fn seven_zip(&mut self, loc: &str, name: &str, data: &[u8], depth: usize) {
        let tools = self.tools;
        if tools.seven_zip.program.is_some() && self.too_deep(loc, depth) {
            return;
        }
        let max = sevenzip::Bounds {
            files: self.lim.max_entries,
            budget: self.budget,
        };
        let time = |t| tools.time("archive", t);
        let unpacked = tools
            .seven_zip
            .unpack(name, data, &max, self.deadline, time)
            .and_then(|u| Ok((u.files(&max)?, u)));
        let (files, dir) = match unpacked {
            Ok(u) => u,
            Err(e) => {
                return match e {
                    Refused::Problem(why) => self.problem(loc, why),
                    Refused::Limit(why) => self.limit(loc, why),
                    Refused::Encrypted => self.encrypted(loc, "암호가 설정된 압축파일"),
                    Refused::Budget(n) => self.limit(loc, self.over_budget(n)),
                    Refused::Deadline => {
                        self.deadline.expired();
                        self.limit(loc, "압축 해제 대기 취소 (검사 불가)")
                    }
                }
            }
        };
        // What the program did not unpack is not there to be read. (A file as
        // long as it may be was cut short.)
        let length = |f: &(String, std::path::PathBuf)| f.1.metadata().map_or(0, |m| m.len());
        match dir.failed {
            Some(_) if files.iter().any(|f| length(f) >= dir.longest) => {
                self.limit(loc, self.over_budget(dir.longest));
            }
            Some(sevenzip::Failed::Limit) => self.limit(loc, "압축 해제 한도 초과 (일부 미검사)"),
            Some(sevenzip::Failed::Damaged) => self.problem(loc, "압축 해제 실패 (일부 검사 불가)"),
            None => {}
        }
        for (name, path) in files {
            let sub = format!("{loc} > {}", label(&name));
            let size = std::fs::metadata(&path).map_or(0, |m| m.len());
            let base = name.rsplit('/').next().unwrap_or(&name);
            if !self.member(&mut OnDisk { path, size }, &sub, base, depth) {
                return;
            }
        }
    }

    fn encrypted(&mut self, loc: &str, why: &str) {
        if self.out.encrypted.len() < MAX_PROBLEMS {
            self.out.encrypted.push(format!("{loc}: {why}"));
        }
    }

    /// The request to a parser child to read a file of this attachment.
    fn request(&self, kind: Kind) -> Request {
        let o = &self.tools.ocr;
        Request {
            kind,
            budget: self.budget as i64,
            start: self.start as i64,
            size: self.size as i64,
            ocr: o.enabled,
            max_decoded: o.max_images,
            min_pixels: o.min_pixels,
            image_budget: self.image_budget,
            decoded: self.decoded,
            images: self.images.len(),
            max_stream: MAX_STREAM,
            ..Default::default()
        }
    }

    /// Takes over what a child used and reported. None if it failed, which is
    /// reported.
    fn answered(&mut self, loc: &str, res: Result<Answer, ChildError>) -> Option<Answer> {
        let why = match res {
            Ok(a) => {
                self.budget = self.budget.min(a.budget.max(0) as u64);
                self.image_budget = self.image_budget.min(a.image_budget);
                self.decoded = self.decoded.max(a.decoded);
                for why in &a.limits {
                    self.limit(loc, why);
                }
                for why in a.problems.iter().chain(&a.error) {
                    self.problem(loc, why);
                }
                return Some(a);
            }
            Err(ChildError::Failed(why)) => format!("{why} (검사 불가)"),
            Err(ChildError::Deadline) => DEADLINE_MSG.into(),
            // (There was no memory for its output.)
            Err(ChildError::Stopped) => MEMORY_MSG.into(),
        };
        self.deadline.expired();
        self.limit(loc, &why);
        None
    }

    /// The text of a PDF as it is read by position, then with the values that
    /// it splits joined, and its pictures.
    fn pdf(&mut self, loc: &str, data: &[u8]) {
        let Ok(mut held) = self.memory(0) else {
            return self.limit(loc, MEMORY_MSG);
        };
        let mut pictures = self.image_budget.max(0) as u64 + data.len() as u64 + (64 << 20);
        let most = 3 * self.budget + pictures + (64 << 20);
        let (tools, mem, deadline) = (self.tools, self.mem, self.deadline);
        let mut joined = String::new();
        let req = self.request(Kind::Pdf);
        let (images, sink) = (&mut self.images, &mut *self.sink);
        let mut render: Option<(String, bool)> = None;
        let text = |b| String::from_utf8(b).map_err(|_| BAD_ANSWER);
        sink.begin(loc);
        let start = std::time::Instant::now();
        let mut frame = |kind, mut b: Vec<u8>| {
            match kind {
                frame::TEXT => sink.text(&from_child(&text(b)?)),
                frame::JOINED => {
                    let n = joined.len() + b.len();
                    if n > joined.capacity() {
                        let more = (n - joined.len()).max(joined.len()).max(64 << 10);
                        // (Copied while it grows.)
                        if !held.grow(2 * (joined.len() + more) as u64, deadline) {
                            return Err(ChildError::Stopped);
                        }
                        joined.reserve_exact(more);
                    }
                    joined.push_str(&text(b)?);
                }
                frame::IMAGE if b.len() >= 4 => {
                    let data = b.split_off(4);
                    let number = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                    let size = data.len() as u64;
                    let left = pictures.checked_sub(size);
                    pictures = left.ok_or(ChildError::Failed(TOO_MUCH))?;
                    if images.len() < pdf::MAX_IMAGES {
                        let hold = mem.hold(size, deadline).ok_or(ChildError::Stopped)?;
                        images.push(Image {
                            location: format!("{loc} > 이미지 {number}"),
                            data,
                            kind: ImageKind::Raster,
                            reason: String::new(),
                            hold: Some(hold),
                        });
                    }
                }
                frame::RENDER if !b.is_empty() => {
                    let need_text = b.remove(0) != 0;
                    match &mut render {
                        Some((_, need)) => *need |= need_text,
                        None => render = Some((text(b)?, need_text)),
                    }
                }
                _ => return Err(BAD_ANSWER),
            }
            Ok(())
        };
        let res = tools.parsers.call(&req, data, most, deadline, &mut frame);
        tools.time("parser_pdf", start.elapsed());
        // (What a child that failed has read counts.)
        if !joined.is_empty() {
            sink.text("\n");
            sink.text(&from_child(&joined));
        }
        sink.end();
        drop(held);
        if self.answered(loc, res).is_some() {
            if let Some((why, need_text)) = render {
                self.image(loc, data, ImageKind::Pdf { need_text }, &why);
            }
        }
    }

    /// A compound file: HWP 5, an old Office document, an encrypted new one, or
    /// an embedded object.
    fn ole(&mut self, loc: &str, data: &[u8], depth: usize) {
        if let Err(e) = self.allowed() {
            return self.read_failed(loc, e);
        }
        let req = self.request(Kind::Ole);
        let (tools, mem, deadline) = (self.tools, self.mem, self.deadline);
        let mut streams: Vec<(String, Vec<u8>, Hold<'_>)> = Vec::new();
        let mut frame = |kind, mut b: Vec<u8>| {
            let at = b
                .iter()
                .position(|&c| c == 0)
                .filter(|_| kind == frame::STREAM);
            let data = b.split_off(at.ok_or(BAD_ANSWER)? + 1);
            b.pop();
            let hold = mem.hold(data.len() as u64, deadline);
            let hold = hold.ok_or(ChildError::Stopped)?;
            let key = String::from_utf8(b).map_err(|_| BAD_ANSWER)?;
            streams.push((key, data, hold));
            Ok(())
        };
        let start = std::time::Instant::now();
        let most = self.budget + (64 << 20);
        let res = tools.parsers.call(&req, data, most, deadline, &mut frame);
        tools.time("parser_ole", start.elapsed());
        let Some(a) = self.answered(loc, res) else {
            return;
        };
        if a.error.is_some() || a.over {
            return;
        }
        // (Of two streams of the same name the last counts.)
        let get = |key: &str| streams.iter().rev().find(|s| s.0 == key).map(|s| &s.1[..]);
        if get("EncryptedPackage").is_some() {
            return self.encrypted(loc, "암호가 설정된 문서");
        }
        if let Some(header) = get("FileHeader").filter(|h| ole::is_hwp(h)) {
            return self.hwp(loc, header, &streams, depth);
        }
        if streams.iter().any(|(key, b, _)| {
            ole::is_encrypted(key, b) || xls::is_workbook(key) && xls::is_encrypted(b)
        }) {
            self.encrypted(loc, "암호가 설정된 문서");
        }
        // Files embedded in a stream are read like any file, and the runs of
        // text pulled out of every other stream.
        self.sink.begin(loc);
        for (key, b, _) in &streams {
            if self.deadline.expired() {
                self.limit(loc, DEADLINE_MSG);
                break;
            }
            if key.ends_with("Ole10Native") {
                if let Some((name, inner)) = ole::package(b) {
                    self.embedded(&format!("{loc} > {}", label(&name)), &name, inner, depth);
                    continue;
                }
            }
            if is_container(b) {
                self.embedded(&format!("{loc} > {}", label(key)), key, b, depth);
                continue;
            }
            match self.memory(2 * b.len()) {
                Ok(_hold) => {
                    let text = ole::strings(b) + "\n";
                    self.sink.text(&super::scan::normalize_cells(&text));
                    if xls::is_workbook(key) && !xls::is_encrypted(b) {
                        self.workbook(loc, b);
                    }
                }
                Err(e) => {
                    self.read_failed(loc, e);
                    break;
                }
            }
        }
        self.sink.end();
    }

    /// The cells of a workbook, whose text was read.
    fn workbook(&mut self, loc: &str, b: &[u8]) {
        // (The string table.)
        let _table = match self.memory(6 * b.len()) {
            Ok(h) => h,
            Err(e) => return self.read_failed(loc, e),
        };
        // A cell with a string is 14 bytes and adds at most
        // [`MAX_SHARED_CELL`].
        let size = 2 * b.len() as u64;
        let mut expand = Expansion::of(size, self.budget, self.over_budget(self.budget));
        let (sink, deadline) = (&mut *self.sink, self.deadline);
        xls::read(
            b,
            &mut xls::Out {
                emit: &mut |t| {
                    sink.text(&super::scan::normalize_cells(t));
                    !deadline.expired()
                },
                expand: &mut |n| expand.take(n),
            },
        );
        self.sink.text(TABLE);
        self.budget -= expand.used;
        if let Some(why) = expand.hit {
            self.limit(loc, why);
        }
    }

    /// A file embedded in a document.
    fn embedded(&mut self, loc: &str, name: &str, b: &[u8], depth: usize) {
        if self.too_deep(loc, depth) {
            return;
        }
        if !b.is_empty() && !self.file(loc, name, b, depth + 1, true) {
            self.problem(loc, NO_OBJECT);
        }
    }

    /// The text of an HWP 5 document (BodyText/SectionN), and its pictures and
    /// objects (BinData/...).
    fn hwp(
        &mut self,
        loc: &str,
        header: &[u8],
        streams: &[(String, Vec<u8>, Hold<'_>)],
        depth: usize,
    ) {
        let Some(h) = ole::Hwp::new(header) else {
            return self.problem(loc, "손상된 HWP 문서");
        };
        if h.encrypted {
            return self.encrypted(loc, "암호가 설정된 HWP 문서");
        }
        if h.distribution {
            // The real text is encrypted in ViewText/, BodyText only holds a
            // stub: scanning that would give a false "clean".
            return self.problem(loc, "배포용(보호) HWP 문서 (검사 불가)");
        }
        let of = |prefix: &'static str| streams.iter().filter(move |s| s.0.starts_with(prefix));
        self.sink.begin(loc);
        let mut failed = None;
        for (_, b, _) in of("BodyText/Section") {
            let body = match self.hwp_stream(b, h.compressed) {
                Ok(b) => b,
                Err(ReadErr::Broken(_)) => {
                    self.problem(loc, "HWP 본문 해제 실패");
                    continue;
                }
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            };
            match self.memory(3 * body.len()) {
                Ok(_hold) => {
                    let (text, whole) = ole::hwp_text(&body);
                    if !whole {
                        self.problem(loc, "손상된 HWP 본문 (일부 검사 불가)");
                    }
                    self.sink.text(&super::scan::normalize_cells(&text));
                }
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        self.sink.end();
        if let Some(e) = failed {
            return self.read_failed(loc, e);
        }
        for (key, b, _) in of("BinData/") {
            let sub = format!("{loc} > {}", label(key));
            match self.hwp_stream(b, h.compressed) {
                Ok(d) => self.hwp_binary(&sub, key, &d, depth),
                // (Not compressed after all.)
                Err(ReadErr::Broken(_)) => self.hwp_binary(&sub, key, b, depth),
                Err(e) => return self.read_failed(loc, e),
            }
        }
    }

    fn hwp_stream<'b>(
        &mut self,
        b: &'b [u8],
        compressed: bool,
    ) -> Result<std::borrow::Cow<'b, [u8]>, ReadErr> {
        if !compressed {
            return Ok(b.into());
        }
        let mut open = || Ok(Box::new(Inflate::new(b)) as Box<dyn Read>);
        let b = self.read(&mut Stream(&mut open))?;
        // (Its memory is held for the document already, about.)
        Ok(b.data.into())
    }

    /// A picture or object of an HWP document.
    fn hwp_binary(&mut self, loc: &str, name: &str, b: &[u8], depth: usize) {
        if picture::is_picture(b) {
            self.image(loc, b, ImageKind::Raster, "");
        } else if b.get(4..).is_some_and(|b| b.starts_with(ole::MAGIC)) {
            // An OLE object: a length, then the compound file.
            self.embedded(loc, name, &b[4..], depth);
        } else if is_container(b) {
            self.embedded(loc, name, b, depth);
        } else if looks_like_text("", b) {
            self.add_as(
                loc,
                &crate::mimeproc::decode_text_all(b, None).into_string(),
                false,
            );
        } else {
            self.unread(loc, name, b, b.len() as u64);
        }
    }

    /// An archive member that is a mail message (fwd.eml): its decoded
    /// text parts, and its attachments as further members. Counts as one
    /// nesting level (like an archive), so the depth limit bounds it too.
    /// Messages attached inside it are already unpacked by `parse` (up to
    /// its own embedded-message depth): their parts are among `m`'s, so
    /// they are only read as raw text here, never parsed again, and not at
    /// all when they are verbatim in this message's raw text (which
    /// [`Self::file`] has read). Each level is parsed once and each byte
    /// raw-scanned once: linear in size × depth.
    fn message(&mut self, loc: &str, data: &[u8], depth: usize, declared: bool) {
        if depth >= self.lim.max_depth {
            return self.limit(loc, DEPTH_MSG);
        }
        let _copies = match self.memory(3 * data.len()) {
            Ok(h) => h,
            Err(e) => return self.read_failed(loc, e),
        };
        let Ok(m) = crate::mimeproc::parse_with(data, true) else {
            if declared {
                self.problem(loc, "첨부 메일 구조 해석 실패 (원문만 텍스트로 검사)");
            }
            return;
        };
        let with_loc = |v: Vec<String>| v.into_iter().map(|w| format!("{loc}: {w}"));
        self.out.problems.extend(with_loc(m.uninspectable));
        self.out.incomplete.extend(with_loc(m.incomplete));
        self.out.encrypted.extend(with_loc(m.encrypted));
        for t in m.text_parts {
            self.sink.begin(&format!("{loc} > {}", t.location));
            self.sink
                .text(&super::scan::normalize_text(&t.text, t.html));
            self.sink.end();
        }
        for a in m.attachments {
            if a.expanded && a.in_raw {
                continue;
            }
            if self.deadline.expired() {
                return self.limit(loc, DEADLINE_MSG);
            }
            let sub = format!("{loc} > 첨부 {}", label(&a.filename));
            let name = a.filename.rsplit(' ').next().unwrap_or("").to_string();
            if !self.file(&sub, &name, &a.data, depth + 1, !a.expanded) {
                self.problem(&sub, NO_TEXT);
            }
        }
    }

    /// The archive really is an OOXML package (a `[Content_Types].xml`
    /// content-types document) or an ODF / HWPX package (a `mimetype` entry
    /// naming an ODF or HWPX media type). A marker name alone is not enough:
    /// anything else is inspected as a plain archive.
    fn is_office_package(&mut self, za: &mut Archive<'_>) -> bool {
        // Large real-world packages have content-types documents well past
        // 64 KiB; reads are charged to the inflate budget either way.
        const MAX_MARKER: u64 = 4 << 20;
        let mut marker = |name: &str| -> Option<Vec<u8>> {
            let i = za.index_for_name(name)?;
            if za.by_index_raw(i).ok()?.size() > MAX_MARKER {
                return None;
            }
            Some(self.read(&mut ZipEntry::new(za, i)).ok()?.data)
        };
        if let Some(b) = marker("[Content_Types].xml") {
            let t = String::from_utf8_lossy(&b);
            if t.contains("<Types")
                && t.contains("http://schemas.openxmlformats.org/package/2006/content-types")
            {
                return true;
            }
        }
        if let Some(b) = marker("mimetype") {
            let t = String::from_utf8_lossy(&b);
            let t = t.trim();
            if t.starts_with("application/vnd.oasis.opendocument.")
                || t == "application/hwp+zip"
                || t == "application/haansofthwpx"
            {
                return true;
            }
        }
        false
    }

    /// Text of the XML parts of an OOXML / ODF / HWPX package
    /// (word/document.xml, xl/sharedStrings.xml + sheets, ppt/slides/*.xml,
    /// headers, notes, ...), streamed to the sink as one document. Every
    /// other part is inspected too: embedded documents, archives and text go
    /// through the normal extraction path (depth, entry and inflate limits
    /// apply); real pictures and audio/video (by magic bytes) in the
    /// package's own media folders are skipped (no OCR in this build);
    /// anything else is reported as uninspectable.
    fn office(&mut self, loc: &str, za: &mut Archive<'_>, depth: usize) {
        if depth >= self.lim.max_depth {
            return self.limit(loc, DEPTH_MSG);
        }
        self.sink.begin(loc);
        self.office_parts(loc, za, depth);
        self.sink.end();
    }

    /// The text of an XML part of the document at `loc`.
    fn xml_part(&mut self, loc: &str, b: &[u8], shared: &StringTable) {
        let deadline = self.deadline;
        let mut expand = Expansion::of(b.len() as u64, self.budget, self.over_budget(self.budget));
        let sink = &mut *self.sink;
        let sheet = b.windows(9).any(|w| w == b"sheetData");
        if sheet {
            sink.text(TABLE);
        }
        let mut emit = |t: &str| {
            sink.text(&super::scan::normalize_cells(t));
            !deadline.expired()
        };
        let mut out = XmlOut::new(&mut emit);
        xml_text_shared(&mut out, b, sheet.then_some(shared), &mut expand);
        out.push_str("\n");
        out.flush();
        self.budget -= expand.used;
        if let Some(why) = expand.hit {
            self.limit(loc, why);
        }
    }

    /// The XML of an archive that has the marker of a document without being
    /// one: its files were read as they are, but some program may show them as
    /// a document.
    fn loose_office(&mut self, loc: &str, za: &mut Archive<'_>) {
        self.sink.begin(loc);
        for i in 0..za.len().min(self.lim.max_entries) {
            let xml = za.by_index_raw(i).is_ok_and(|f| {
                let name = f.name().map(|n| n.to_ascii_lowercase());
                !f.encrypted() && name.is_ok_and(|n| n.ends_with(".xml"))
            });
            if !xml {
                continue;
            }
            match self.read(&mut ZipEntry::new(za, i)) {
                Ok(b) => self.xml_part(loc, &b, &StringTable::default()),
                Err(e) => {
                    self.read_failed(loc, e);
                    if self.exhausted() {
                        break;
                    }
                }
            }
        }
        self.sink.end();
    }

    fn office_parts(&mut self, loc: &str, za: &mut Archive<'_>, depth: usize) {
        let n = za.len();
        // The string table of a workbook is needed to read its sheets, which
        // usually come first.
        let mut table = None;
        for i in 0..n.min(self.lim.max_entries) {
            let is_table = za.by_index_raw(i).is_ok_and(|f| {
                !f.encrypted()
                    && f.name()
                        .is_ok_and(|n| n.to_ascii_lowercase().ends_with("/sharedstrings.xml"))
            });
            if is_table {
                table = Some((i, self.read(&mut ZipEntry::new(za, i))));
                break;
            }
        }
        let deadline = self.deadline;
        let shared = match &table {
            Some((_, Ok(b))) => shared_strings(b, &|| deadline.expired()),
            _ => StringTable::default(),
        };
        let _table = match self.memory(shared.data.capacity() + 8 * shared.ends.capacity()) {
            Ok(h) => h,
            Err(e) => return self.read_failed(loc, e),
        };
        for i in 0..n.min(self.lim.max_entries) {
            let (raw_name, is_dir, encrypted) = match za.by_index_raw(i) {
                Ok(f) => match f.name() {
                    Ok(name) => (name.into_owned(), f.is_dir(), f.encrypted()),
                    Err(_) => {
                        self.problem(loc, "손상된 문서 항목");
                        continue;
                    }
                },
                Err(_) => {
                    self.problem(loc, "손상된 문서 항목");
                    continue;
                }
            };
            if is_dir {
                continue;
            }
            if encrypted {
                self.out
                    .encrypted
                    .push(format!("{loc}: 암호가 설정된 문서"));
                return;
            }
            let name = raw_name.to_ascii_lowercase();
            if name == "mimetype" {
                continue; // already checked by is_office_package
            }
            let xml = name.ends_with(".xml") || name.ends_with(".rels");
            let sub = format!("{loc} > {}", label(&raw_name));
            let b = match table.take_if(|(t, _)| *t == i) {
                Some((_, b)) => b,
                None => self.read(&mut ZipEntry::new(za, i)),
            };
            let b = match b {
                Ok(b) => b,
                Err(e) => {
                    self.read_failed(if xml { loc } else { &sub }, e);
                    if self.exhausted() {
                        return;
                    }
                    continue;
                }
            };
            if xml {
                self.xml_part(loc, &b, &shared);
            } else if is_package_internal(&name) && !is_container(&b) && !looks_like_text(&name, &b)
            {
                // Printer settings, embedded fonts, caches: no user content.
            } else if is_preview(&name) && (is_image(&b) || is_media(&b) || b.is_empty()) {
                // A picture of what the document shows.
            } else if picture::is_picture(&b) {
                self.image(&sub, &b, ImageKind::Raster, "");
            } else if is_media_folder(&name) && (is_image(&b) || is_media(&b)) {
                // Audio, video and vector pictures in the package's own media
                // folders (identified by magic bytes, not by name) hold no
                // text that is read.
            } else if !self.file(&sub, &raw_name, &b, depth + 1, true) {
                self.problem(&sub, NO_OBJECT);
            }
        }
        if n > self.lim.max_entries {
            self.limit(loc, "문서 내 파일 수 한도 초과 (일부 미검사)");
        }
    }
}

/// How much of a long text is read at a time.
const PIECE: usize = 256 << 10;

/// One way to read a long text.
struct Reading {
    encoding: &'static encoding_rs::Encoding,
    /// Bytes of its byte order mark.
    skip: usize,
    nuls: Nuls,
}

#[derive(Clone, Copy, PartialEq)]
enum Nuls {
    Kept,
    /// Dropped before, or after decoding.
    Before,
    After,
}

fn without_nuls(b: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if b.contains(&0) {
        b.iter().copied().filter(|&c| c != 0).collect()
    } else {
        b.into()
    }
}

/// Decodes text piece by piece.
struct Decoding {
    decoder: encoding_rs::Decoder,
    text: String,
    errors: bool,
}

impl Decoding {
    fn new(enc: &'static encoding_rs::Encoding) -> Self {
        Decoding {
            decoder: enc.new_decoder_without_bom_handling(),
            text: String::new(),
            errors: false,
        }
    }

    /// Decodes the next piece into `text`.
    fn decode(&mut self, b: &[u8], last: bool) {
        self.text.clear();
        let max = self.decoder.max_utf8_buffer_length(b.len());
        self.text.reserve(max.unwrap_or(4 * b.len() + 16));
        let (_, _, errors) = self.decoder.decode_to_string(b, &mut self.text, last);
        self.errors |= errors;
    }
}

/// Reads until `buf` is full or the end.
fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> Result<usize, ReadErr> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return Err(ReadErr::Broken("압축 해제 실패".into())),
        }
    }
    Ok(n)
}

/// How often `what` occurs in `data`.
fn count_of(data: &[u8], what: &[u8; 4]) -> usize {
    data.windows(4).filter(|w| w == what).count()
}

/// The text of a PDF: cells are marked in it, not tables.
fn from_child(t: &str) -> String {
    super::scan::normalize_cells(&t.replace(TABLE_MARK, " "))
}

/// A file name without its extension.
fn without_ext(name: &str) -> &str {
    let base = name.rfind('/').map_or(0, |i| i + 1);
    name[base..].rfind('.').map_or(name, |i| &name[..base + i])
}

/// The lower-case extension of a file name, or "".
pub(super) fn ext_of(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    name.rsplit_once('.')
        .map(|(_, e)| e.to_string())
        .unwrap_or_default()
}

/// A file embedded in a document in no format that is read.
const NO_OBJECT: &str = "검사할 수 없는 내장 개체";
const NO_HEIF: &str = "HEIC/AVIF 이미지 (변환 도구 없음, 검사 불가)";
/// A file attached to a mail in no format that is read.
const NO_TEXT: &str = "텍스트로 해석할 수 없는 파일";
/// No memory became free before the deadline.
const MEMORY_MSG: &str = "검사 메모리 대기 시간 초과 (나머지 미검사)";
/// Archives nested deeper than [`Limits::max_depth`].
const DEPTH_MSG: &str = "압축·문서 중첩 한도 초과 (검사 생략)";
/// A sheet's text grew too far past its XML (see [`Expansion`]).
const EXPANSION_MSG: &str = "시트 문자열 확장 한도 초과 (일부 미검사)";
/// The scan deadline passed.
pub(crate) const DEADLINE_MSG: &str = "검사 시간 한도 초과 (나머지 미검사)";

/// The data is a raster/vector picture (by magic bytes and a plausible
/// header): PNG, JPEG, GIF, BMP, TIFF, WebP, EMF, WMF, JPEG XR / HD Photo
/// (.wdp/.jxr), StarView metafile (ODF ObjectReplacements) or ICO.
pub(super) fn is_image(d: &[u8]) -> bool {
    d.starts_with(b"II\xbc\x01")
        || d.starts_with(b"II\xbc\x00")
        || d.starts_with(b"VCLMTF")
        || is_ico(d)
        || d.starts_with(b"\x89PNG\r\n\x1a\n")
        || d.starts_with(b"\xff\xd8\xff")
        || ((d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a")) && d.len() >= 13)
        || is_bmp(d)
        || d.starts_with(b"II*\0")
        || d.starts_with(b"MM\0*")
        || (d.len() >= 12 && &d[..4] == b"RIFF" && &d[8..12] == b"WEBP")
        || (d.len() >= 44 && d[..4] == [1, 0, 0, 0] && &d[40..44] == b" EMF")
        || d.starts_with(&[0xd7, 0xcd, 0xc6, 0x9a])
        || (d.len() >= 18 && (d.starts_with(&[1, 0, 9, 0]) || d.starts_with(&[2, 0, 9, 0])))
}

fn le16(d: &[u8], i: usize) -> usize {
    usize::from(d[i]) | usize::from(d[i + 1]) << 8
}

fn le32(d: &[u8], i: usize) -> u64 {
    u64::from(u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]))
}

/// A BMP: "BM", the file size field equal to the data size, a known DIB
/// header size and the pixel offset inside the file.
fn is_bmp(d: &[u8]) -> bool {
    d.len() >= 26
        && d.starts_with(b"BM")
        && le32(d, 2) == d.len() as u64
        && matches!(le32(d, 14), 12 | 40 | 52 | 56 | 108 | 124)
        && (14 + le32(d, 14)..=d.len() as u64).contains(&le32(d, 10))
}

/// An ICO: reserved 0, type 1, at least one directory entry, every entry
/// with a zero reserved byte, 0/1 colour planes and image data inside the
/// file after the directory.
fn is_ico(d: &[u8]) -> bool {
    if d.len() < 22 || !d.starts_with(&[0, 0, 1, 0]) {
        return false;
    }
    let count = le16(d, 4);
    let dir = 6 + 16 * count;
    if count == 0 || d.len() < dir {
        return false;
    }
    (0..count).all(|k| {
        let e = 6 + 16 * k;
        let (size, off) = (le32(d, e + 8), le32(d, e + 12));
        d[e + 3] == 0
            && le16(d, e + 4) <= 1
            && size > 0
            && off >= dir as u64
            && off + size <= d.len() as u64
    })
}

/// An MPEG audio frame header: sync, and no reserved version, layer,
/// bitrate or sample rate (a UTF-16LE BOM, FF FE, is not one).
fn is_mpeg_frame(d: &[u8]) -> bool {
    d.len() >= 4
        && d[0] == 0xff
        && d[1] & 0xe0 == 0xe0
        && d[1] != 0xfe
        && (d[1] >> 3) & 3 != 1
        && (d[1] >> 1) & 3 != 0
        && !matches!(d[2] >> 4, 0 | 0xf)
        && (d[2] >> 2) & 3 != 3
}

/// The data is audio or video (by magic bytes and a plausible header):
/// MP4/MOV/M4A (ISO base media), WAV/AVI (RIFF), MP3, ASF (WMV/WMA), Ogg,
/// FLAC, MIDI, Matroska / WebM, MPEG program stream.
pub(super) fn is_media(d: &[u8]) -> bool {
    let at = |i: usize, m: &[u8]| d.len() >= i + m.len() && &d[i..i + m.len()] == m;
    // ISO base media: a first box of a sane size (text would give a huge
    // ASCII "size").
    let box_size = || u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize;
    (d.len() >= 12
        && ["ftyp", "moov", "mdat", "wide", "free", "skip"]
            .iter()
            .any(|b| at(4, b.as_bytes()))
        && (box_size() == 1 || (8..=d.len()).contains(&box_size())))
        || (at(0, b"RIFF") && (at(8, b"WAVE") || at(8, b"AVI ")))
        || (at(0, b"ID3") && d.len() >= 10 && (2..=4).contains(&d[3]) && d[4] != 0xff)
        || is_mpeg_frame(d)
        || at(0, &[0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11])
        || (at(0, b"OggS") && at(4, &[0]))
        || (at(0, b"fLaC") && d.len() > 4 && d[4] & 0x7f == 0)
        || at(0, b"MThd\0\0\0\x06")
        || at(0, &[0x1a, 0x45, 0xdf, 0xa3])
        || at(0, &[0, 0, 1, 0xba])
}

/// The (lowercased) part is a preview of the document or of an object in it.
fn is_preview(lower_name: &str) -> bool {
    [
        "docprops/thumbnail",
        "thumbnails/",
        "preview/prvimage",
        "objectreplacements/",
    ]
    .iter()
    .any(|p| lower_name.starts_with(p))
}

/// Mostly printable bytes and no NULs in the first 8 KiB, or a name for text.
pub(super) fn looks_like_text(name: &str, b: &[u8]) -> bool {
    if TEXT_EXTS.contains(&ext_of(name).as_str()) {
        return true;
    }
    let b = &b[..b.len().min(8192)];
    let printable = |c: &&u8| **c >= 0x20 || b"\n\r\t".contains(c);
    !b.is_empty() && !b.contains(&0) && b.iter().filter(printable).count() * 100 / b.len() > 95
}

/// The (lowercased) part lives in a package's own media / picture folder:
/// OOXML `*/media/` and the `docProps/thumbnail.*` preview, ODF
/// `Pictures/`, `ObjectReplacements/`, `Thumbnails/`, HWPX `BinData/`,
/// `Preview/`. Pictures and media anywhere else are not skipped.
fn is_media_folder(lower_name: &str) -> bool {
    let (dir, base) = lower_name.rsplit_once('/').unwrap_or(("", lower_name));
    (dir == "docprops" && base.starts_with("thumbnail."))
        || dir.split('/').any(|c| {
            matches!(
                c,
                "media" | "pictures" | "objectreplacements" | "thumbnails" | "bindata" | "preview"
            )
        })
}

/// Separator emitted after an element (by local name) in OOXML/ODF/HWPX:
/// line breaks, [`super::scan::CELL`] after table / spreadsheet cells and
/// shared strings (never bridged by any detector), a tab for a tab stop.
/// Chart caches (`<c:pt><c:v>4503</c:v></c:pt>`) and cell values are cells
/// too, so neighbouring data points never join into one number.
fn xml_break(local: &str) -> Option<&'static str> {
    match local {
        "p" | "row" | "table-row" | "tr" | "br" | "h" | "line-break" | "lineBreak" | "cr" => {
            Some("\n")
        }
        // Each shared string is a cell value of its own.
        "si" => Some("\u{1F}\n"),
        "c" | "tc" | "table-cell" | "covered-table-cell" | "pt" | "v" | "f" => Some("\u{1F}"),
        "tab" => Some("\t"),
        _ => None,
    }
}

/// Text extracted from an XML part is handed on in pieces of about this
/// many bytes.
pub(super) const XML_CHUNK: usize = 1 << 20;

/// Hands extracted text on in pieces, so the text of a part is never held
/// whole.
struct XmlOut<'a> {
    buf: String,
    /// Receives each piece; false stops the extraction.
    emit: &'a mut dyn FnMut(&str) -> bool,
    stopped: bool,
    /// Drops what is written (see [`xml_text_shared`]).
    mute: bool,
}

impl<'a> XmlOut<'a> {
    fn new(emit: &'a mut dyn FnMut(&str) -> bool) -> Self {
        XmlOut {
            buf: String::new(),
            emit,
            stopped: false,
            mute: false,
        }
    }

    fn push_str(&mut self, t: &str) {
        if self.mute || self.stopped {
            return;
        }
        self.buf.push_str(t);
        if self.buf.len() >= XML_CHUNK {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.buf.is_empty() && !self.stopped {
            self.stopped = !(self.emit)(&self.buf);
        }
        self.buf.clear();
    }
}

/// Bounds what a sheet's text may hold beyond its own XML: the shared
/// strings put in place of their index and the empty cells of gaps. Ordinary
/// sheets grow by less than their XML; what goes past that is charged to the
/// message's inflate budget.
struct Expansion {
    /// Bytes that are not charged.
    free: u64,
    /// Bytes left to charge.
    left: u64,
    /// Bytes charged.
    used: u64,
    /// The limit that was hit, and what hitting it is reported as.
    hit: Option<&'static str>,
    why: &'static str,
}

impl Expansion {
    /// Bytes per byte of XML. A cell that Excel or LibreOffice writes takes
    /// 28 bytes or more and adds at most [`MAX_SHARED_CELL`].
    const RATIO: u64 = 3;
    /// Small sheets may always grow by this much.
    const FLOOR: u64 = 1 << 20;

    fn of(xml: u64, budget: u64, over_budget: &'static str) -> Self {
        let free = xml.max(Self::FLOOR);
        let cap = (xml * Self::RATIO).saturating_sub(free);
        Expansion {
            free,
            left: cap.min(budget),
            used: 0,
            hit: None,
            why: if cap <= budget {
                EXPANSION_MSG
            } else {
                over_budget
            },
        }
    }

    /// Whether `n` more bytes may be added.
    fn take(&mut self, n: usize) -> bool {
        if self.hit.is_some() {
            return false;
        }
        let n = n as u64;
        let paid = n - n.min(self.free);
        if paid > self.left {
            self.hit = Some(self.why);
            return false;
        }
        self.free -= n - paid;
        self.left -= paid;
        self.used += paid;
        true
    }
}

/// The longest shared string (bytes) repeated in the cells that refer to it;
/// longer ones are scanned once, in the string table. Bounds how far a sheet
/// can grow.
pub(super) const MAX_SHARED_CELL: usize = 64;

/// Bounds the empty cells added for one gap in a row.
pub(super) const MAX_PAD_CELLS: usize = 64;

/// The string table of a workbook, in one buffer: a part of nothing but
/// `<si/>` must not grow into millions of allocations.
#[derive(Default)]
struct StringTable {
    data: String,
    /// The end of each string in `data`.
    ends: Vec<u32>,
}

impl StringTable {
    fn get(&self, i: usize) -> Option<&str> {
        let end = *self.ends.get(i)? as usize;
        let start = i.checked_sub(1).map_or(0, |p| self.ends[p] as usize);
        Some(&self.data[start..end])
    }
}

/// Reads the string table of a workbook ("" for a string over
/// [`MAX_SHARED_CELL`]) until `stop`. Line breaks in a cell do not end its
/// row.
fn shared_strings(b: &[u8], stop: &dyn Fn() -> bool) -> StringTable {
    let mut table = StringTable::default();
    let (mut cur, mut long, mut cell) = (String::new(), false, false);
    // Every string ends in "\u{1F}\n" (see xml_break), which no character
    // data holds.
    let mut emit = |t: &str| {
        for line in t.split_inclusive('\n') {
            let text = line.strip_suffix('\n').unwrap_or(line);
            cell = text.ends_with('\u{1F}') || (text.is_empty() && cell);
            if !long && cur.len() + line.len() <= MAX_SHARED_CELL + 2 {
                cur.push_str(line);
            } else {
                long = true;
            }
            if !cell || text.len() == line.len() {
                continue;
            }
            cell = false;
            let v = cur.strip_suffix("\u{1F}\n").unwrap_or("");
            if !long {
                table.data.extend(v.chars().map(|c| match c {
                    '\n' | '\r' | '\t' => '\u{0B}',
                    c => c,
                }));
            }
            table.ends.push(table.data.len() as u32);
            cur.clear();
            long = false;
        }
        !stop()
    };
    let mut out = XmlOut::new(&mut emit);
    xml_text_shared(&mut out, b, None, &mut Expansion::of(0, 0, ""));
    out.flush();
    table
}

/// The value of attribute `name` in the inside of a tag.
fn xml_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = tag;
    while let Some(i) = rest.find('=') {
        let key = rest[..i].trim_end();
        let val = rest[i + 1..].trim_start();
        let q = val.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let end = val[1..].find(q)? + 1;
        if key.rsplit(|c: char| c.is_whitespace()).next() == Some(name) {
            return Some(&val[1..end]);
        }
        rest = &val[end + 1..];
    }
    None
}

/// The 0-based column of a cell reference ("C5" is 2).
fn cell_column(r: &str) -> Option<usize> {
    r.bytes()
        .take(3)
        .take_while(u8::is_ascii_uppercase)
        .fold(0, |n, c| n * 26 + (c - b'A') as usize + 1)
        .checked_sub(1)
}

/// Writes the character data of an XML document (entities decoded, CDATA
/// kept, comments / processing instructions dropped), with line and cell
/// breaks at paragraph/row/cell ends. With a string table the XML is a
/// worksheet, whose rows are written as they are displayed: one cell boundary
/// after each cell, gaps included, shared strings in place of their index
/// (within `expand`), and formulas after the sheet (read again for them),
/// apart from the values computed from them.
fn xml_text_shared(
    out: &mut XmlOut<'_>,
    b: &[u8],
    shared: Option<&StringTable>,
    expand: &mut Expansion,
) {
    let s = String::from_utf8_lossy(b);
    let Some(shared) = shared else {
        return xml_text_sheet(out, &s, &mut None);
    };
    let mut sheet = Some(Sheet {
        shared,
        expand,
        value: String::new(),
        col: 0,
        in_cell: false,
        is_shared: false,
        has_value: false,
        in_value: false,
        in_formula: false,
        has_formulas: false,
        formulas: false,
    });
    xml_text_sheet(out, &s, &mut sheet);
    let again = sheet.as_mut().is_some_and(|s| {
        if s.in_value {
            out.push_str(&s.value);
        }
        (s.col, s.in_cell, s.in_value, s.in_formula) = (0, false, false, false);
        s.formulas = true;
        s.has_formulas
    });
    out.push_str("\n");
    if again {
        out.mute = true;
        xml_text_sheet(out, &s, &mut sheet);
        out.mute = false;
    }
}

/// The longest index of a shared string kept (as written).
const MAX_INDEX: usize = 64;

/// The state of a worksheet being read.
struct Sheet<'a> {
    shared: &'a StringTable,
    expand: &'a mut Expansion,
    /// The index of a shared string.
    value: String,
    col: usize,
    in_cell: bool,
    is_shared: bool,
    /// The cell has had its value (a cell has one; more are not indexes).
    has_value: bool,
    in_value: bool,
    in_formula: bool,
    has_formulas: bool,
    /// The second reading: only the formulas are written.
    formulas: bool,
}

impl Sheet<'_> {
    /// Handles a tag; true when it needs no more (no separator).
    fn tag(
        &mut self,
        out: &mut XmlOut<'_>,
        local: &str,
        body: &str,
        start: bool,
        end: bool,
    ) -> bool {
        if start {
            match local {
                "row" => self.col = 0,
                "c" => {
                    self.in_cell = true;
                    self.has_value = false;
                    self.is_shared = xml_attr(body, "t") == Some("s");
                    if let Some(at) = xml_attr(body, "r").and_then(cell_column) {
                        if at > self.col
                            && at - self.col <= MAX_PAD_CELLS
                            && !self.formulas
                            && self.expand.take(at - self.col)
                        {
                            out.push_str(&"\u{1F}".repeat(at - self.col));
                            self.col = at;
                        }
                    }
                }
                "v" if self.in_cell && self.is_shared => {
                    if self.has_value {
                        out.push_str("\u{0B}"); // scanned as written
                    } else {
                        self.has_value = true;
                        self.in_value = true;
                        self.value.clear();
                    }
                }
                "f" => {
                    self.in_formula = self.in_cell;
                    self.has_formulas |= self.in_cell;
                }
                _ => {}
            }
        }
        if !end || !self.in_cell {
            return false;
        }
        match local {
            "f" => {
                self.in_formula = false;
                if self.formulas {
                    out.mute = false;
                    out.push_str("\n");
                    out.mute = true;
                }
                true
            }
            "v" => {
                if std::mem::take(&mut self.in_value) && !self.formulas {
                    let i = self.value.trim().parse::<usize>().ok();
                    match i.and_then(|i| self.shared.get(i)) {
                        Some(v) if self.expand.take(v.len()) => out.push_str(v),
                        Some(_) => {}
                        // Not an index: scanned as written.
                        None => out.push_str(&self.value),
                    }
                }
                true // the end of the cell separates it
            }
            "c" => {
                self.in_cell = false;
                self.col += 1;
                false
            }
            _ => false,
        }
    }

    /// Character data in a formula or a shared string's index; false for
    /// other text.
    fn text(&mut self, out: &mut XmlOut<'_>, t: &str) -> bool {
        if self.in_formula {
            if self.formulas {
                out.mute = false;
                out.push_str(t);
                out.mute = true;
            }
            return true;
        }
        if self.in_value {
            if self.value.len() + t.len() <= MAX_INDEX {
                self.value.push_str(t);
                return true;
            }
            // Longer than any index: not one.
            self.in_value = false;
            out.push_str(&self.value);
        }
        false
    }
}

/// How far back from the end of a piece [`xml_pieces`] looks for a character
/// reference it would split.
const MAX_REF: usize = 4096;

/// `t` in pieces of at most [`XML_CHUNK`] bytes, not split inside a
/// character reference.
fn xml_pieces(mut t: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if t.is_empty() {
            return None;
        }
        let mut n = t.len();
        if n > XML_CHUNK {
            n = XML_CHUNK;
            let lo = n - MAX_REF;
            if let Some(i) = t.as_bytes()[lo..n].iter().rposition(|&c| c == b'&') {
                let refs = &t.as_bytes()[lo + i + 1..n];
                if refs.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'#') {
                    n = lo + i;
                }
            }
            while !t.is_char_boundary(n) {
                n -= 1;
            }
        }
        let (a, b) = t.split_at(n);
        t = b;
        Some(a)
    })
}

fn xml_text_sheet(out: &mut XmlOut<'_>, s: &str, sheet: &mut Option<Sheet<'_>>) {
    let mut rest = s;
    // Character data never carries the cell marker itself.
    let push = |out: &mut XmlOut<'_>, sheet: &mut Option<Sheet<'_>>, t: &str, decode: bool| {
        for t in xml_pieces(t) {
            let mut t = std::borrow::Cow::Borrowed(t);
            if decode && t.contains('&') {
                t = decode_entities(&t).into();
            }
            if t.contains([CELL, TABLE_MARK]) {
                t = t.replace([CELL, TABLE_MARK], " ").into();
            }
            if !sheet.as_mut().is_some_and(|s| s.text(out, &t)) {
                out.push_str(&t);
            }
        }
    };
    while let Some(i) = rest.find('<') {
        if out.stopped {
            return;
        }
        push(out, sheet, &rest[..i], true);
        let tail = &rest[i..];
        if let Some(t) = tail.strip_prefix("<!--") {
            rest = t.find("-->").map(|k| &t[k + 3..]).unwrap_or("");
            continue;
        }
        if let Some(t) = tail.strip_prefix("<![CDATA[") {
            let k = t.find("]]>").unwrap_or(t.len());
            push(out, sheet, &t[..k], false);
            rest = t.get(k + 3..).unwrap_or("");
            continue;
        }
        let Some(e) = tail.find('>') else {
            return;
        };
        let tag = &tail[1..e];
        rest = &tail[e + 1..];
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        let (end, body) = match tag.strip_prefix('/') {
            Some(b) => (true, b),
            None => (false, tag),
        };
        let self_closing = !end && body.ends_with('/');
        let name = body
            .trim_end_matches('/')
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name);
        if !end && (local == "br" || local == "tab" || name == "text:s") {
            out.push_str(" ");
        }
        if !end && local == "noBreakHyphen" {
            out.push_str("-");
        }
        if matches!(local, "tbl" | "table") {
            out.push_str(TABLE);
        }
        if let Some(s) = sheet {
            if s.tag(out, local, body, !end, end || self_closing) {
                continue;
            }
        }
        if end || self_closing {
            if let Some(br) = xml_break(local) {
                out.push_str(br);
            }
        }
    }
    push(out, sheet, rest, true);
}

/// Office package parts that carry no user content (printer settings, font
/// binaries, LibreOffice caches). Everything else that is not XML is
/// extracted or reported; macros (`vbaProject.bin`) stay reported.
fn is_package_internal(lower_name: &str) -> bool {
    let base = lower_name.rsplit('/').next().unwrap_or(lower_name);
    base.starts_with("printersettings")
        || base.starts_with("binaryindex")
        || lower_name == "layout-cache"
        || ["odttf", "fntdata", "ttf", "otf", "woff", "woff2", "eot"]
            .contains(&ext_of(lower_name).as_str())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    /// Builds a ZIP from (name, data, stored?) entries.
    pub(crate) fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            w.start_file(*name, SimpleFileOptions::default()).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// The text of an XML part, and what a sheet's expansion hit.
    fn sheet_text(b: &[u8], shared: Option<&StringTable>) -> (String, Option<&'static str>) {
        let mut s = String::new();
        let mut emit = |t: &str| {
            s.push_str(t);
            true
        };
        let mut out = XmlOut::new(&mut emit);
        let mut expand = Expansion::of(b.len() as u64, u64::MAX, "");
        xml_text_shared(&mut out, b, shared, &mut expand);
        out.flush();
        (s, expand.hit)
    }

    fn xml_text(out: &mut String, b: &[u8]) {
        out.push_str(&sheet_text(b, None).0);
    }

    fn strings(xml: &str) -> StringTable {
        shared_strings(xml.as_bytes(), &|| false)
    }

    #[test]
    fn xml_text_breaks_and_entities() {
        let mut s = String::new();
        xml_text(
            &mut s,
            br#"<?xml version="1.0"?><w:document><w:p><w:r><w:t>a &amp; b</w:t></w:r></w:p><!-- x --><w:p><w:t><![CDATA[<c>]]></w:t><w:br/>z</w:p></w:document>"#,
        );
        assert_eq!(s, "a & b\n<c> \nz\n");
    }

    #[test]
    fn sheet_rows_are_read_as_displayed() {
        let long = "가".repeat(22);
        let table = strings(&format!(
            "<sst><si><t>국민</t></si><si><r><t>a</t></r><r><t>b\nc</t></r></si><si/><si><t>{long}</t></si><si><t>끝</t></si></sst>"
        ));
        let all: Vec<_> = (0..6).map_while(|i| table.get(i)).collect();
        assert_eq!(all, ["국민", "ab\u{0B}c", "", "", "끝"]);
        let (out, _) = sheet_text(
            br#"<sheetData><row r="1"><c r="B1" t="s"><v>0</v></c><c r="D1"><f>A1</f><v>7</v></c></row><row r="2"><c r="A2" t="s"><v>900101-1234567</v></c><c t="s"><v>1</v></c></row></sheetData>"#,
            Some(&table),
        );
        assert_eq!(
            out,
            "\u{1F}국민\u{1F}\u{1F}7\u{1F}\n900101-1234567\u{1F}ab\u{0B}c\u{1F}\n\nA1\n"
        );
        // A cell has one value; more are read as written.
        let (out, _) = sheet_text(
            b"<sheetData><row><c t=\"s\"><v>0</v><v>0</v><v>1</v></c></row></sheetData>",
            Some(&table),
        );
        assert_eq!(out, "국민\u{0B}0\u{0B}1\u{1F}\n\n");
    }

    #[test]
    fn sheet_expansion_is_bounded() {
        let table = strings(&format!("<sst><si><t>{}</t></si></sst>", "a".repeat(64)));
        let sheet = |cell: &str, n: usize| {
            format!("<sheetData><row>{}</row></sheetData>", cell.repeat(n)).into_bytes()
        };
        // Many shared strings in one cell.
        let b = sheet("<v>0</v>", 100_000);
        let b = String::from_utf8(b)
            .unwrap()
            .replace("<row>", "<row><c t=\"s\">");
        let (out, hit) = sheet_text(b.as_bytes(), Some(&table));
        assert!(out.len() < b.len(), "{} of {}", out.len(), b.len());
        assert_eq!(hit, None);
        // Cells as Excel writes them never reach the limit...
        let b = sheet("<c r=\"A1\" t=\"s\"><v>0</v></c>", 50_000);
        assert_eq!(sheet_text(&b, Some(&table)).1, None);
        // ...malformed ones, and gaps in rows, do.
        let gaps = "<row><c r=\"BM1\"/><c r=\"DY1\"/><c r=\"GK1\"/><c r=\"IW1\"/></row>";
        for cell in ["<c t=\"s\"><v>0</v>", gaps] {
            let b = sheet(cell, 70_000);
            let (out, hit) = sheet_text(&b, Some(&table));
            assert_eq!(hit, Some(EXPANSION_MSG), "{cell}");
            assert!(out.len() <= 4 * b.len(), "{} of {}", out.len(), b.len());
        }
        // Past the message's budget it is that limit.
        let b = sheet("<c t=\"s\"><v>0</v>", 70_000);
        let mut e = Expansion::of(b.len() as u64, 1000, "over");
        let mut emit = |_: &str| true;
        xml_text_shared(&mut XmlOut::new(&mut emit), &b, Some(&table), &mut e);
        assert_eq!(e.hit, Some("over"));
        assert!(e.used <= 1000);

        let book = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "xl/sharedStrings.xml",
                format!("<sst><si><t>{}</t></si></sst>", "a".repeat(64)).as_bytes(),
            ),
            ("xl/worksheets/sheet1.xml", &b),
        ]);
        let x = extract("a", &book, &Limits::default());
        assert!(
            x.incomplete.iter().any(|p| p.contains(EXPANSION_MSG)),
            "{:?}",
            x.incomplete
        );
    }

    #[test]
    fn long_xml_text_is_read_whole() {
        // Character references across every piece boundary, and formulas.
        for pad in [1, 4, 8] {
            let t = format!("{}&#x41;나&amp;", "a".repeat(XML_CHUNK - pad));
            let xml = format!("<sheetData><row><c><f>{t}</f><v>{t}{t}</v></c></row></sheetData>");
            let want = format!("{}A나&", "a".repeat(XML_CHUNK - pad));
            let (out, _) = sheet_text(xml.as_bytes(), Some(&StringTable::default()));
            assert!(
                out == format!("{want}{want}\u{1F}\n\n{want}\n"),
                "pad {pad}"
            );
        }
    }

    #[test]
    fn xml_text_chart_points_and_odf_breaks_are_boundaries() {
        let mut s = String::new();
        xml_text(
            &mut s,
            r#"<c:chartSpace><c:tx><c:v>카드 결제 건수</c:v></c:tx><c:numCache><c:formatCode>General</c:formatCode><c:pt idx="0"><c:v>4503</c:v></c:pt><c:pt idx="1"><c:v>3810</c:v></c:pt><c:pt idx="2"><c:v>4105</c:v></c:pt><c:pt idx="3"><c:v>3990</c:v></c:pt></c:numCache></c:chartSpace>"#
                .as_bytes(),
        );
        assert!(!s.contains("45033810"), "{s:?}");
        let mut s = String::new();
        xml_text(
            &mut s,
            br#"<office:text><text:p>4503<text:line-break/>3810</text:p><text:p>4105<text:s/>3990</text:p><table:table-row><table:table-cell><text:p>1</text:p></table:table-cell><table:covered-table-cell/><table:table-cell><text:p>2</text:p></table:table-cell></table:table-row></office:text>"#,
        );
        assert!(!s.contains("45033810") && !s.contains("41053990"), "{s:?}");
    }

    #[test]
    fn chart_cache_numbers_are_not_a_card() {
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "word/document.xml",
                "<w:document><w:p><w:t>월별 카드 결제 건수</w:t></w:p></w:document>".as_bytes(),
            ),
            (
                "word/charts/chart1.xml",
                "<c:chartSpace><c:ser><c:tx><c:v>카드 결제 건수</c:v></c:tx><c:val><c:numRef><c:numCache><c:pt idx=\"0\"><c:v>4503</c:v></c:pt><c:pt idx=\"1\"><c:v>3810</c:v></c:pt><c:pt idx=\"2\"><c:v>4105</c:v></c:pt><c:pt idx=\"3\"><c:v>3990</c:v></c:pt></c:numCache></c:numRef></c:val></c:ser></c:chartSpace>".as_bytes(),
            ),
        ]);
        let x = extract("a.docx", &docx, &Limits::default());
        let s = crate::dlp::Scanner::new(crate::dlp::Options {
            combine_pii: true,
            ..Default::default()
        })
        .unwrap();
        for (loc, t) in &x.texts {
            let f = s.scan_text(loc, t);
            assert!(
                f.iter().all(|f| f.detector != "credit_card"),
                "{t:?}: {f:?}"
            );
        }
    }

    #[test]
    fn plain_zip_text_nested_and_binary() {
        let inner = build_zip(&[("deep.txt", b"inner secret")]);
        let z = build_zip(&[
            ("a.txt", "주민 900101-1234567".as_bytes()),
            ("dir/inner.zip", &inner),
            ("img.bin", &[0x89u8, b'P', b'N', b'G', 0, 0x80, 0xc8, 0xff]),
        ]);
        let x = extract("첨부 a.zip", &z, &Limits::default());
        assert!(x
            .texts
            .iter()
            .any(|(l, t)| l == "첨부 a.zip > a.txt" && t.contains("900101")));
        assert!(x
            .texts
            .iter()
            .any(|(l, t)| l == "첨부 a.zip > dir/inner.zip > deep.txt" && t == "inner secret"));
        // A file without text is not reported.
        assert!(x.problems.is_empty(), "{:?}", x.problems);
    }

    #[test]
    fn depth_limit() {
        let mut z = build_zip(&[("t.txt", b"x")]);
        for i in 0..6 {
            z = build_zip(&[(&format!("l{i}.zip"), &z)]);
        }
        let x = extract("a", &z, &Limits::default());
        assert!(x.problems.iter().any(|p| p.contains("중첩 한도")), "{x:?}");
        assert!(x.texts.is_empty());
        // Far beyond real mail: incomplete (strictest action).
        assert!(
            x.incomplete.iter().any(|p| p.contains("중첩 한도")),
            "{x:?}"
        );
        // Four levels (a zip of zips of office documents) are read.
        let mut z = build_zip(&[("t.txt", b"x")]);
        for i in 0..4 {
            z = build_zip(&[(&format!("l{i}.zip"), &z)]);
        }
        let x = extract("a", &z, &Limits::default());
        assert_eq!(x.texts.len(), 1, "{x:?}");
        assert!(x.problems.is_empty(), "{x:?}");
    }

    #[test]
    fn ratio_and_budget_limits() {
        // How far a file inflates does not matter within the budget: what
        // stands after 20 MiB of zeros is read.
        let mut big = vec![b'0'; 20 << 20];
        big.extend(b"\n900101-1234567\n");
        let z = build_zip(&[("pad.txt", &big)]);
        assert!(big.len() / z.len() > 500);
        let x = extract("a", &z, &Limits::default());
        assert_eq!(x.texts.len(), 1, "{:?}", x.problems);
        assert!(x.texts[0].1.trim_end().ends_with("900101-1234567"));
        assert!(x.problems.is_empty() && x.incomplete.is_empty(), "{x:?}");
        // Budget: two 600 KiB entries with a 1 MiB budget.
        let part = vec![b'a'; 600 << 10];
        let z = build_zip(&[("1.txt", &part), ("2.txt", &part)]);
        let lim = Limits {
            max_inflate: 1 << 20,
            ..Default::default()
        };
        let x = extract("a", &z, &lim);
        assert_eq!(x.texts.len(), 1);
        assert!(x.problems.iter().any(|p| p.contains("한도 초과")), "{x:?}");
        // The message budget running out is bomb-like: incomplete.
        assert_eq!(x.incomplete.len(), 1, "{x:?}");
    }

    fn default_policy() -> crate::outbound::Policy {
        let a = crate::config::DlpActions::default();
        crate::outbound::Policy {
            high: a.high,
            medium: a.medium,
            low: a.low,
            uninspectable: a.uninspectable,
            encrypted: a.encrypted,
            exempt_senders: vec![],
            exempt_recipient_domains: vec![],
            dry_run: false,
            scan_internal: true,
        }
    }

    /// Limits far above real mail are evasion signs (incomplete → strictest
    /// action), while padding below the entry ratio floor is inflated and
    /// scanned.
    #[test]
    fn hitting_a_limit_holds_and_padding_is_scanned() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        let csv = "이름,주민등록번호\n김철수,900101-1234567\n".as_bytes();
        let decide = |z: &[u8]| {
            let rep = s.scan_message(&mail_with("a.zip", "application/zip", z));
            (crate::outbound::decide(&rep, &default_policy()), rep)
        };
        // An RRN CSV in a 6-level nested zip.
        let mut z = build_zip(&[("list.csv", csv)]);
        for i in 0..6 {
            z = build_zip(&[(&format!("l{i}.zip"), &z)]);
        }
        let (act, rep) = decide(&z);
        assert!(!rep.incomplete.is_empty(), "{rep:?}");
        assert_eq!(act, crate::config::ACTION_HOLD, "{rep:?}");
        // 10,001 filler entries, then the RRN CSV.
        let names: Vec<String> = (0..10_001).map(|i| format!("f{i}.txt")).collect();
        let mut entries: Vec<(&str, &[u8])> =
            names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        entries.push(("list.csv", csv));
        let (act, rep) = decide(&build_zip(&entries));
        assert!(
            rep.incomplete.iter().any(|p| p.contains("파일 수 한도")),
            "{:?}",
            rep.incomplete
        );
        assert_eq!(act, crate::config::ACTION_HOLD);
        // The RRN CSV padded with 3 MiB of spaces (deflate -9: ~1000:1).
        let mut padded = csv.to_vec();
        padded.extend(std::iter::repeat_n(b' ', 3 << 20));
        padded.extend_from_slice("박영희,850505-2234567\n".as_bytes());
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        w.start_file(
            "list.csv",
            SimpleFileOptions::default().compression_level(Some(9)),
        )
        .unwrap();
        w.write_all(&padded).unwrap();
        let z = w.finish().unwrap().into_inner();
        assert!(padded.len() / z.len() > 100, "{}", z.len());
        let (act, rep) = decide(&z);
        let f = rep.findings.iter().find(|f| f.detector == "kr_rrn");
        assert!(f.is_some_and(|f| f.count == 2), "{rep:?}");
        assert!(
            rep.incomplete.is_empty() && rep.uninspectable.is_empty(),
            "{rep:?}"
        );
        assert_eq!(act, crate::config::ACTION_HOLD);
    }

    /// The message budget running out with content left unread is
    /// incomplete whatever the compression ratio (e.g. log-like padding at
    /// ~6x filling the budget, then the real list).
    #[test]
    fn budget_exhausted_by_low_ratio_padding_is_incomplete() {
        let lim = Limits {
            max_inflate: 2 << 20,
            inflate_per_byte: 1,
            max_inflate_total: 2 << 20,
            ..Default::default()
        };
        let mut log = String::new();
        let mut i: u64 = 1;
        while log.len() < 3 << 20 {
            i = i.wrapping_mul(6364136223846793005).wrapping_add(1);
            log.push_str(&format!(
                "2026-12-{:02} 10:{:02}:{:02} INFO req={:016x} ok\n",
                i % 28 + 1,
                i % 60,
                (i >> 8) % 60,
                i >> 20
            ));
        }
        let csv = "이름,주민등록번호\n김철수,900101-1234567\n".as_bytes();
        for pad in [&log[..2 << 20], &log[..]] {
            let z = build_zip(&[("app.log", pad.as_bytes()), ("list.csv", csv)]);
            let ratio = pad.len() / z.len();
            assert!((2..=20).contains(&ratio), "{ratio}");
            let x = extract("a", &z, &lim);
            assert!(
                x.incomplete
                    .iter()
                    .any(|p| p.contains("압축 해제 한도 초과")),
                "{}: {x:?}",
                pad.len()
            );
            assert!(x.texts.iter().all(|(l, _)| !l.contains("list.csv")));
        }
    }

    /// Embedded objects in OOXML packages are extracted (an embedded
    /// workbook) or flagged (an OLE object that cannot be read).
    #[test]
    fn embedded_office_objects_are_scanned_or_flagged() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        let xlsx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "xl/sharedStrings.xml",
                "<sst><si><t>주민번호</t></si><si><t>900101-1234567</t></si></sst>".as_bytes(),
            ),
            (
                "xl/worksheets/sheet1.xml",
                b"<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c t=\"s\"><v>1</v></c></row></sheetData></worksheet>",
            ),
        ]);
        let mut ole = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        ole.extend((0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8));
        for (name, part) in [
            ("a.docx", "word/embeddings/Microsoft_Excel_Worksheet.xlsx"),
            ("b.pptx", "ppt/embeddings/Microsoft_Excel_Worksheet1.xlsx"),
        ] {
            let doc = build_zip(&[
                ("[Content_Types].xml", CT),
                (
                    "word/document.xml",
                    b"<w:document><w:p><w:t>see table</w:t></w:p></w:document>",
                ),
                (part, &xlsx),
            ]);
            let rep = s.scan_message(&mail_with(name, "application/octet-stream", &doc));
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.detector == "kr_rrn" && f.location.contains("embeddings")),
                "{name}: {rep:?}"
            );
            let doc = build_zip(&[
                ("[Content_Types].xml", CT),
                (
                    "word/document.xml",
                    b"<w:document><w:p><w:t>see table</w:t></w:p></w:document>",
                ),
                ("word/embeddings/oleObject1.bin", &ole),
            ]);
            let rep = s.scan_message(&mail_with(name, "application/octet-stream", &doc));
            assert!(
                rep.uninspectable
                    .iter()
                    .any(|p| p.contains("oleObject1.bin")),
                "{name}: {rep:?}"
            );
        }
    }

    #[test]
    fn message_budget_has_an_absolute_cap() {
        let lim = Limits::default();
        assert_eq!(lim.attachment_budget(1 << 20, 512 << 20), 200 << 20);
        assert_eq!(lim.attachment_budget(10 << 20, 512 << 20), 400 << 20);
        assert_eq!(lim.attachment_budget(50 << 20, 512 << 20), 512 << 20);
        assert_eq!(lim.attachment_budget(u64::MAX, 512 << 20), 512 << 20);
    }

    #[test]
    fn passed_deadline_stops_extraction_as_incomplete() {
        let z = build_zip(&[("1.txt", b"a"), ("2.txt", b"b")]);
        let dl = Deadline::after(std::time::Duration::from_nanos(1));
        std::thread::sleep(std::time::Duration::from_millis(1));
        let mut budget = 1 << 20;
        let mut c = Collect::default();
        let mem = MemBudget::new(1 << 30).lease("");
        let cx = Context {
            tools: &Tools::new(&Default::default()),
            lim: &Limits::default(),
            deadline: &dl,
            mem: &mem,
        };
        let (x, _) = inspect(&cx, "a", "a.zip", &z, &mut budget, &mut c);
        assert!(c.done.is_empty());
        assert_eq!(x.incomplete.len(), 1, "{x:?}");
        assert!(x.incomplete[0].contains("검사 시간"), "{x:?}");
        assert!(dl.hit());
        // No deadline: everything is read.
        let x = extract("a", &z, &Limits::default());
        assert_eq!(x.texts.len(), 2);
    }

    #[test]
    fn entry_count_limit() {
        let names: Vec<String> = (0..12).map(|i| format!("{i}.txt")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let z = build_zip(&entries);
        let lim = Limits {
            max_entries: 10,
            ..Default::default()
        };
        let x = extract("a", &z, &lim);
        assert_eq!(x.texts.len(), 10);
        assert!(x.problems.iter().any(|p| p.contains("파일 수 한도")));
        assert!(
            x.incomplete.iter().any(|p| p.contains("파일 수 한도")),
            "{x:?}"
        );
        // Realistic archives (1200 photos / documents) are read whole.
        let names: Vec<String> = (0..1200).map(|i| format!("{i}.txt")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let x = extract("a", &build_zip(&entries), &Limits::default());
        assert_eq!(x.texts.len(), 1200);
        assert!(x.problems.is_empty() && x.incomplete.is_empty());
        // A 520-slide deck (slide + rels + notes per slide) is read whole.
        let mut parts: Vec<(String, Vec<u8>)> = vec![("[Content_Types].xml".into(), CT.to_vec())];
        for i in 1..=520 {
            parts.push((
                format!("ppt/slides/slide{i}.xml"),
                format!("<p:sld><a:p><a:t>slide {i}</a:t></a:p></p:sld>").into_bytes(),
            ));
            parts.push((
                format!("ppt/slides/_rels/slide{i}.xml.rels"),
                b"<Relationships/>".to_vec(),
            ));
            parts.push((
                format!("ppt/notesSlides/notesSlide{i}.xml"),
                format!("<p:notes><a:t>note {i}</a:t></p:notes>").into_bytes(),
            ));
        }
        let entries: Vec<(&str, &[u8])> = parts.iter().map(|(n, d)| (n.as_str(), &d[..])).collect();
        let x = extract("deck.pptx", &build_zip(&entries), &Limits::default());
        assert_eq!(x.texts.len(), 1);
        assert!(x.problems.is_empty() && x.incomplete.is_empty(), "{x:?}");
    }

    /// A long text read piece by piece gives the text it gives read whole.
    #[test]
    fn streamed_text_is_the_same() {
        let mut text = String::new();
        for i in 0..40_000 {
            text.push_str(["주민번호 900101-1234567\n", "a\tb ", "한글 문장 ", "x "][i % 4]);
            if i % 997 == 0 {
                text.push_str(&"가".repeat(i));
            }
        }
        assert!(text.len() as u64 > STREAM_MIN);
        let (euc_kr, _, _) = encoding_rs::EUC_KR.encode(&text);
        let mut broken = text.clone().into_bytes();
        broken.extend(b"\xff\xff\xff 010");
        let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let marked = [b"\xff\xfe", &utf16[..]].concat();
        let armor = format!("{}\n{text}", super::super::scan::PGP_ARMOR);
        for (what, name, data, streams) in [
            ("utf-8", "a.txt", text.as_bytes(), true),
            ("euc-kr", "a.csv", &*euc_kr, true),
            ("neither", "a.txt", &broken, true),
            (
                "no text",
                "a.bin",
                &[&broken[..], &[0, 1, 2]].concat(),
                true,
            ),
            (
                "no text at once",
                "a.bin",
                &[&[0, 1, 2, 0xff], &broken[..]].concat(),
                true,
            ),
            ("utf-16", "a.txt", &utf16, true),
            ("a mark", "a.txt", &marked, true),
            ("a page", "a.html", text.as_bytes(), false),
            ("armor", "a.txt", armor.as_bytes(), false),
            ("nul", "a.txt", &[text.as_bytes(), b"\0"].concat(), true),
            ("nul first", "a.csv", &[b"\0", &*euc_kr].concat(), true),
        ] {
            let z = build_zip(&[(name, data)]);
            let lim = Limits::default();
            let run = |stream: bool| {
                let (mut c, dl) = (Collect::default(), Deadline::default());
                let mem = MemBudget::new(1 << 30).lease("");
                let cx = Context {
                    tools: &Tools::new(&Default::default()),
                    lim: &lim,
                    deadline: &dl,
                    mem: &mem,
                };
                let mut x = Extractor::new(&cx, 1 << 30, 1 << 24, &mut c);
                let mut za = zip::ZipArchive::new(Cursor::new(&z[..])).unwrap();
                let mut entry = ZipEntry::new(&mut za, 0);
                let streamed = stream && matches!(x.stream(&mut entry, "a", name), Ok(true));
                if !streamed {
                    let b = x.read(&mut entry).ok().unwrap();
                    x.file("a", name, &b, 1, true);
                }
                let left = x.budget;
                (streamed, left, x.out.problems, c.done)
            };
            let (streamed, left, problems, got) = run(true);
            let (_, whole_left, whole_problems, want) = run(false);
            assert_eq!(streamed, streams, "{what}");
            assert_eq!((left, problems), (whole_left, whole_problems), "{what}");
            // (A reading may come again.)
            let lines = |t: &[(String, String)]| -> std::collections::BTreeSet<String> {
                t.iter()
                    .flat_map(|t| {
                        t.1.lines()
                            .map(|l| format!("{}: {}", t.0, l.replace('\0', "")))
                    })
                    .collect()
            };
            assert!(lines(&got) == lines(&want), "{what}: the texts differ");
            assert_eq!(got.len(), want.len(), "{what}");
        }
    }

    #[test]
    fn corrupt_zip_is_a_problem() {
        let x = extract("a", b"PK\x03\x04garbage", &Limits::default());
        assert_eq!(x.problems.len(), 1);
    }

    #[test]
    fn encrypted_entry_flag_is_reported() {
        let mut z = build_zip(&[("s.txt", b"secret")]);
        // Set the "encrypted" general-purpose flag in the local and central
        // headers (byte 6 of "PK\x03\x04", byte 8 of "PK\x01\x02").
        z[6] |= 1;
        let c = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        z[c + 8] |= 1;
        let x = extract("a", &z, &Limits::default());
        assert_eq!(x.encrypted.len(), 1, "{x:?}");
        assert!(x.texts.is_empty());
    }

    #[test]
    fn office_marker_names_alone_do_not_make_an_office_package() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        let csv = "이름,주민번호\n김,900101-1234567\n".as_bytes();
        for marker in ["mimetype", "[Content_Types].xml", "META-INF/manifest.xml"] {
            let z = build_zip(&[(marker, b"x"), ("명단.csv", csv)]);
            let x = extract("a.zip", &z, &Limits::default());
            assert!(
                x.texts
                    .iter()
                    .any(|(l, t)| l == "a.zip > 명단.csv" && t.contains("900101")),
                "{marker}: {x:?}"
            );
            let rep = s.scan_message(&mail_with("a.zip", "application/zip", &z));
            assert!(
                rep.findings.iter().any(|f| f.detector == "kr_rrn"),
                "{marker}: {rep:?}"
            );
        }
        // A real ODF mimetype does make it a package.
        let odt = build_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            (
                "content.xml",
                "<office:text><text:p>900101-1234567</text:p></office:text>".as_bytes(),
            ),
        ]);
        let x = extract("b.odt", &odt, &Limits::default());
        assert_eq!(x.texts.len(), 1, "{x:?}");
        assert_eq!(x.texts[0].0, "b.odt");
        assert!(x.problems.is_empty(), "{x:?}");
    }

    #[test]
    fn office_non_xml_parts_are_inspected() {
        let inner_xlsx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "xl/sharedStrings.xml",
                b"<sst><si><t>inner 900101-1234567</t></si></sst>",
            ),
        ]);
        let png = [0x89u8, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0];
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "word/document.xml",
                b"<w:document><w:p><w:t>hello</w:t></w:p></w:document>",
            ),
            ("word/media/image1.png", &png),
            ("word/embeddings/명단.csv", "김,900101-1234567\n".as_bytes()),
            ("word/embeddings/Book1.xlsx", &inner_xlsx),
            (
                "word/embeddings/oleObject1.bin",
                &[
                    0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0xff, 0x00, 0x80,
                ],
            ),
            // A fake "image" whose bytes are not a picture.
            ("word/media/image2.png", "900101-1234567".as_bytes()),
        ]);
        let x = extract("a.docx", &docx, &Limits::default());
        let has = |loc: &str| {
            x.texts
                .iter()
                .any(|(l, t)| l == loc && t.contains("900101"))
        };
        assert!(has("a.docx > word/embeddings/명단.csv"), "{x:?}");
        assert!(
            has("a.docx > word/embeddings/Book1.xlsx"),
            "nested office document: {x:?}"
        );
        assert!(has("a.docx > word/media/image2.png"), "{x:?}");
        assert!(x
            .texts
            .iter()
            .any(|(l, t)| l == "a.docx" && t.contains("hello")));
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
        assert!(x.problems[0].contains("oleObject1.bin"), "{:?}", x.problems);
        // Nesting limits still apply to embedded archives.
        let mut z = build_zip(&[("t.txt", b"x")]);
        for i in 0..4 {
            z = build_zip(&[(&format!("l{i}.zip"), &z)]);
        }
        let docx = build_zip(&[("[Content_Types].xml", CT), ("word/embeddings/x.zip", &z)]);
        let x = extract("a.docx", &docx, &Limits::default());
        assert!(x.problems.iter().any(|p| p.contains("중첩 한도")), "{x:?}");
    }

    /// Files that are not read are reported, but not what belongs to a
    /// program, nor media.
    #[test]
    fn unknown_files_in_archives_are_reported() {
        let problems =
            |files: &[(&str, &[u8])]| extract("a", &build_zip(files), &Limits::default()).problems;
        let data = [&[0u8, 1, 0xff, 0xfe, 0x81][..], &[0xff; 40]].concat();
        let exe = [b"MZ\x90\0", &data[..]].concat();
        let db = [b"SQLite format 3\0", &data[..]].concat();
        let photo = b"\0\0\0\x18ftypcrx \0\0\0\x01\xff\xff\xff\xff\0\0\0\0";
        assert_eq!(
            problems(&[("명단.xyz", &data), ("a.txt", b"a"), ("a.CR3", photo)]),
            ["a > 명단.xyz: 텍스트로 해석할 수 없는 파일"]
        );
        // Next to a program, only what holds data for sure.
        let app: [(&str, &[u8]); 3] = [("a.dat", &data), ("a.exe", &exe), ("b", &db)];
        let want = "b: SQLite 데이터베이스 (검사 불가)";
        assert_eq!(problems(&app), [format!("a > {want}")]);
        assert!(problems(&[("a.dat", &data), ("src/a.c", b"int a;")]).is_empty());
        // That is so for the inner one of two archives, and for what is in the
        // archive of a program.
        let (app, other) = (build_zip(&app), build_zip(&[("명단.xyz", &data)]));
        let both: [(&str, &[u8]); 2] = [("app.zip", &app), ("o.zip", &other)];
        assert_eq!(
            problems(&both),
            [
                format!("a > app.zip > {want}"),
                "a > o.zip > 명단.xyz: 텍스트로 해석할 수 없는 파일".into()
            ]
        );
        assert!(problems(&[("o.zip", &other), ("a.c", b"int a;")]).is_empty());
        // Many are counted; a long one is not read whole.
        let names: Vec<String> = (0..9).map(|i| format!("{i}.xyz")).collect();
        let long = data.repeat(STREAM_MIN as usize / 40);
        let mut many: Vec<(&str, &[u8])> = names.iter().map(|n| (&n[..], &data[..])).collect();
        many[4].1 = &long;
        let got = problems(&many);
        assert_eq!(got.len(), 6, "{got:?}");
        assert_eq!(got[4], "a > 4.xyz: 텍스트로 해석할 수 없는 파일");
        assert_eq!(got[5], "a: 그 밖의 텍스트로 해석할 수 없는 파일 4개");
        // A spreadsheet of Numbers is one thing.
        assert_eq!(
            problems(&[("Index/Document.iwa", &data), ("Metadata/a.plist", &data)]),
            ["a: Apple iWork 문서 (Numbers·Pages·Keynote, 검사 불가)"]
        );
    }

    fn mail_with(name: &str, ct: &str, data: &[u8]) -> Vec<u8> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        format!(
            "From: a@corp.test\r\nTo: x@ext.example\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--B\r\nContent-Type: {ct}; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--B--\r\n"
        )
        .into_bytes()
    }

    const CT: &[u8] = br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;

    /// A 20,000-row, 4-column numeric sheet (as LibreOffice / Excel save
    /// it) as xlsx and ods, with `extra` cells in the first row.
    fn numeric_sheets(extra: &[&str]) -> [(&'static str, Vec<u8>); 2] {
        let mut x: u64 = 12345;
        let mut rows: Vec<Vec<String>> = Vec::new();
        for _ in 0..20_000 {
            let mut row = Vec::new();
            for m in [10_000u64, 10_000, 10_000, 100_000] {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                row.push(((x >> 33) % m).to_string());
            }
            rows.push(row);
        }
        rows[0].extend(extra.iter().map(|e| e.to_string()));
        let mut xl = String::from("<worksheet><sheetData>");
        let mut od = String::from("<office:document-content><office:body><table:table>");
        for r in &rows {
            xl.push_str("<row>");
            od.push_str("<table:table-row>");
            for c in r {
                xl.push_str(&format!("<c t=\"inlineStr\"><is><t>{c}</t></is></c>"));
                od.push_str(&format!("<table:table-cell office:value-type=\"float\"><text:p>{c}</text:p></table:table-cell>"));
            }
            xl.push_str("</row>");
            od.push_str("</table:table-row>");
        }
        xl.push_str("</sheetData></worksheet>");
        od.push_str("</table:table></office:body></office:document-content>");
        [
            (
                "t.xlsx",
                build_zip(&[
                    ("[Content_Types].xml", CT),
                    ("xl/worksheets/sheet1.xml", xl.as_bytes()),
                ]),
            ),
            (
                "t.ods",
                build_zip(&[
                    (
                        "mimetype",
                        b"application/vnd.oasis.opendocument.spreadsheet",
                    ),
                    ("content.xml", od.as_bytes()),
                ]),
            ),
        ]
    }

    #[test]
    fn numeric_spreadsheets_are_not_card_numbers() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        // Real card numbers within one cell count; none of the 80,000
        // numeric cells do (before cells were kept apart, the random rows
        // produced hundreds of Luhn-valid "cards").
        let extra = [
            "4111 1111 1111 1111",
            "5500-0000-0000-0004",
            "카드번호 4012888888881881",
            "3782 822463 10005",
        ];
        for (name, z) in numeric_sheets(&extra) {
            let rep = s.scan_message(&mail_with(name, "application/octet-stream", &z));
            assert!(rep.incomplete.is_empty(), "{rep:?}");
            let n: usize = rep
                .findings
                .iter()
                .filter(|f| f.detector == "credit_card")
                .map(|f| f.count)
                .sum();
            assert_eq!(n, extra.len(), "{name}: {rep:?}");
        }
        // The same rows as tab-separated text (free text: tabs are card
        // separators there, but a group joined to a 3+ digit neighbour by
        // the same style is a number table, and tab-joined groups need a
        // card keyword).
        let mut x: u64 = 12345;
        let mut tsv = String::new();
        for r in 0..20_000 {
            let row: Vec<String> = [10_000u64, 10_000, 10_000, 100_000]
                .iter()
                .map(|m| {
                    x = x
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    ((x >> 33) % m).to_string()
                })
                .collect();
            tsv.push_str(&row.join("\t"));
            if r == 0 {
                for e in extra {
                    tsv.push('\t');
                    tsv.push_str(e);
                }
            }
            tsv.push('\n');
        }
        // Also four 4-digit columns per row (one in ten Luhn-valid).
        for r in 0..5_000u64 {
            let v = 4000 + (r * 7919) % 1000;
            tsv.push_str(&format!(
                "{v}\t{}\t{}\t{}\n",
                1000 + r % 9000,
                2000 + r % 7000,
                3000 + r % 6000
            ));
        }
        let rep = s.scan_message(&mail_with(
            "t.tsv",
            "text/tab-separated-values",
            tsv.as_bytes(),
        ));
        let n: usize = rep
            .findings
            .iter()
            .filter(|f| f.detector == "credit_card")
            .map(|f| f.count)
            .sum();
        assert_eq!(n, extra.len(), "tsv: {rep:?}");
    }

    #[test]
    fn office_documents_are_scanned_through_scan_message() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        let rrn = |rep: &crate::dlp::Report| rep.findings.iter().any(|f| f.detector == "kr_rrn");
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            ("word/_rels/document.xml.rels", b"<Relationships/>"),
            (
                "word/document.xml",
                "<w:document><w:body><w:p><w:r><w:t>주민등록번호 900101-</w:t></w:r><w:r><w:t>1234567</w:t></w:r></w:p></w:body></w:document>".as_bytes(),
            ),
        ]);
        let xlsx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "xl/sharedStrings.xml",
                "<sst><si><t>주민번호</t></si><si><t>900101-1234567</t></si></sst>".as_bytes(),
            ),
            (
                "xl/worksheets/sheet1.xml",
                b"<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c t=\"s\"><v>1</v></c></row></sheetData></worksheet>",
            ),
        ]);
        let pptx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "ppt/slides/slide1.xml",
                "<p:sld><a:p><a:r><a:t>주민등록번호: 900101-1234567</a:t></a:r></a:p></p:sld>"
                    .as_bytes(),
            ),
        ]);
        let zipped = build_zip(&[("명단.csv", "이름,주민번호\n김,900101-1234567\n".as_bytes())]);
        for (name, data) in [
            ("a.docx", &docx),
            ("b.xlsx", &xlsx),
            ("c.pptx", &pptx),
            ("d.zip", &zipped),
        ] {
            let rep = s.scan_message(&mail_with(name, "application/octet-stream", data));
            assert!(rrn(&rep), "{name}: {rep:?}");
            assert!(
                rep.uninspectable.is_empty(),
                "{name}: {:?}",
                rep.uninspectable
            );
            assert!(rep
                .findings
                .iter()
                .any(|f| f.location.starts_with(&format!("첨부 {name}"))));
        }
        // scan_attachments: false skips attachments entirely.
        let off = crate::dlp::Scanner::new(crate::dlp::Options {
            scan_attachments: false,
            ..Default::default()
        })
        .unwrap();
        let rep = off.scan_message(&mail_with("a.docx", "application/octet-stream", &docx));
        assert!(!rrn(&rep) && rep.uninspectable.is_empty());
        // An encrypted entry makes the report "encrypted".
        let mut z = build_zip(&[("s.txt", b"secret")]);
        z[6] |= 1;
        let c = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        z[c + 8] |= 1;
        let rep = s.scan_message(&mail_with("e.zip", "application/zip", &z));
        assert!(rep.has_encrypted(), "{rep:?}");
    }

    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            let o = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            w.start_file(*name, o).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn deeply_nested_office_packages_hit_the_nesting_limit() {
        // 1000 docx nested inside each other (stored, ~300 KB): must not
        // recurse without bound (stack overflow aborts the process).
        let mut z = stored_zip(&[("[Content_Types].xml", CT), ("a.txt", b"900101-1234567")]);
        for _ in 0..1000 {
            z = stored_zip(&[("[Content_Types].xml", CT), ("e", &z)]);
        }
        let started = std::time::Instant::now();
        let x = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || extract("a.docx", &z, &Limits::default()))
            .unwrap()
            .join()
            .expect("no stack overflow");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(x.problems.iter().any(|p| p.contains("중첩 한도")), "{x:?}");
        // Office packages and archives mixed count towards one depth.
        let mut z = build_zip(&[("t.txt", b"x")]);
        for i in 0..6 {
            z = if i % 2 == 0 {
                build_zip(&[("[Content_Types].xml", CT), ("word/embeddings/e.zip", &z)])
            } else {
                build_zip(&[(&format!("l{i}.docx"), &z)])
            };
        }
        let x = extract("a.docx", &z, &Limits::default());
        assert!(x.problems.iter().any(|p| p.contains("중첩 한도")), "{x:?}");
    }

    #[test]
    fn ordinary_office_media_is_not_uninspectable() {
        let mut mp4 = vec![0, 0, 0, 0x20];
        mp4.extend_from_slice(b"ftypisom\0\0\x02\0isomiso2avc1mp41");
        mp4.extend_from_slice(&[0xff; 4096]);
        let mut wav = b"RIFF\x24\x08\0\0WAVEfmt ".to_vec();
        wav.extend_from_slice(&[0x11; 512]);
        let mut mp3 = b"ID3\x03\0\0\0\0\0\x0a".to_vec();
        mp3.extend_from_slice(&[0xfb; 512]);
        let mut wmv = vec![0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11, 0xa6, 0xd9];
        wmv.extend_from_slice(&[0x80; 512]);
        let mut wdp = b"II\xbc\x01\x08\0\0\0".to_vec();
        wdp.extend_from_slice(&[0xc3; 512]);
        let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>900101-1234567</text></svg>";
        // Large content-types document (many overrides).
        let mut big_ct = String::from(
            r#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">"#,
        );
        while big_ct.len() < 200 << 10 {
            big_ct.push_str(r#"<Override PartName="/ppt/slides/slideN.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>"#);
        }
        big_ct.push_str("</Types>");
        let pptx = build_zip(&[
            ("[Content_Types].xml", big_ct.as_bytes()),
            (
                "ppt/slides/slide1.xml",
                b"<p:sld><a:p><a:r><a:t>hello</a:t></a:r></a:p></p:sld>",
            ),
            ("ppt/media/media1.mp4", &mp4),
            ("ppt/media/media2.wav", &wav),
            ("ppt/media/media3.mp3", &mp3),
            ("ppt/media/media4.wmv", &wmv),
        ]);
        let x = extract("a.pptx", &pptx, &Limits::default());
        assert!(x.problems.is_empty(), "{:?}", x.problems);
        assert!(
            x.texts
                .iter()
                .any(|(l, t)| l == "a.pptx" && t.contains("hello")),
            "{x:?}"
        );
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            (
                "word/document.xml",
                b"<w:document><w:p><w:t>hi</w:t></w:p></w:document>",
            ),
            ("word/media/hdphoto1.wdp", &wdp),
            ("word/media/image2.svg", svg.as_bytes()),
            (
                "word/vbaProject.bin",
                &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 0xff],
            ),
            // Not media by magic bytes: still inspected.
            ("word/media/media9.mp4", "900101-1234567".as_bytes()),
        ]);
        let x = extract("b.docx", &docx, &Limits::default());
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
        assert!(x.problems[0].contains("vbaProject.bin"), "{:?}", x.problems);
        assert!(
            x.texts
                .iter()
                .any(|(l, t)| l == "b.docx > word/media/image2.svg" && t.contains("900101")),
            "{x:?}"
        );
        assert!(
            x.texts
                .iter()
                .any(|(l, t)| l == "b.docx > word/media/media9.mp4" && t.contains("900101")),
            "{x:?}"
        );
        let mut svm = b"VCLMTF\x01\0\x31\0\0\0".to_vec();
        svm.extend_from_slice(&[0x90; 512]);
        let png = [0x89u8, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', 0, 0];
        let odt = build_zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            (
                "content.xml",
                b"<office:text><text:p>hi</text:p></office:text>",
            ),
            ("ObjectReplacements/Object 1", &svm),
            ("Thumbnails/thumbnail.png", &png),
            ("Object 1/content.xml", b"<math/>"),
        ]);
        let x = extract("c.odt", &odt, &Limits::default());
        assert!(x.problems.is_empty(), "{:?}", x.problems);
        let hwpx = build_zip(&[
            ("mimetype", b"application/hwp+zip"),
            (
                "Contents/section0.xml",
                b"<hs:sec><hp:p><hp:t>hi</hp:t></hp:p></hs:sec>",
            ),
            (
                "BinData/image1.bmp",
                &[
                    b'B', b'M', 0x46, 0, 0, 0, 0, 0, 0, 0, 0x36, 0, 0, 0, 0x28, 0,
                ],
            ),
            ("Preview/PrvImage.png", &png),
            ("Preview/PrvText.txt", b"hi"),
        ]);
        let x = extract("d.hwpx", &hwpx, &Limits::default());
        assert!(x.problems.is_empty(), "{:?}", x.problems);
        // Audio/video magic outside the media folders is still inspected.
        let docx = build_zip(&[("[Content_Types].xml", CT), ("word/embeddings/x.bin", &mp4)]);
        let x = extract("e.docx", &docx, &Limits::default());
        assert_eq!(x.problems.len(), 1, "{:?}", x.problems);
    }

    #[test]
    fn package_internal_parts_are_not_uninspectable() {
        assert!(is_package_internal(
            "xl/printersettings/printersettings1.bin"
        ));
        assert!(is_package_internal("word/fonts/font1.odttf"));
        assert!(is_package_internal("layout-cache"));
        assert!(!is_package_internal("xl/vbaproject.bin"));
        assert!(!is_package_internal("word/embeddings/oleobject1.bin"));
        assert!(!is_package_internal("fonts/secret.csv"));
    }

    /// Deterministic word salad of about `n` bytes (compresses ~3-4x).
    fn filler(n: usize, seed: u64) -> String {
        const W: [&str; 13] = [
            "alpha", "beta", "gamma", "delta", "sales", "region", "total", "north", "south",
            "revenue", "cost", "seoul", "busan",
        ];
        let mut x = seed | 1;
        let mut s = String::with_capacity(n + 16);
        while s.len() < n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            s.push_str(W[(x % 13) as usize]);
            s.push(' ');
        }
        s
    }

    /// An xlsx sheet of `rows` rows of words and numbers (inflates ~7-10x).
    fn xlsx_sheet(rows: usize, seed: u64, tail: &str) -> Vec<u8> {
        let salad = filler(4096, seed);
        let words: Vec<&str> = salad.split_whitespace().collect();
        let mut x = seed | 1;
        let mut xml = String::from("<worksheet><sheetData>");
        for r in 0..rows {
            xml.push_str(&format!("<row r=\"{}\">", r + 1));
            for c in 0..10u8 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let col = (b'A' + c) as char;
                if c % 2 == 1 {
                    xml.push_str(&format!("<c r=\"{col}{}\"><v>{}</v></c>", r + 1, x % 1000));
                } else {
                    let w = words[(x % words.len() as u64) as usize];
                    xml.push_str(&format!(
                        "<c r=\"{col}{}\" t=\"inlineStr\"><is><t>{w}</t></is></c>",
                        r + 1
                    ));
                }
            }
            xml.push_str("</row>");
        }
        xml.push_str(&format!(
            "<row><c t=\"inlineStr\"><is><t>{tail}</t></is></c></row>"
        ));
        xml.push_str("</sheetData></worksheet>");
        build_zip(&[
            ("[Content_Types].xml", CT),
            ("xl/worksheets/sheet1.xml", xml.as_bytes()),
        ])
    }

    fn mail_with_all(atts: &[(&str, &[u8])]) -> Vec<u8> {
        use base64::Engine;
        let mut m = String::from(
            "From: a@corp.test\r\nTo: x@ext.example\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n",
        );
        for (name, data) in atts {
            let b64 = base64::engine::general_purpose::STANDARD.encode(data);
            m.push_str(&format!(
                "--B\r\nContent-Type: application/octet-stream; name=\"{name}\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n"
            ));
        }
        m.push_str("--B--\r\n");
        m.into_bytes()
    }

    fn has_rrn(rep: &crate::dlp::Report) -> bool {
        rep.findings.iter().any(|f| f.detector == "kr_rrn")
    }

    #[test]
    fn text_past_the_old_per_file_cap_is_scanned() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        let fill = filler(11 << 20, 7);
        let pii = "고객 주민번호 900101-1234567";
        let doc = format!("<w:document><w:p><w:t>{fill}</w:t></w:p></w:document>");
        let ftr = format!("<w:ftr><w:p><w:t>{pii}</w:t></w:p></w:ftr>");
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            ("word/document.xml", doc.as_bytes()),
            ("word/footer1.xml", ftr.as_bytes()),
        ]);
        let notes = format!("{fill}\n{pii}\n");
        let zipped = build_zip(&[("notes.txt", notes.as_bytes())]);
        for (name, data) in [("f.docx", &docx), ("f.zip", &zipped)] {
            let rep = s.scan_message(&mail_with(name, "application/octet-stream", data));
            assert!(has_rrn(&rep), "{name}: {rep:?}");
            assert!(rep.uninspectable.is_empty(), "{name}: {rep:?}");
            assert!(rep.incomplete.is_empty(), "{name}: {rep:?}");
        }
    }

    #[test]
    fn inflate_budget_scales_with_the_message_and_bombs_are_incomplete() {
        // Ordinary spreadsheets (~7-10x) inflating past the floor budget in
        // all: scanned whole, not uninspectable.
        let s = crate::dlp::Scanner::new(crate::dlp::Options {
            limits: Limits {
                max_inflate: 1 << 20,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        let books: Vec<Vec<u8>> = (0..4)
            .map(|i| {
                let tail = if i == 3 {
                    "주민번호 900101-1234567"
                } else {
                    "end"
                };
                xlsx_sheet(3000, i + 11, tail)
            })
            .collect();
        let inflated: u64 = books
            .iter()
            .map(|b| {
                let mut za = zip::ZipArchive::new(Cursor::new(&b[..])).unwrap();
                (0..za.len())
                    .map(|i| za.by_index(i).unwrap().size())
                    .sum::<u64>()
            })
            .sum();
        let compressed: u64 = books.iter().map(|b| b.len() as u64).sum();
        assert!(inflated > 2 << 20, "{inflated}");
        assert!(
            (5..=15).contains(&(inflated / compressed)),
            "{inflated}/{compressed}"
        );
        let names = ["1.xlsx", "2.xlsx", "3.xlsx", "4.xlsx"];
        let atts: Vec<(&str, &[u8])> = names
            .iter()
            .zip(&books)
            .map(|(n, b)| (*n, &b[..]))
            .collect();
        let rep = s.scan_message(&mail_with_all(&atts));
        assert!(has_rrn(&rep), "{rep:?}");
        assert!(
            rep.uninspectable.is_empty() && rep.incomplete.is_empty(),
            "{rep:?}"
        );

        // A true bomb: many entries of zeros use up what an attachment may
        // inflate to. Incomplete, called a bomb, and later attachments are
        // still scanned.
        let zeros = vec![0u8; 1 << 20];
        let names: Vec<String> = (0..20).map(|i| format!("{i}.bin")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &zeros[..])).collect();
        let bomb = build_zip(&entries);
        let after = build_zip(&[("n.txt", "주민번호 900101-1234567".as_bytes())]);
        let s = crate::dlp::Scanner::new(crate::dlp::Options {
            limits: Limits {
                max_inflate: 8 << 20,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        let rep = s.scan_message(&mail_with_all(&[("b.zip", &bomb), ("c.zip", &after)]));
        assert!(
            rep.incomplete
                .iter()
                .any(|p| p.contains("b.zip") && p.contains("압축폭탄")),
            "{rep:?}"
        );
        assert!(has_rrn(&rep), "{rep:?}");
        // Ordinary documents past the budget are incomplete but not called a
        // bomb.
        let s = crate::dlp::Scanner::new(crate::dlp::Options {
            limits: Limits {
                max_inflate: 1 << 20,
                inflate_per_byte: 2,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        let rep = s.scan_message(&mail_with_all(&atts));
        assert!(!rep.incomplete.is_empty(), "{rep:?}");
        assert!(
            rep.incomplete.iter().all(|p| !p.contains("압축폭탄")),
            "{rep:?}"
        );
    }

    #[test]
    fn only_real_media_in_media_folders_is_skipped() {
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        let mut utf16 = vec![0xff, 0xfe];
        for u in "주민등록번호 900101-1234567".encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        let bm = "BM 주민등록번호 900101-1234567 padding padding".as_bytes();
        let ico_like = [
            &[0u8, 0, 1, 0, 1, 0][..],
            "주민등록번호 900101-1234567 xx".as_bytes(),
        ]
        .concat();
        for (name, data) in [
            ("word/media/x.txt", &utf16[..]),
            ("word/media/image1.bmp", bm),
            ("word/media/image2.ico", &ico_like),
        ] {
            let docx = build_zip(&[("[Content_Types].xml", CT), (name, data)]);
            let rep = s.scan_message(&mail_with("a.docx", "application/octet-stream", &docx));
            assert!(has_rrn(&rep), "{name}: {rep:?}");
        }
        // Real pictures / audio are still skipped in media folders, but not
        // elsewhere.
        let mut bmp = b"BM".to_vec();
        bmp.extend_from_slice(&70u32.to_le_bytes());
        bmp.extend_from_slice(&[0, 0, 0, 0]);
        bmp.extend_from_slice(&54u32.to_le_bytes());
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.resize(70, 0x80);
        assert!(is_bmp(&bmp));
        let mut mp3 = vec![0xff, 0xfb, 0x90, 0x64];
        mp3.extend_from_slice(&[0x80; 512]);
        assert!(is_media(&mp3) && !is_media(&utf16));
        let docx = build_zip(&[
            ("[Content_Types].xml", CT),
            ("word/media/image1.bmp", &bmp),
            ("word/media/a.mp3", &mp3),
        ]);
        let x = extract("a.docx", &docx, &Limits::default());
        assert!(x.problems.is_empty(), "{x:?}");
        let docx = build_zip(&[("[Content_Types].xml", CT), ("word/other/image1.bmp", &bmp)]);
        let x = extract("a.docx", &docx, &Limits::default());
        assert_eq!(x.problems.len(), 1, "{x:?}");
    }

    /// `levels` .eml files attached to each other (8bit, so every level is
    /// about `size` bytes), the innermost carrying `pii` after the filler.
    fn nested_eml(levels: usize, size: usize, pii: &str) -> Vec<u8> {
        let mut m = format!(
            "From: a@corp.test\r\nSubject: inner\r\nContent-Type: text/plain\r\n\r\n{}\r\n{pii}\r\n",
            filler(size, 3)
        )
        .into_bytes();
        for k in 1..levels {
            let mut w = format!(
                "From: a@corp.test\r\nSubject: fwd {k}\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"L{k}\"\r\n\r\n--L{k}\r\nContent-Type: text/plain\r\n\r\nfwd\r\n\
--L{k}\r\nContent-Type: application/octet-stream; name=\"fwd{k}.eml\"\r\n\
Content-Disposition: attachment; filename=\"fwd{k}.eml\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
            )
            .into_bytes();
            w.extend_from_slice(&m);
            w.extend_from_slice(format!("\r\n--L{k}--\r\n").as_bytes());
            m = w;
        }
        m
    }

    #[test]
    fn nested_eml_in_zip_is_parsed_once_per_level() {
        // Every level used to be re-parsed by each enclosing level (once by
        // mimeproc's own expansion, again through file() → message()):
        // ~2^depth work, 16 MiB at depth 5 ran past the scan deadline.
        let size = if cfg!(debug_assertions) {
            2 << 20
        } else {
            16 << 20
        };
        let pii = "고객 주민번호 900101-1234567";
        let eml = nested_eml(5, size, pii);
        let z = build_zip(&[("mail/fwd.eml", &eml)]);
        let s = crate::dlp::Scanner::new(crate::dlp::Options::default()).unwrap();
        // The bound is relative to one level scanned just before, so a busy
        // machine slows both: read once per level, five levels cost
        // about as much as one; doubling per level costs over 10 times it.
        let one = build_zip(&[("mail/fwd.eml", &nested_eml(1, size, pii))]);
        let t = std::time::Instant::now();
        s.scan_message(&mail_with("a.zip", "application/zip", &one));
        let max = t.elapsed() * 4;
        let t = std::time::Instant::now();
        let rep = s.scan_message(&mail_with("a.zip", "application/zip", &z));
        let took = t.elapsed();
        assert!(has_rrn(&rep), "{:?}", rep.findings);
        assert!(rep.incomplete.is_empty(), "{:?}", rep.incomplete);
        assert!(rep.uninspectable.is_empty(), "{:?}", rep.uninspectable);
        assert!(took < max, "{took:?}, limit {max:?}");
        // The same messages attached directly (mimeproc's own expansion).
        let t = std::time::Instant::now();
        let rep = s.scan_message(&mail_with("fwd.eml", "message/rfc822", &eml));
        let took_direct = t.elapsed();
        assert!(has_rrn(&rep), "{:?}", rep.findings);
        assert!(rep.incomplete.is_empty(), "{:?}", rep.incomplete);
        assert!(took_direct < max, "{took_direct:?}");
        eprintln!("nested eml {size} B x5: zip {took:?}, direct {took_direct:?}");
        // Each level's text is read once (raw), plus once decoded.
        let x = extract("a.zip", &z, &Limits::default());
        assert!(x.incomplete.is_empty(), "{x:?}");
        let hits = x
            .texts
            .iter()
            .filter(|(_, t)| t.contains("900101-1234567"))
            .count();
        assert!(hits <= 2 * 5, "{hits} readings");
    }
}
