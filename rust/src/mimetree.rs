//! Structural MIME rewriting: the message is parsed into a tree of raw-byte
//! parts so that every part the gateway does not touch is re-serialized
//! byte-for-byte, attachments are removed in place (multipart/signed wrappers
//! are unwrapped when their content changes), and the download banner is
//! appended to the first text/plain and text/html bodies (quoted-printable,
//! UTF-8), or added as a new multipart/alternative part when neither exists.
//!
//! This is the gateway's single MIME parser: quarantine *and* the DLP scanner
//! ([`crate::mimeproc::parse`]) both walk this tree, so what is inspected is
//! exactly the structure recipients are given.
//!
//! Hostile input is bounded: at most [`MAX_PARTS`] entities per message and
//! [`MAX_FIELDS`] header fields per entity are parsed, nesting stops at
//! [`MAX_DEPTH`], and entities with conflicting duplicate Content-* headers
//! are opaque ([`Opaque`]); every opaque entity is extracted whole and
//! reported as uninspectable. A missing Content-Type means text/plain
//! (message/rfc822 inside multipart/digest), RFC 2045 §5.2.
//!
//! Round-trip guarantee: for CRLF input, `parse(x).to_bytes() == x` — header
//! lines without a colon, delimiter transport padding, the preamble's line
//! break, a missing close delimiter and a missing header/body separator are all
//! preserved.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use crate::paramread::{self, Limits};

/// Maximum multipart nesting the tree descends into. A multipart nested deeper
/// stays an opaque leaf ([`Part::is_truncated`]) and is treated as an
/// uninspectable attachment.
pub const MAX_DEPTH: usize = 32;

/// Maximum number of MIME entities parsed per message (across the whole
/// tree). Once exhausted, the rest of a multipart body is kept as one opaque,
/// uninspectable entity (extracted whole), so a body of millions of
/// delimiter lines cannot exhaust memory.
pub const MAX_PARTS: usize = 2000;

/// Maximum header fields parsed per entity. Further header lines are kept
/// verbatim (and never matched by a lookup); when they include a Content-*
/// field the entity is opaque, since recipients may honour it.
pub const MAX_FIELDS: usize = 1000;

/// Most parameters accepted in one Content-* field (more is ambiguous).
const MAX_PARAMS: usize = 64;

/// Longest raw filename value decoded (its tail: the base name/extension).
const MAX_RAW_NAME: usize = 8 * 1024;

/// Why an entity could not be parsed into an inspectable structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opaque {
    /// A multipart nested deeper than [`MAX_DEPTH`].
    Depth,
    /// The per-message entity budget ([`MAX_PARTS`]) was exhausted.
    Parts,
    /// A NUL in the header block, or conflicting duplicate Content-Type /
    /// Content-Disposition /
    /// Content-Transfer-Encoding fields or duplicate parameters: different
    /// clients would interpret the entity differently.
    Ambiguous,
    /// A Content-* field beyond the [`MAX_FIELDS`] header limit.
    Headers,
}

#[derive(Clone, Debug)]
struct Field {
    /// Lowercase field name ("" for a header line without a colon, which is
    /// kept verbatim but never matches a lookup).
    name: String,
    /// Full raw field bytes including folding and the trailing CRLF (the last
    /// field of a header block without a separator may lack the CRLF).
    raw: Vec<u8>,
}

impl Field {
    fn value(&self) -> String {
        let c = self
            .raw
            .iter()
            .position(|&b| b == b':')
            .map(|i| i + 1)
            .unwrap_or(self.raw.len());
        let v: Vec<u8> = self.raw[c..]
            .iter()
            .copied()
            .filter(|&b| !matches!(b, b'\r' | b'\n' | 0))
            .collect();
        if self.name.starts_with("content-") && !v.is_ascii() {
            let v = escape_extended(&v);
            return crate::mimeproc::header_text(&v).trim().to_string();
        }
        crate::mimeproc::header_text(&v).trim().to_string()
    }
}

/// `v` with the 8-bit bytes in RFC 2231 extended values ("name*=...") percent-
/// encoded, as they should have been: they are in the charset named there.
fn escape_extended(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut extended = false;
    for (i, &b) in v.iter().enumerate() {
        match b {
            b'=' if i > 0 && v[i - 1] == b'*' => extended = true,
            b';' => extended = false,
            0x80.. if extended => {
                out.extend_from_slice(format!("%{b:02X}").as_bytes());
                continue;
            }
            _ => {}
        }
        out.push(b);
    }
    out
}

/// One MIME entity.
#[derive(Clone, Debug)]
pub struct Part {
    fields: Vec<Field>,
    /// The header block was terminated by an empty line.
    has_sep: bool,
    body: Vec<u8>,
    /// Bytes before the first delimiter; `Some(p)` means `p` + CRLF precede it,
    /// `None` that the delimiter starts the body.
    preamble: Option<Vec<u8>>,
    children: Vec<Part>,
    /// Bytes after the closing delimiter line's "--" (starts with its CRLF).
    epilogue: Vec<u8>,
    boundary: Option<String>,
    /// The multipart had no close delimiter (the last child runs to the end).
    open_ended: bool,
    /// Bytes after "--boundary" on the delimiter line that opened this part,
    /// through its line break (`None` for parts the gateway created: CRLF).
    delim_tail: Option<Vec<u8>>,
    /// This (empty) child was followed directly by the next delimiter line,
    /// with no CRLF of its own.
    no_tail_crlf: bool,
    /// Why the entity is opaque (not parsed / not trustworthy), if it is.
    opaque: Option<Opaque>,
    /// Raw bytes only (no header parse): `body` is written verbatim.
    verbatim: bool,
    /// A child of multipart/digest (default type message/rfc822).
    digest_child: bool,
    /// What was read from the headers (and body), see [`Cache`].
    cache: Cache,
    /// What is left of the allowances of the message this was parsed in (None
    /// for parts the gateway created).
    limits: Option<Arc<Limits>>,
}

/// What was read from the header fields of a [`Part`] once, however many checks
/// ask for it. Reset whenever a field, or the body, changes
/// ([`Part::touch`]).
#[derive(Clone, Debug, Default)]
struct Cache {
    media: OnceCell<(String, BTreeMap<String, String>)>,
    filename: OnceCell<String>,
    names: OnceCell<Vec<String>>,
    safe_names: OnceCell<Vec<String>>,
    /// [`paramread::name_readings`] of the Content-Disposition and the
    /// Content-Type.
    readings: [OnceCell<Option<paramread::NameReadings>>; 2],
    name_parts: OnceCell<Option<Vec<String>>>,
    hides_parts: OnceCell<bool>,
    headerless: OnceCell<Headerless>,
}

/// See [`Part::headerless_reading`].
#[derive(Clone, Debug)]
enum Headerless {
    None,
    /// Over the allowance of the message.
    Unread,
    Read(Box<Part>),
}

/// The fields that name a file.
const NAME_FIELDS: [&str; 2] = ["content-disposition", "content-type"];

/// Names without empty and repeated ones, in order.
#[derive(Default)]
struct Distinct {
    names: Vec<String>,
    seen: std::collections::HashSet<String>,
}

impl Distinct {
    fn add(&mut self, n: String) {
        if !n.is_empty() && !self.seen.contains(&n) {
            self.seen.insert(n.clone());
            self.names.push(n);
        }
    }
}

impl Default for Part {
    fn default() -> Self {
        Part {
            fields: Vec::new(),
            has_sep: true,
            body: Vec::new(),
            preamble: None,
            children: Vec::new(),
            epilogue: Vec::new(),
            boundary: None,
            open_ended: false,
            delim_tail: None,
            no_tail_crlf: false,
            opaque: None,
            verbatim: false,
            digest_child: false,
            cache: Cache::default(),
            limits: None,
        }
    }
}

/// Normalizes bare LF and bare CR line breaks to CRLF (what [`parse`] does
/// before parsing).
pub fn crlf(msg: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if crate::dkim::is_strict_crlf(msg) {
        return std::borrow::Cow::Borrowed(msg);
    }
    let mut out = Vec::with_capacity(msg.len() + msg.len() / 40);
    let n = msg.len();
    for i in 0..n {
        let b = msg[i];
        if (b == b'\n' && (i == 0 || msg[i - 1] != b'\r'))
            || (b == b'\r' && (i + 1 >= n || msg[i + 1] != b'\n'))
        {
            out.extend_from_slice(b"\r\n");
        } else {
            out.push(b);
        }
    }
    std::borrow::Cow::Owned(out)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w == n)
}

/// Parses a raw message (bare LFs / CRs are normalized to CRLF).
pub fn parse(raw: &[u8]) -> Part {
    parse_within(raw, &Arc::new(Limits::new(raw.len())))
}

/// [`parse`] with the allowances of the message `raw` was found in.
fn parse_within(raw: &[u8], limits: &Arc<Limits>) -> Part {
    let mut budget = MAX_PARTS;
    parse_part(&crlf(raw), 0, false, &mut budget, limits)
}

/// One top-level header field found by [`scan_header_fields`].
pub(crate) struct HeaderField {
    /// Lowercased, trimmed name (empty for a line without a colon).
    pub(crate) name: String,
    /// Unfolded value (line breaks removed), lossily decoded and trimmed.
    pub(crate) value: String,
}

/// Most header-block bytes [`scan_header_fields`] reads.
pub(crate) const MAX_HEADER_BYTES: usize = 1 << 20;

/// Result of [`scan_header_fields`].
pub(crate) struct HeaderScan {
    /// The fields read, in order.
    pub(crate) fields: Vec<HeaderField>,
    /// The scan stopped early: the header block has more than
    /// [`MAX_FIELDS`] fields or more than [`MAX_HEADER_BYTES`] bytes, so
    /// later fields (possibly a second From) were not read. Callers that
    /// need every field must fail closed.
    pub(crate) truncated: bool,
}

/// The end of the line starting at `i` before its line break (`j`) and
/// after it (CRLF, bare LF or bare CR, as the MIME parser splits lines).
fn line_end(raw: &[u8], i: usize) -> (usize, usize) {
    let n = raw.len();
    let j = raw[i..]
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .map_or(n, |p| i + p);
    let end = if j >= n {
        n
    } else if raw[j] == b'\r' && raw.get(j + 1) == Some(&b'\n') {
        j + 2
    } else {
        j + 1
    };
    (j, end)
}

/// Byte ranges of the top-level header fields of `raw` (through the first
/// empty line), each including its continuation lines (SP/HT) and line
/// breaks. Allocation-free and linear in the header block.
pub(crate) struct FieldSpans<'a> {
    raw: &'a [u8],
    pos: usize,
    /// The empty separator line was reached.
    pub(crate) terminated: bool,
}

impl<'a> FieldSpans<'a> {
    pub(crate) fn new(raw: &'a [u8]) -> Self {
        FieldSpans {
            raw,
            pos: 0,
            terminated: false,
        }
    }
}

impl Iterator for FieldSpans<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<(usize, usize)> {
        let raw = self.raw;
        if self.terminated || self.pos >= raw.len() {
            return None;
        }
        let start = self.pos;
        let (j, end) = line_end(raw, start);
        if j == start {
            self.terminated = true; // the empty separator line
            return None;
        }
        self.pos = end;
        while self.pos < raw.len() && matches!(raw[self.pos], b' ' | b'\t') {
            self.pos = line_end(raw, self.pos).1;
        }
        Some((start, self.pos))
    }
}

/// Reads the name and value of a field span, reusing its buffers (no
/// allocation per field once they are large enough).
#[derive(Default)]
pub(crate) struct FieldReader {
    unfolded: Vec<u8>,
    text: String,
}

impl FieldReader {
    /// The lowercased, trimmed name (empty for a field without a colon) and
    /// the unfolded, lossily decoded, trimmed value of `raw[span]`. The
    /// line breaks are removed before the name is read, so the colon may
    /// sit on a continuation line ("Name\r\n : value", which
    /// unfold-then-parse readers accept).
    pub(crate) fn read(&mut self, raw: &[u8], span: (usize, usize)) -> (&str, &str) {
        self.unfolded.clear();
        let mut i = span.0;
        while i < span.1 {
            let (j, end) = line_end(raw, i);
            // Some mail software (Dovecot) drops a NUL in a header:
            // "From\0:" is a From field to it.
            let line = &raw[i..j.min(span.1)];
            self.unfolded.extend(line.iter().filter(|&&b| b != 0));
            i = end;
        }
        self.text.clear();
        self.text.push_str(&String::from_utf8_lossy(&self.unfolded));
        match self.text.find(':') {
            Some(c) => {
                self.text[..c].make_ascii_lowercase();
                let (name, value) = self.text.split_at(c);
                (name.trim(), value[1..].trim())
            }
            None => ("", ""),
        }
    }

    /// The value of the field read last as text, raw 8-bit bytes decoded
    /// ([`crate::mimeproc::header_text`]).
    pub(crate) fn value_text(&self) -> String {
        let colon = self.unfolded.iter().position(|&b| b == b':');
        let v = &self.unfolded[colon.map_or(self.unfolded.len(), |c| c + 1)..];
        crate::mimeproc::header_text(v).trim().to_string()
    }
}

/// The top-level header fields of `raw` (through the first empty line), in
/// order, read with [`FieldSpans`] / [`FieldReader`]. A line without a colon
/// counts as a field with an empty name (as in the MIME tree). The scan
/// stops (`truncated`) at field [`MAX_FIELDS`] + 1 or once the fields
/// extend past [`MAX_HEADER_BYTES`], so its memory and time are bounded
/// whatever the input. Security-relevant header lookups go through this
/// instead of the MIME tree and fail closed when it is truncated, so a field
/// cannot hide behind thousands of others.
pub(crate) fn scan_header_fields(raw: &[u8]) -> HeaderScan {
    let mut reader = FieldReader::default();
    let mut fields = Vec::new();
    let mut truncated = false;
    for span in FieldSpans::new(raw) {
        if fields.len() >= MAX_FIELDS || span.1 > MAX_HEADER_BYTES {
            truncated = true;
            break;
        }
        let (name, value) = reader.read(raw, span);
        fields.push(HeaderField {
            name: name.to_string(),
            value: value.to_string(),
        });
    }
    HeaderScan { fields, truncated }
}

/// An opaque entity holding `raw` verbatim.
fn verbatim_part(raw: &[u8], why: Opaque) -> Part {
    Part {
        body: raw.to_vec(),
        has_sep: false,
        opaque: Some(why),
        verbatim: true,
        ..Default::default()
    }
}

fn parse_part(
    raw: &[u8],
    depth: usize,
    digest_child: bool,
    budget: &mut usize,
    limits: &Arc<Limits>,
) -> Part {
    if *budget == 0 {
        return verbatim_part(raw, Opaque::Parts);
    }
    *budget -= 1;
    let (head, body, has_sep): (&[u8], &[u8], bool) = if raw.starts_with(b"\r\n") {
        (&[], &raw[2..], true)
    } else {
        match find(raw, b"\r\n\r\n") {
            Some(i) => (&raw[..i + 2], &raw[i + 4..], true),
            None => (raw, &[], false),
        }
    };
    let mut fields: Vec<Field> = Vec::new();
    let mut opaque = None;
    let mut start = 0;
    while start < head.len() {
        let end = find(&head[start..], b"\r\n")
            .map(|i| start + i + 2)
            .unwrap_or(head.len());
        let line = &head[start..end];
        if (line[0] == b' ' || line[0] == b'\t') && !fields.is_empty() {
            fields.last_mut().unwrap().raw.extend_from_slice(line);
        } else if fields.len() >= MAX_FIELDS {
            // Keep the rest verbatim; hidden Content-* fields make it opaque.
            let rest = &head[start..];
            let content = rest
                .split(|&b| b == b'\n')
                .any(|l| l.len() >= 8 && l[..8].eq_ignore_ascii_case(b"content-"));
            if content {
                opaque = Some(Opaque::Headers);
            }
            fields.push(Field {
                name: if content {
                    "content-x-overflow".into()
                } else {
                    String::new()
                },
                raw: rest.to_vec(),
            });
            break;
        } else {
            let name = match line.iter().position(|&b| b == b':') {
                Some(c) => String::from_utf8_lossy(&line[..c])
                    .replace('\0', "")
                    .trim()
                    .to_ascii_lowercase(),
                None => String::new(),
            };
            fields.push(Field {
                name,
                raw: line.to_vec(),
            });
        }
        start = end;
    }
    let mut p = Part {
        fields,
        has_sep,
        digest_child,
        opaque,
        limits: Some(limits.clone()),
        ..Default::default()
    };
    // A NUL in the header: software that drops it reads other fields than
    // software that does not. So does software that unfolds a field before it
    // looks for the colon ("Content-Type\r\n : x").
    let folded_name = |f: &Field| {
        f.name.is_empty()
            && f.raw.contains(&b':')
            && f.raw.len() >= 8
            && f.raw[..8].eq_ignore_ascii_case(b"content-")
    };
    if p.opaque.is_none()
        && (head.contains(&0) || p.fields.iter().any(folded_name) || p.ambiguous_content_headers())
    {
        p.opaque = Some(Opaque::Ambiguous);
    }
    if p.opaque.is_some() {
        p.body = body.to_vec();
        return p;
    }
    if p.mt().starts_with("multipart/") {
        let digest = p.mt() == "multipart/digest";
        let boundary = p.media().1.get("boundary").filter(|b| !b.is_empty());
        if let Some(b) = &boundary.cloned() {
            if depth >= MAX_DEPTH {
                p.opaque = Some(Opaque::Depth);
            } else if let Some(sp) = split_multipart(body, b, *budget) {
                p.preamble = sp.preamble.map(|(s, e)| body[s..e].to_vec());
                match sp.epilogue {
                    Some(s) => p.epilogue = body[s..].to_vec(),
                    None => p.open_ended = true,
                }
                p.children = sp
                    .kids
                    .iter()
                    .map(|k| {
                        let piece = &body[k.start..k.end];
                        let mut c = if k.rest {
                            verbatim_part(piece, Opaque::Parts)
                        } else {
                            parse_part(piece, depth + 1, digest, budget, limits)
                        };
                        c.delim_tail = Some(body[k.tail.0..k.tail.1].to_vec());
                        c.no_tail_crlf = k.no_crlf;
                        c
                    })
                    .collect();
                p.boundary = Some(b.clone());
                return p;
            }
        }
    }
    p.body = body.to_vec();
    p
}

/// One child entity of a multipart body, as byte ranges into that body.
struct Kid {
    start: usize,
    end: usize,
    /// Range of the opening delimiter line after "--boundary" (padding + CRLF).
    tail: (usize, usize),
    no_crlf: bool,
    /// The entity budget ran out: this "child" is the whole remainder of the
    /// body (further delimiters included), kept verbatim.
    rest: bool,
}

struct Split {
    preamble: Option<(usize, usize)>,
    kids: Vec<Kid>,
    /// Start of the bytes after the close delimiter's "--"; None when missing.
    epilogue: Option<usize>,
}

/// Splits a multipart body into preamble, children and epilogue (as ranges, so
/// nested bodies are not copied at every level). None when the opening
/// delimiter is missing. Delimiters must match exactly (RFC 2046 §5.1.1):
/// "--boundary", optionally "--", then only transport padding. At most
/// `max_kids` children are split off; the remainder becomes one `rest` kid.
fn split_multipart(body: &[u8], boundary: &str, max_kids: usize) -> Option<Split> {
    let delim = format!("--{boundary}");
    let d = delim.as_bytes();
    let mut kids: Vec<Kid> = Vec::new();
    let mut preamble: Option<(usize, usize)> = None;
    let mut cur: Option<(usize, (usize, usize))> = None;
    let mut seen_first = false;
    let mut pos = 0;
    while pos <= body.len() {
        let end = find(&body[pos..], b"\r\n")
            .map(|i| pos + i)
            .unwrap_or(body.len());
        let line_end = if end < body.len() { end + 2 } else { end };
        let line = &body[pos..end];
        let is_delim = line.starts_with(d) && {
            let rest = &line[d.len()..];
            let rest = rest.strip_prefix(b"--").unwrap_or(rest);
            rest.iter().all(|&b| b == b' ' || b == b'\t')
        };
        if is_delim {
            match cur.take() {
                Some((s, tail)) => {
                    // Content ends before the CRLF that precedes this delimiter.
                    let (e, no_crlf) = if pos >= s + 2 {
                        (pos - 2, false)
                    } else {
                        (s, true)
                    };
                    kids.push(Kid {
                        start: s,
                        end: e,
                        tail,
                        no_crlf,
                        rest: false,
                    });
                }
                None if !seen_first => {
                    preamble = if pos == 0 { None } else { Some((0, pos - 2)) };
                }
                None => {}
            }
            seen_first = true;
            if line[d.len()..].starts_with(b"--") {
                return Some(Split {
                    preamble,
                    kids,
                    epilogue: Some(pos + d.len() + 2),
                });
            }
            if kids.len() >= max_kids {
                // Budget exhausted: everything after this delimiter line is
                // one opaque remainder (written back verbatim).
                kids.push(Kid {
                    start: line_end,
                    end: body.len(),
                    tail: (pos + d.len(), line_end),
                    no_crlf: false,
                    rest: true,
                });
                return Some(Split {
                    preamble,
                    kids,
                    epilogue: None,
                });
            }
            cur = Some((line_end, (pos + d.len(), line_end)));
        }
        if end >= body.len() {
            break;
        }
        pos = end + 2;
    }
    // Missing close delimiter: the last child runs to the end of the body.
    let (s, tail) = cur?;
    kids.push(Kid {
        start: s,
        end: body.len(),
        tail,
        no_crlf: false,
        rest: false,
    });
    Some(Split {
        preamble,
        kids,
        epilogue: None,
    })
}

/// Where [`Part::write`] writes to: the bytes, and where they are in the
/// tree.
trait Sink {
    fn put(&mut self, b: &[u8]);
    /// The body of a multipart, split at this boundary, starts / ends.
    fn open(&mut self, _multipart: &Part, _boundary: &str) {}
    fn close(&mut self) {}
    /// A delimiter line of the innermost open multipart follows.
    fn delimiter(&mut self) {}
}

impl Sink for Vec<u8> {
    fn put(&mut self, b: &[u8]) {
        self.extend_from_slice(b);
    }
}

/// A [`Sink`] that finds the multiparts whose boundary collides: software
/// that reads the boundary or compares delimiter lines differently could see
/// a part there the gateway never inspected. The rule covers every reading of
/// the boundary parameter ([`crate::paramread::delimiters`]), so it does not
/// depend on what one client does. A multipart collides when
///
/// - a line in it starts with "--" and one of the readings without being one
///   of its delimiter lines. Whatever follows does not matter: RFC 2046
///   §5.1.1 lets a parser compare only the start of the line, and Dovecot
///   does, so "--B20", "--B2 x" or "--B2:" is a delimiter of boundary "B2"
///   there. The one exception is a delimiter line of a multipart nested in it
///   whose boundary is longer (parsers match the longest open boundary). A
///   line starts after a CR, an LF or a CRLF; lines in part headers,
///   preambles and epilogues count too, and in its own header one without a
///   colon (the body starts there for some);
/// - its Content-Type is ambiguous (readings differ, or it does not parse
///   strictly) and its preamble or epilogue is not blank: its own close
///   delimiter may open a part there, or be a delimiter of the multipart
///   around it, and the epilogue is that part. (Any other delimiter line of
///   its own starts a part that was inspected, whichever multipart it is
///   counted to; a blank epilogue is an empty part.)
/// - its Content-Type is ambiguous and it is, is in, or contains a
///   multipart/digest: which multipart a part is counted to decides its
///   default type.
///
/// Linear, and allocates only per multipart.
#[derive(Default)]
struct CollisionSink {
    /// The start of the current line, while it may still match.
    line: Vec<u8>,
    /// The rest of the current line does not matter.
    skip: bool,
    /// The current line is a delimiter line of the multipart at this depth.
    real: Option<usize>,
    open: Vec<OpenMultipart>,
    /// What a line must start with to be taken for a delimiter of each.
    needles: paramread::NeedleSet,
    count: usize,
    hits: std::collections::BTreeSet<usize>,
}

struct OpenMultipart {
    /// Length of "--" and its own boundary, as far as it is compared.
    own: usize,
    ambiguous: bool,
    digest: bool,
    /// Number of the multipart (in writing order).
    id: usize,
}

impl CollisionSink {
    /// Checks the line start gathered; the rest of the line is skipped.
    fn check(&mut self) {
        self.skip = true;
        let real = self.real.take();
        let longest = real.map_or(0, |d| self.open[d].own);
        let (open, hits) = (&self.open, &mut self.hits);
        self.needles.matches(&self.line, |i, len| {
            let keep = real == Some(i) || len < longest;
            if !keep {
                hits.insert(open[i].id);
            }
            keep // a hit is one, however many lines there are
        });
        self.line.clear();
    }
}

/// Nothing but line breaks and white space.
fn is_blank(b: &[u8]) -> bool {
    b.iter().all(|c| matches!(c, b'\r' | b'\n' | b' ' | b'\t'))
}

impl Sink for CollisionSink {
    fn put(&mut self, mut b: &[u8]) {
        while !b.is_empty() {
            if self.skip {
                let Some(i) = b.iter().position(|&c| c == b'\r' || c == b'\n') else {
                    return;
                };
                self.skip = false;
                b = &b[i + 1..];
                continue;
            }
            let c = b[0];
            b = &b[1..];
            if c == b'\r' || c == b'\n' {
                self.check();
                self.skip = false;
                continue;
            }
            self.line.push(c);
            let n = self.line.len();
            if n <= 2 && c != b'-' {
                self.line.clear();
                self.skip = true;
            } else if n == paramread::MAX_BOUNDARY_LEN + 2 {
                self.check();
            }
        }
    }

    fn open(&mut self, p: &Part, boundary: &str) {
        let paramread::Delimiters { needles, ambiguous } =
            paramread::delimiters(p.raw_value("content-type"), boundary);
        let digest = p.mt() == "multipart/digest";
        let framed = !is_blank(p.preamble.as_deref().unwrap_or_default()) || !is_blank(&p.epilogue);
        // The header ends at a line without a colon for some (Python).
        let in_header = p
            .fields
            .iter()
            .any(|f| f.name.is_empty() && needles.iter().any(|n| f.raw.starts_with(n)));
        if in_header || ambiguous && (framed || digest || self.open.iter().any(|m| m.digest)) {
            self.hits.insert(self.count);
        }
        if digest {
            self.hits
                .extend(self.open.iter().filter(|m| m.ambiguous).map(|m| m.id));
        }
        self.needles.open(&needles);
        self.open.push(OpenMultipart {
            own: 2 + boundary.len().min(paramread::MAX_BOUNDARY_LEN),
            ambiguous,
            digest,
            id: self.count,
        });
        self.count += 1;
    }

    fn close(&mut self) {
        if !self.skip {
            self.check(); // before the boundary is gone
        }
        self.needles.close();
        self.open.pop();
    }

    fn delimiter(&mut self) {
        self.real = Some(self.open.len() - 1);
    }
}

impl Part {
    /// Serializes the part (headers, blank line, body or children).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 512);
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut impl Sink) {
        if self.verbatim {
            out.put(&self.body);
            return;
        }
        let sep = self.has_sep || !self.body.is_empty() || self.boundary.is_some();
        let n = self.fields.len();
        for (i, f) in self.fields.iter().enumerate() {
            out.put(&f.raw);
            if !f.raw.ends_with(b"\r\n") && (i + 1 < n || sep) {
                out.put(b"\r\n");
            }
        }
        if sep {
            out.put(b"\r\n");
        }
        match &self.boundary {
            Some(b) => {
                out.open(self, b);
                if let Some(p) = &self.preamble {
                    out.put(p);
                    out.put(b"\r\n");
                }
                let n = self.children.len();
                for (i, c) in self.children.iter().enumerate() {
                    out.delimiter();
                    out.put(b"--");
                    out.put(b.as_bytes());
                    match &c.delim_tail {
                        Some(t) => out.put(t),
                        None => out.put(b"\r\n"),
                    }
                    let empty = c.is_empty();
                    c.write(out);
                    let last = i + 1 == n;
                    let empty_tight = c.no_tail_crlf && empty;
                    if !(last && self.open_ended) && !empty_tight {
                        out.put(b"\r\n");
                    }
                }
                if !self.open_ended {
                    out.delimiter();
                    out.put(b"--");
                    out.put(b.as_bytes());
                    out.put(b"--");
                    out.put(&self.epilogue);
                }
                out.close();
            }
            None => out.put(&self.body),
        }
    }

    /// Nothing is written for this part.
    fn is_empty(&self) -> bool {
        let headerless = !self.has_sep && self.fields.iter().all(|f| f.raw.is_empty());
        self.boundary.is_none() && self.body.is_empty() && (self.verbatim || headerless)
    }

    pub fn is_multipart(&self) -> bool {
        self.boundary.is_some()
    }

    /// An entity left unparsed / untrusted (too deep, over the entity budget,
    /// ambiguous Content-* headers): treated as an uninspectable attachment.
    pub fn is_truncated(&self) -> bool {
        self.opaque.is_some()
    }

    /// Why the entity is opaque, if it is.
    pub fn opaque(&self) -> Option<Opaque> {
        self.opaque
    }

    /// The entity's raw body (still transfer-encoded; for an opaque
    /// multipart, its children unparsed).
    pub fn raw_body(&self) -> &[u8] {
        &self.body
    }

    /// Child entities of a multipart (empty for leaves).
    pub fn children(&self) -> &[Part] {
        &self.children
    }

    /// First value of a header (unfolded), if present.
    pub fn header(&self, name: &str) -> Option<String> {
        let n = name.to_ascii_lowercase();
        self.fields.iter().find(|f| f.name == n).map(Field::value)
    }

    /// The bytes after the colon of the first field `name` (lowercase), as
    /// received; empty without one.
    fn raw_value(&self, name: &str) -> &[u8] {
        let raw = self.fields.iter().find(|f| f.name == name);
        let raw = raw.map_or(&[][..], |f| &f.raw);
        raw.iter()
            .position(|&b| b == b':')
            .map_or(&[], |c| &raw[c + 1..])
    }

    /// Every value of a header (unfolded), in order.
    pub fn headers(&self, name: &str) -> Vec<String> {
        let n = name.to_ascii_lowercase();
        self.fields
            .iter()
            .filter(|f| f.name == n)
            .map(Field::value)
            .collect()
    }

    /// The raw header block (every field as received, folding included).
    pub fn raw_headers(&self) -> Vec<u8> {
        self.fields.iter().flat_map(|f| f.raw.clone()).collect()
    }

    fn touch(&mut self) {
        self.cache = Cache::default();
    }

    /// Replaces every instance of `name` with a single field appended last.
    pub fn set_header(&mut self, name: &str, value: &str) {
        let n = name.to_ascii_lowercase();
        self.fields.retain(|f| f.name != n);
        self.add_header(name, value);
    }

    pub fn add_header(&mut self, name: &str, value: &str) {
        self.touch();
        self.fields.push(Field {
            name: name.to_ascii_lowercase(),
            raw: format!("{name}: {value}\r\n").into_bytes(),
        });
    }

    /// Prepends a header field (used for trace/marker headers on the root).
    pub fn prepend_header(&mut self, name: &str, value: &str) {
        self.touch();
        self.fields.insert(
            0,
            Field {
                name: name.to_ascii_lowercase(),
                raw: format!("{name}: {value}\r\n").into_bytes(),
            },
        );
    }

    /// Removes every header field for which `f(lowercase_name, value)` is true.
    pub fn remove_headers(&mut self, f: impl Fn(&str, &str) -> bool) {
        self.touch();
        self.fields
            .retain(|fl| fl.name.is_empty() || !f(&fl.name, &fl.value()));
    }

    /// Renames every instance of header `from` to `to`, keeping values and
    /// positions.
    pub fn rename_header(&mut self, from: &str, to: &str) {
        self.touch();
        let n = from.to_ascii_lowercase();
        for fl in self.fields.iter_mut().filter(|f| f.name == n) {
            let c = fl.raw.iter().position(|&b| b == b':').unwrap_or(0);
            let mut raw = to.as_bytes().to_vec();
            raw.extend_from_slice(&fl.raw[c..]);
            fl.raw = raw;
            fl.name = to.to_ascii_lowercase();
        }
    }

    fn clear_content_headers(&mut self) {
        self.touch();
        self.fields.retain(|f| !f.name.starts_with("content-"));
    }

    /// Conflicting duplicate Content-Type / Content-Disposition /
    /// Content-Transfer-Encoding fields, or a parameter repeated in one with
    /// another value (the boundary: with any):
    /// the first instance (what this parser uses) may not be what a
    /// recipient's client uses.
    fn ambiguous_content_headers(&self) -> bool {
        for name in [
            "content-type",
            "content-disposition",
            "content-transfer-encoding",
        ] {
            // Any difference at all between instances (beyond surrounding
            // whitespace / line folding) is a conflict: parameter values such
            // as boundary, name and filename are case- and quote-sensitive,
            // so no normalization is safe.
            let vals: Vec<String> = self
                .fields
                .iter()
                .filter(|f| f.name == name)
                .map(Field::value)
                .collect();
            // Except the case of what is not case-sensitive ("8BIT").
            let mechanism = name == "content-transfer-encoding";
            let same = |a: &str, b: &str| {
                a == b
                    || a.eq_ignore_ascii_case(b)
                        && (mechanism || case_folded_params(a) == case_folded_params(b))
            };
            if vals.windows(2).any(|w| !same(&w[0], &w[1])) {
                return true;
            }
            if let Some(v) = vals.first() {
                // Absurdly many parameters: refuse rather than parse them.
                if v.matches(';').count() > MAX_PARAMS {
                    return true;
                }
                // A parameter repeated with another value (or the boundary,
                // with any), split exactly as mailparse splits them and
                // quote-aware. Names are case-insensitive (and may be quoted
                // or padded): compared normalized.
                let naive = v.split(';').skip(1).filter_map(|kv| {
                    let (k, v) = kv.split_once('=')?;
                    let k = k.chars().filter(|c| !c.is_whitespace() && *c != '"');
                    let k = k.collect::<String>().to_ascii_lowercase();
                    Some((k, unquote(v.trim())))
                });
                if has_conflicting_repeat(naive) || has_conflicting_repeat(split_params(v).1) {
                    return true;
                }
                // RFC 2231: `name` together with `name*` / `name*N[*]` is
                // ambiguous when the two decode to different extensions
                // (clients prefer the starred form; this parser and mailparse
                // may use the plain one). Same-name pairs, which some mailers
                // send for non-ASCII names, are fine.
                if let Some(raw) = self
                    .fields
                    .iter()
                    .find(|f| f.name == name)
                    .map(Field::value)
                {
                    if rfc2231_pairs(&raw, "")
                        .iter()
                        .any(|(plain, starred)| name_ext(plain) != name_ext(starred))
                    {
                        return true;
                    }
                }
            }
        }
        // The boundary: a plain value next to an RFC 2231 one that differs,
        // or a quoted pair (software differs on which one, and on whether the
        // backslash, counts).
        let raw = self.header("content-type").unwrap_or_default();
        rfc2231_pairs(&raw, "boundary")
            .iter()
            .any(|(plain, starred)| plain != starred)
            || paramread::boundary_has_quoted_pair(self.raw_value("content-type"))
    }

    /// Lowercase media type and its parameters. A missing (or empty)
    /// Content-Type defaults to text/plain; charset=us-ascii (message/rfc822
    /// in a multipart/digest), RFC 2045 §5.2 / RFC 2046 §5.1.5. A present but
    /// syntactically invalid one is treated as application/octet-stream, so
    /// it is never trusted as displayable text, unless it is a text type
    /// whatever one makes of it ([`salvaged_text_type`]).
    pub fn media_type(&self) -> (String, BTreeMap<String, String>) {
        self.media().clone()
    }

    fn media(&self) -> &(String, BTreeMap<String, String>) {
        self.cache.media.get_or_init(|| self.read_media_type())
    }

    /// The media type of [`Part::media_type`].
    fn mt(&self) -> &str {
        &self.media().0
    }

    fn read_media_type(&self) -> (String, BTreeMap<String, String>) {
        let raw = self.header("content-type").unwrap_or_default();
        if raw.trim().is_empty() {
            let mut params = BTreeMap::new();
            if self.digest_child {
                return ("message/rfc822".into(), params);
            }
            params.insert("charset".into(), "us-ascii".into());
            return ("text/plain".into(), params);
        }
        let (mt, mut params) = parse_params(&raw);
        let mut mt = mt.to_ascii_lowercase();
        if !valid_media_type(&mt) {
            let Some(v) = salvaged_text_type(&raw) else {
                return ("application/octet-stream".into(), params);
            };
            (mt, params) = parse_params(&v);
            mt.make_ascii_lowercase();
        }
        params
            .entry("charset".into())
            .or_insert_with(|| "us-ascii".into());
        (mt, params)
    }

    /// The Content-Type is not a media type ([`Part::media_type`] reads
    /// application/octet-stream): software that reads one from it anyway may
    /// see a multipart, say.
    fn has_invalid_type(&self) -> bool {
        self.header("content-type")
            .is_some_and(|v| !v.is_empty() && !valid_media_type(&split_params(&v).0))
    }

    /// Lowercase disposition type ("" when absent) and its parameters.
    pub fn disposition(&self) -> (String, BTreeMap<String, String>) {
        match self.header("content-disposition") {
            None => (String::new(), BTreeMap::new()),
            Some(v) => {
                let (kind, params) = parse_params(&v);
                (kind.to_ascii_lowercase(), params)
            }
        }
    }

    /// The disposition is neither absent, empty nor inline: an attachment
    /// (RFC 2183 §2.8 for unknown types).
    fn is_attachment_disposition(&self) -> bool {
        !matches!(self.disposition().0.as_str(), "" | "inline")
    }

    /// Some software may read a file name from the headers, whether or not
    /// one that means anything here.
    fn may_have_name(&self) -> bool {
        (0..NAME_FIELDS.len()).any(|i| self.name_readings(i).is_none_or(|v| !v.names.is_empty()))
    }

    /// [`paramread::name_readings`] of field `NAME_FIELDS[i]`.
    fn name_readings(&self, i: usize) -> Option<&paramread::NameReadings> {
        self.cache.readings[i]
            .get_or_init(|| {
                let raw = self.raw_value(NAME_FIELDS[i]);
                match &self.limits {
                    Some(l) => paramread::name_readings(raw, l),
                    None => paramread::name_readings(raw, &Limits::new(0)),
                }
            })
            .as_ref()
    }

    /// Parses `raw`, a message found in this entity, within the allowance of
    /// the message this is in; None when that is used up.
    fn parse_inside(&self, raw: &[u8]) -> Option<Part> {
        match &self.limits {
            Some(l) => l.nested(raw.len()).then(|| parse_within(raw, l)),
            None => Some(parse(raw)),
        }
    }

    /// Some software may see parts in this leaf: see
    /// [`paramread::hides_parts`]; and in a multipart/digest one with header
    /// fields in its body is a message to software that does not read its
    /// Content-Type field ("Content-Type\t: x").
    fn hides_parts(&self) -> bool {
        !self.is_multipart()
            && *self.cache.hides_parts.get_or_init(|| {
                paramread::hides_parts(self.raw_value("content-type"), &self.body)
                    || self.digest_child && paramread::frame_has_part(&self.body)
            })
    }

    /// A part without header fields whose body starts with some, as software
    /// reads it that looks for the header after the blank line (Email::MIME).
    fn headerless_reading(&self) -> &Headerless {
        let headerless = self.fields.iter().all(|f| f.name.is_empty());
        if self.is_multipart() || self.opaque.is_some() || !headerless {
            return &Headerless::None;
        }
        self.cache.headerless.get_or_init(|| {
            let body = self.body.trim_ascii_start();
            let head = &body[..find(body, b"\r\n\r\n").unwrap_or(body.len())];
            if !paramread::frame_has_part(head) {
                return Headerless::None;
            }
            match self.parse_inside(body) {
                Some(p) => Headerless::Read(Box::new(p)),
                None => Headerless::Unread,
            }
        })
    }

    /// Decoded (RFC 2231/2047) filename, unsanitized, or "". Only the tail of
    /// an overlong raw value is decoded (it holds the base name and
    /// extension), and the result is cached.
    pub fn filename(&self) -> String {
        self.cache
            .filename
            .get_or_init(|| {
                let (_, dp) = self.disposition();
                // An empty CD filename (`filename=""`) does not hide the
                // Content-Type name clients fall back to.
                let raw = match dp.get("filename").filter(|n| !n.trim().is_empty()) {
                    Some(n) => n.clone(),
                    None => self.media().1.get("name").cloned().unwrap_or_default(),
                };
                crate::mimeproc::decode_header(tail_str(&raw, MAX_RAW_NAME))
            })
            .clone()
    }

    /// Every decoded name the entity carries: the Content-Disposition
    /// filename and the Content-Type name (clients differ in which one they
    /// show and save under), without empty or repeated ones.
    pub fn names(&self) -> Vec<String> {
        self.all_names().to_vec()
    }

    fn all_names(&self) -> &[String] {
        self.cache.names.get_or_init(|| self.read_names())
    }

    fn read_names(&self) -> Vec<String> {
        let mut out = Distinct::default();
        out.add(self.filename());
        // Both forms of an RFC 2231 plain+starred pair (clients show the
        // starred one).
        for name in ["content-disposition", "content-type"] {
            if let Some(raw) = self
                .fields
                .iter()
                .find(|f| f.name == name)
                .map(Field::value)
            {
                for (p, st) in rfc2231_pairs(&raw, "") {
                    out.add(p);
                    out.add(st);
                }
            }
        }
        if self.disposition().1.contains_key("filename") {
            if let Some(n) = self.media().1.get("name") {
                out.add(crate::mimeproc::decode_header(tail_str(n, MAX_RAW_NAME)));
            }
        }
        // What a naive (non-quote-aware) parameter parser reads, as some
        // clients and filters do: `name="logo.gif;.js"` is `logo.gif` there.
        self.naive_names().into_iter().for_each(|n| out.add(n));
        // The plain readings of every name (the bytes, whatever charset an
        // encoded word or RFC 2231 value declares).
        for name in ["content-disposition", "content-type"] {
            if let Some(raw) = self.header(name) {
                plain_param_names(&raw).into_iter().for_each(|n| out.add(n));
            }
        }
        // Every other reading of the parameters (comments, quoted pairs,
        // odd RFC 2231 forms, unquoted special characters).
        for r in (0..NAME_FIELDS.len()).filter_map(|i| self.name_readings(i)) {
            for n in &r.names {
                out.add(crate::mimeproc::decode_header(tail_str(n, MAX_RAW_NAME)));
            }
        }
        // A uuencoded transfer encoding names the file on its begin line.
        self.uu_names().into_iter().for_each(|n| out.add(n));
        out.names
    }

    /// The names on the "begin <mode> <name>" lines of a leaf whose transfer
    /// encoding is uuencode (clients save the file under that name).
    pub(crate) fn uu_names(&self) -> Vec<String> {
        if !self.is_uuencoded_cte() || self.opaque.is_some() || self.is_multipart() {
            return Vec::new();
        }
        self.body
            .split(|&c| c == b'\n')
            .filter_map(|l| uu_begin(trim_eol(l)))
            .take(MAX_ATTACHMENTS)
            .collect()
    }

    /// The Content-Disposition filename and Content-Type name as
    /// [`naive_params`] reads them.
    fn naive_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(v) = self.header("content-disposition") {
            out.extend(naive_params(&v).remove("filename"));
        }
        if let Some(v) = self.header("content-type") {
            out.extend(naive_params(&v).remove("name"));
        }
        out.iter()
            .map(|n| crate::mimeproc::decode_header(tail_str(n, MAX_RAW_NAME)))
            .collect()
    }

    /// The quote-aware reading of the entity's names differs from the naive
    /// one ([`Part::naive_names`]): what a recipient sees depends on its
    /// parser. (Not of a value cut into RFC 2231 sections, which the naive one
    /// decodes one by one: a character may be cut in two.)
    fn names_disagree(&self) -> bool {
        let cut = |v: &str, base: &str| {
            let is_section = |k: &str| k.strip_prefix(base).is_some_and(|n| !n.is_empty());
            split_params(v).1.iter().any(|(k, _)| is_section(k))
        };
        let cd = self.header("content-disposition").is_some_and(|v| {
            !cut(&v, "filename*")
                && self.disposition().1.remove("filename") != naive_params(&v).remove("filename")
        });
        let ct = self.header("content-type").is_some_and(|v| {
            !cut(&v, "name*")
                && self.media().1.get("name") != naive_params(&v).remove("name").as_ref()
        });
        cd || ct
    }

    /// Sanitized [`Part::names`] (non-empty only).
    fn safe_names(&self) -> &[String] {
        self.cache.safe_names.get_or_init(|| {
            self.all_names()
                .iter()
                .map(|n| crate::mimeproc::sanitize_filename(n))
                .filter(|n| !n.is_empty())
                .collect()
        })
    }

    /// The sections of cut names by themselves (sanitized, see
    /// [`paramread::NameReadings::parts`]): only for the blocked-extension
    /// check. None: a field has too many places to read.
    fn name_parts(&self) -> Option<&[String]> {
        let read = || {
            let mut out = Distinct::default();
            for i in 0..NAME_FIELDS.len() {
                for n in &self.name_readings(i)?.parts {
                    let n = crate::mimeproc::decode_header(tail_str(n, MAX_RAW_NAME));
                    out.add(crate::mimeproc::sanitize_filename(&n));
                }
            }
            Some(out.names)
        };
        self.cache.name_parts.get_or_init(read).as_deref()
    }

    /// The first name (see [`Part::safe_names`], [`Part::name_parts`]) that
    /// is blocked.
    fn blocked_name(&self, blocked: &dyn Fn(&str) -> bool) -> Option<String> {
        let parts = self.name_parts().unwrap_or_default();
        let mut names = self.safe_names().iter().chain(parts);
        names.find(|n| blocked(n)).cloned()
    }

    /// The Content-Transfer-Encoding mechanism ("" when absent): its first
    /// token, lowercased (see [`cte_token`]).
    fn cte(&self) -> String {
        cte_token(&self.header("content-transfer-encoding").unwrap_or_default())
    }

    /// uuencode used as a transfer encoding (not a registered CTE, but
    /// decoded by common clients).
    pub(crate) fn is_uuencoded_cte(&self) -> bool {
        matches!(
            self.cte().as_str(),
            "x-uuencode" | "uuencode" | "x-uue" | "uue"
        )
    }

    /// No Content-Type field (or an empty one): RFC 2045 text/plain, and to
    /// Thunderbird untyped text, whose raw lines it scans for embedded files
    /// whatever the transfer encoding says.
    pub(crate) fn is_untyped(&self) -> bool {
        !self.digest_child
            && !self
                .header("content-type")
                .is_some_and(|v| !v.trim().is_empty())
    }

    /// The transfer encoding is one this gateway decodes (identity,
    /// base64, quoted-printable, uuencode). Anything else leaves the body
    /// undecodable: a text leaf under it is handled as an attachment.
    pub(crate) fn is_decodable_cte(&self) -> bool {
        matches!(
            self.cte().as_str(),
            "" | "7bit" | "8bit" | "binary" | "base64" | "quoted-printable"
        ) || self.is_uuencoded_cte()
    }

    /// Body with the transfer encoding removed, as leniently as Thunderbird
    /// decodes it (see [`decode_base64_lenient`], [`decode_qp_lenient`]).
    /// Multipart (and opaque) entities, and unknown transfer encodings, are
    /// returned raw.
    pub fn decode_body(&self) -> Vec<u8> {
        let mt = self.mt();
        if self.opaque.is_some() || self.is_multipart() || mt.starts_with("multipart/") {
            return self.body.clone();
        }
        if self.is_uuencoded_cte() {
            // One entity, one attachment: no block limit needed here.
            let (blocks, _) = encoded_blocks(&self.body, usize::MAX);
            let uu: Vec<EncodedBlock> = blocks
                .into_iter()
                .filter(|b| b.kind == EncodedKind::Uu)
                .collect();
            if !uu.is_empty() {
                return uu.into_iter().flat_map(|b| b.data).collect();
            }
            return self.body.clone();
        }
        match self.cte().as_str() {
            "base64" => decode_base64_lenient(&self.body),
            "quoted-printable" => decode_qp_lenient(&self.body),
            _ => self.body.clone(),
        }
    }

    /// Body decoded to UTF-8 text using the declared charset (None for
    /// multiparts or an undecodable body).
    pub fn text(&self) -> Option<String> {
        if self.opaque.is_some() || self.is_multipart() {
            return None;
        }
        self.charset_text(&self.decode_body())
    }

    /// `data` (a decoded body) as text in the entity's declared charset, as
    /// [`Part::text`] reads it (None for multiparts). A byte-order mark
    /// overrides the charset. Linear for every charset.
    fn charset_text(&self, data: &[u8]) -> Option<String> {
        let (mt, params) = self.media_type();
        if mt.starts_with("multipart/") {
            return None;
        }
        let cs = params.get("charset").map_or("us-ascii", String::as_str);
        Some(match encoding_rs::Encoding::for_bom(data) {
            Some((enc, n)) => enc.decode_without_bom_handling(&data[n..]).0.into_owned(),
            None => crate::mimeproc::decode_label(cs, data).unwrap_or_else(|| ascii_text(data)),
        })
    }

    /// The readings of `data` (a decoded body) in the entity's charset: the
    /// BOM-directed one ([`Part::charset_text`]) and, when `data` starts with
    /// a byte-order mark and the label reads it differently, the
    /// label-directed one (what a client ignoring the BOM shows).
    fn charset_texts(&self, data: &[u8]) -> Vec<String> {
        let mut out: Vec<String> = self.charset_text(data).into_iter().collect();
        if encoding_rs::Encoding::for_bom(data).is_some() {
            let cs = self
                .media_type()
                .1
                .remove("charset")
                .unwrap_or_else(|| "us-ascii".into());
            if let Some(enc) = crate::mimeproc::charset_encoding(&cs) {
                let t = enc.decode_without_bom_handling(data).0.into_owned();
                if !out.contains(&t) {
                    out.push(t);
                }
            }
        }
        out
    }

    /// Gives a multipart that ended without its close delimiter one: it is
    /// written anew.
    fn close_end(&mut self) {
        if std::mem::take(&mut self.open_ended) && self.epilogue.is_empty() {
            self.epilogue = b"\r\n".to_vec();
        }
    }

    /// [`Part::close_end`] for every multipart around the node at `path`.
    fn close_ends(&mut self, path: &[usize]) {
        if self.is_multipart() {
            self.close_end();
        }
        if let Some((&i, rest)) = path.split_first() {
            self.children[i].close_ends(rest);
        }
    }

    fn make_multipart_mixed(&mut self) {
        self.clear_content_headers();
        let b = new_boundary();
        self.set_header(
            "Content-Type",
            &format!("multipart/mixed; boundary=\"{b}\""),
        );
        self.boundary = Some(b);
        self.has_sep = true;
        self.opaque = None;
        self.verbatim = false;
        self.open_ended = false;
        self.body.clear();
        self.children.clear();
        self.preamble = None;
        self.epilogue = b"\r\n".to_vec();
    }

    /// Makes self carry src's content while keeping self's non-content headers
    /// (and its own position in the parent).
    fn replace_content(&mut self, src: Part) {
        self.clear_content_headers();
        for f in src
            .fields
            .into_iter()
            .filter(|f| f.name.starts_with("content-"))
        {
            self.fields.push(f);
        }
        self.has_sep = true;
        if self.fields.is_empty() && !src.digest_child {
            // Never a part without a header (see headerless_reading).
            self.add_header("Content-Type", "text/plain; charset=us-ascii");
        }
        self.body = src.body;
        self.children = src.children;
        self.preamble = src.preamble;
        self.epilogue = src.epilogue;
        self.boundary = src.boundary;
        self.open_ended = src.open_ended;
        self.opaque = src.opaque;
        self.digest_child = src.digest_child;
        self.touch();
    }
}

/// ASCII, with U+FFFD for every other byte.
fn ascii_text(data: &[u8]) -> String {
    data.iter()
        .map(|&c| if c < 0x80 { c as char } else { '\u{FFFD}' })
        .collect()
}

/// The parameters of a Content-* field as a parser reads them that splits on
/// every `;`, quoted or not, with RFC 2231 values decoded and sections joined
/// (what `mailparse` does, whose UTF-7 decoder takes quadratic time).
fn naive_params(v: &str) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = v
        .split(';')
        .skip(1)
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(v);
            Some((k.trim().to_lowercase(), v.to_string()))
        })
        .collect();
    // "x*" and "x*N*", but not next to a plain "x" or "x*N". A section is in
    // the charset that section 0 names.
    let starred: Vec<String> = map
        .keys()
        .filter_map(|k| k.strip_suffix('*'))
        .filter(|k| !map.contains_key(*k))
        .map(String::from)
        .collect();
    let label = |v: &str| v.split('\'').next().unwrap_or("").to_string();
    let first: BTreeMap<String, String> = starred
        .iter()
        .filter_map(|k| {
            Some((
                k.strip_suffix("*0")?.to_string(),
                label(&map[&format!("{k}*")]),
            ))
        })
        .collect();
    for k in starred {
        let key = format!("{k}*");
        let base = k.rsplit_once('*').map(|(base, _)| base);
        let charset = base.and_then(|b| first.get(b));
        // Only the first section (and a value in one piece) starts with it.
        let whole = charset.is_none() || k.ends_with("*0");
        let value = &map[&key];
        let charset = charset.cloned().unwrap_or_else(|| label(value));
        let raw = if whole {
            value.splitn(3, '\'').nth(2).unwrap_or("")
        } else {
            value
        };
        if let Some(text) =
            crate::mimeproc::decode_label(&charset, &paramread::percent_decode(raw.as_bytes()))
        {
            map.remove(&key);
            map.insert(k, text);
        }
    }
    let cut: Vec<String> = map
        .keys()
        .filter_map(|k| k.strip_suffix("*0"))
        .filter(|k| !map.contains_key(*k))
        .map(String::from)
        .collect();
    for k in cut {
        let sections = (0..).map_while(|i| map.remove(&format!("{k}*{i}")));
        let v: String = sections.collect();
        map.insert(k, v);
    }
    map
}

/// The last `max` bytes of `s` (snapped to a char boundary).
/// Lowercased extension of a sanitized file name ("" when none).
fn name_ext(n: &str) -> String {
    let n = crate::mimeproc::sanitize_filename(n).to_lowercase();
    n.rsplit_once('.')
        .map(|(_, e)| e.to_string())
        .unwrap_or_default()
}

/// For each parameter given both plain (`x=`) and in RFC 2231 form (`x*=` or
/// `x*N[*]=`), the (decoded plain, decoded starred) values. Parsed from the
/// raw header value (case and quotes preserved). `only` names the one
/// parameter to look at ("": all).
fn rfc2231_pairs(raw: &str, only: &str) -> Vec<(String, String)> {
    let (_, params) = split_params(tail_str(raw, MAX_RAW_NAME * 4));
    let mut out = Vec::new();
    for (k, plain) in params.iter().filter(|(k, _)| !k.contains('*')) {
        if !only.is_empty() && k != only {
            continue;
        }
        if let Some(starred) = rfc2231_value(&params, k) {
            out.push((crate::mimeproc::decode_header(plain), starred));
        }
    }
    out
}

/// Most `;`-separated segments [`split_params`] reads (more is already
/// ambiguous, see [`MAX_PARAMS`]).
const MAX_PARAM_SEGMENTS: usize = 4 * MAX_PARAMS;

/// Splits a Content-Type / Content-Disposition value (RFC 2045 §5.1, RFC
/// 2183) into its leading token and its `key=value` parameters, in order:
/// keys lowercased, values with quoted-string quoting removed (backslash
/// escapes honoured). `;` and `=` inside a quoted string are part of the
/// value, so `name="logo.gif;.js"` is one parameter whose value is
/// `logo.gif;.js` (unlike a naive split, which reads `logo.gif`). Segments
/// without `=` are dropped, and RFC 822 comments in the leading token and in
/// the keys (values are kept as they are: `filename=report(1).pdf` is common;
/// [`paramread`] has the other readings).
fn split_params(raw: &str) -> (String, Vec<(String, String)>) {
    // Segments split on ';' outside quoted strings (raw text kept).
    let mut segs: Vec<&str> = Vec::new();
    let (mut inq, mut esc, mut start) = (false, false, 0);
    for (i, c) in raw.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        match c {
            '\\' if inq => esc = true,
            '"' => inq = !inq,
            ';' if !inq => {
                segs.push(&raw[start..i]);
                start = i + 1;
                if segs.len() > MAX_PARAM_SEGMENTS {
                    break;
                }
            }
            _ => {}
        }
    }
    if segs.len() <= MAX_PARAM_SEGMENTS {
        segs.push(&raw[start..]);
    }
    let head = segs
        .first()
        .map(|h| paramread::strip_comments(h).trim().to_string())
        .unwrap_or_default();
    let params = segs
        .iter()
        .skip(1)
        .filter_map(|seg| {
            let (k, v) = seg.split_once('=')?;
            let k = paramread::strip_comments(k);
            Some((k.trim().to_ascii_lowercase(), unquote(v.trim())))
        })
        .collect();
    (head, params)
}

/// The parameters of a header value, the values of those that are not
/// case-sensitive in lowercase.
fn case_folded_params(v: &str) -> Vec<(String, String)> {
    let mut params = split_params(v).1;
    for (k, v) in &mut params {
        if matches!(k.as_str(), "charset" | "format" | "delsp") {
            v.make_ascii_lowercase();
        }
    }
    params
}

/// A text type followed by something else than ";" ("text/html,
/// charset=utf-8", "text/plain charset=utf-8"), as the value every reader of
/// it makes of it. None when some software may read another type.
fn salvaged_text_type(raw: &str) -> Option<String> {
    let (head, rest) = match raw.split_once(';') {
        Some((h, r)) => (h, format!(";{r}")),
        None => (raw, String::new()),
    };
    let head = paramread::strip_comments(head);
    let head = head.trim();
    let (mt, junk) = head.split_at(head.find([',', ' ', '\t'])?);
    let text = mt.get(..5).is_some_and(|t| t.eq_ignore_ascii_case("text/"));
    let junk = junk.trim_start_matches([',', ' ', '\t']);
    (text && valid_media_type(mt) && !junk.contains('/')).then(|| format!("{mt}; {junk}{rest}"))
}

/// A parameter is given twice with different values, or the boundary twice.
fn has_conflicting_repeat(params: impl IntoIterator<Item = (String, String)>) -> bool {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    params.into_iter().any(|(k, v)| {
        let conflict = seen.get(&k).is_some_and(|s| *s != v || k == "boundary");
        seen.insert(k, v);
        conflict
    })
}

/// Removes quoted-string quoting (RFC 822 §3.4.1): quotes dropped,
/// backslash-escaped characters inside them taken literally.
fn unquote(v: &str) -> String {
    if !v.contains('"') {
        return v.to_string();
    }
    let mut out = String::with_capacity(v.len());
    let (mut inq, mut esc) = (false, false);
    for c in v.chars() {
        if esc {
            out.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' if inq => esc = true,
            '"' => inq = !inq,
            _ => out.push(c),
        }
    }
    out
}

/// The RFC 2231 value of parameter `base` (`base*=`, or the continuations
/// `base*0[*]=`, `base*1[*]=`, ...) from `params` (as [`split_params`]
/// returns them): segments in index order, percent-decoded where marked
/// `*`, in the charset named by the first one. None without such a form.
fn rfc2231_value(params: &[(String, String)], base: &str) -> Option<String> {
    let (charset, bytes) = rfc2231_bytes(params, base)?;
    Some(crate::mimeproc::decode_charset(&charset, &bytes))
}

/// The declared charset and the percent-decoded bytes of the RFC 2231 value
/// of `base` (see [`rfc2231_value`]).
fn rfc2231_bytes(params: &[(String, String)], base: &str) -> Option<(String, Vec<u8>)> {
    let prefix = format!("{base}*");
    let mut parts: Vec<(u32, bool, &str)> = params
        .iter()
        .filter_map(|(pk, pv)| {
            let rest = pk.strip_prefix(&prefix)?;
            if rest.is_empty() {
                return Some((0, true, pv.as_str()));
            }
            let (num, enc) = match rest.strip_suffix('*') {
                Some(n) => (n, true),
                None => (rest, false),
            };
            num.parse::<u32>().ok().map(|n| (n, enc, pv.as_str()))
        })
        .collect();
    if parts.is_empty() {
        return None;
    }
    parts.sort_by_key(|p| p.0);
    parts.dedup_by_key(|p| p.0);
    let mut charset = String::from("us-ascii");
    let mut bytes: Vec<u8> = Vec::new();
    for (i, (_, enc, v)) in parts.iter().enumerate() {
        if !*enc {
            bytes.extend_from_slice(&in_charset(v, &charset));
            continue;
        }
        let mut v = *v;
        if i == 0 {
            // charset'language'value
            let mut it = v.splitn(3, '\'');
            if let (Some(cs), Some(_), Some(rest)) = (it.next(), it.next(), it.next()) {
                if !cs.is_empty() {
                    charset = cs.to_string();
                }
                v = rest;
            }
        }
        bytes.extend(paramread::percent_decode(v.as_bytes()));
    }
    Some((charset, bytes))
}

/// `v`, a section of an RFC 2231 value that is not an extended one and was
/// decoded when the field was read ([`Field::value`]), as bytes of `charset`
/// like the others (UTF-8 when that is unknown).
fn in_charset<'a>(v: &'a str, charset: &str) -> std::borrow::Cow<'a, [u8]> {
    match crate::mimeproc::charset_encoding(charset) {
        Some(e) if !v.is_ascii() && e.output_encoding() == e => match e.encode(v) {
            (b, _, false) => b,
            _ => v.as_bytes().into(),
        },
        _ => v.as_bytes().into(),
    }
}

/// The plain readings ([`crate::mimeproc::plain_text`]) of the `filename` /
/// `name` parameters of a raw Content-Disposition / Content-Type value:
/// encoded words and RFC 2231 values read as the bytes they carry, whatever
/// charset they declare, so a charset (or leading BOM bytes) cannot hide
/// the extension from the blocked-extension gate.
fn plain_param_names(raw: &str) -> Vec<String> {
    let (_, params) = split_params(tail_str(raw, MAX_RAW_NAME * 4));
    let mut out = Vec::new();
    for base in ["filename", "name"] {
        for (_, v) in params.iter().filter(|(k, _)| k == base) {
            out.push(crate::mimeproc::decode_header_plain(tail_str(
                v,
                MAX_RAW_NAME,
            )));
        }
        if let Some((_, bytes)) = rfc2231_bytes(&params, base) {
            out.push(crate::mimeproc::plain_text(&bytes));
        }
    }
    out
}

/// Parses a Content-Type / Content-Disposition value: its leading token
/// (trimmed, case kept) and its parameters, quote-aware ([`split_params`]),
/// with RFC 2231 extended values and continuations decoded. A plain
/// parameter wins over its RFC 2231 form (both readings are kept by
/// [`Part::names`]); of repeated parameters the last wins (repeats are
/// ambiguous, see [`Part::ambiguous_content_headers`]).
pub fn parse_params(raw: &str) -> (String, BTreeMap<String, String>) {
    let (head, params) = split_params(raw);
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &params {
        if !k.contains('*') {
            map.insert(k.clone(), v.clone());
        }
    }
    let bases: std::collections::BTreeSet<&str> = params
        .iter()
        .filter_map(|(k, _)| k.split_once('*').map(|(b, _)| b))
        .filter(|b| !b.is_empty())
        .collect();
    for b in bases {
        if !map.contains_key(b) {
            if let Some(v) = rfc2231_value(&params, b) {
                map.insert(b.to_string(), v);
            }
        }
    }
    (head, map)
}

fn tail_str(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut i = s.len() - max;
    while !s.is_char_boundary(i) {
        i += 1;
    }
    &s[i..]
}

/// "type/subtype" made of RFC 2045 tokens.
fn valid_media_type(mt: &str) -> bool {
    let tok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| (33..=126).contains(&b) && !b"()<>@,;:\\\"/[]?=".contains(&b))
    };
    match mt.split_once('/') {
        Some((t, s)) => tok(t) && tok(s),
        None => false,
    }
}

/// The mechanism of a Content-Transfer-Encoding value: its first token,
/// lowercased, cut at `;`, `,`, whitespace or `(` (clients read
/// "base64; x", "base64 (c)" and "base64," as base64). Leading RFC 822
/// comments are skipped ("(c) base64" is base64). A value with no token
/// (";", "(c)", an unclosed comment) comes back as itself, lowercased: an
/// unknown encoding, which fails closed. Surrounding double quotes are
/// dropped (`"base64"` is base64).
pub(crate) fn cte_token(v: &str) -> String {
    let raw = v.trim();
    let mut v = raw;
    while v.starts_with('(') {
        // A comment: nested parentheses, '\' quotes the next character.
        let (mut depth, mut esc, mut end) = (0usize, false, None);
        for (i, c) in v.char_indices() {
            match c {
                _ if esc => esc = false,
                '\\' => esc = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else {
            v = "";
            break;
        };
        v = v[end..].trim_start();
    }
    // A quoted token ("base64") is the token.
    let v = v.strip_prefix('"').map_or(v, str::trim_start);
    let end = v
        .find(|c: char| c == ';' || c == ',' || c == '(' || c == '"' || c.is_whitespace())
        .unwrap_or(v.len());
    if end == 0 && !raw.is_empty() {
        return raw.to_ascii_lowercase();
    }
    v[..end].to_ascii_lowercase()
}

/// Base64 decoded as leniently as Thunderbird: characters outside the
/// alphabet are skipped, a '=' (anywhere, also mid-stream) ends the
/// current quantum, whose complete bytes are kept, and a partial final
/// quantum is decoded as far as it goes (missing padding). Never fails.
pub(crate) fn decode_base64_lenient(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() * 3 / 4 + 3);
    let (mut acc, mut n) = (0u32, 0u32);
    let flush = |acc: u32, n: u32, out: &mut Vec<u8>| {
        // n sextets hold n*6/8 whole bytes.
        let v = acc << (6 * (4 - n));
        let bytes = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
        out.extend_from_slice(&bytes[..(n as usize * 6 / 8)]);
    };
    for &c in b {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                if n > 0 {
                    flush(acc, n, &mut out);
                }
                (acc, n) = (0, 0);
                continue;
            }
            _ => continue,
        };
        acc = (acc << 6) | v as u32;
        n += 1;
        if n == 4 {
            flush(acc, n, &mut out);
            (acc, n) = (0, 0);
        }
    }
    if n > 0 {
        flush(acc, n, &mut out);
    }
    out
}

/// Quoted-printable decoded leniently: "=XX" (hex, either case) is the
/// byte, "=" followed by optional spaces or tabs and a line break (or the
/// end) is a soft line break, and anything else, an invalid "=" sequence
/// or a raw byte, passes through literally. Never fails.
pub(crate) fn decode_qp_lenient(b: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c != b'=' {
            out.push(c);
            i += 1;
            continue;
        }
        if let (Some(h), Some(l)) = (
            b.get(i + 1).and_then(|&x| hex(x)),
            b.get(i + 2).and_then(|&x| hex(x)),
        ) {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        let mut j = i + 1;
        while j < b.len() && matches!(b[j], b' ' | b'\t') {
            j += 1;
        }
        if j == b.len() {
            i = j;
        } else if b[j] == b'\n' {
            i = j + 1;
        } else if b[j] == b'\r' {
            i = j + 1 + usize::from(b.get(j + 1) == Some(&b'\n'));
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// uuencode / yEnc / BinHex in text bodies
//
// Thunderbird (mimeunty.cpp) shows a uuencode, yEnc or BinHex block in a
// text/plain body as an attachment, starting at a line it recognises by its
// first characters alone. Its decoder accepts any characters, so no test of
// the data lines tells a file from text, and guessing whether a begin line
// is "real" was either bypassed or quarantined prose. The gateway does not
// guess:
//
// - every such line in a text part that stays in the message is defanged
//   ([`defang_encoded_lines`]): [`DEFANG_PREFIX`] goes in front of it, so
//   it no longer starts at column 0 and Thunderbird shows plain text;
// - a copy of every block, decoded as leniently as Thunderbird decodes it
//   ([`encoded_blocks`]), is quarantined like any attachment, so a real
//   file still reaches the portal and the analyzer;
// - outbound DLP scans the text as it is and the decoded copies.

/// The encoding of a file embedded in text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EncodedKind {
    Uu,
    Yenc,
    BinHex,
}

/// One file embedded in a text body.
pub(crate) struct EncodedBlock {
    pub(crate) kind: EncodedKind,
    /// As on the begin line (raw, unsanitized; empty for BinHex).
    pub(crate) name: String,
    /// The decoded file (uuencode, yEnc) or, for BinHex, which is not
    /// decoded here, the block's text from its marker line on.
    pub(crate) data: Vec<u8>,
    /// The block is in its format, not prose Thunderbird would decode all
    /// the same: uuencode whose data lines mostly have the length their
    /// length character announces and that ends with a "`" or "end" line;
    /// yEnc with line=, size= and name= closed by "=yend"; BinHex with the
    /// full "BinHex 4.0)" marker and its data between two ':'.
    pub(crate) well_formed: bool,
}

/// State of a block [`encoded_blocks`] is reading.
struct OpenBlock {
    b: EncodedBlock,
    /// uuencode: data lines, and those of the announced length.
    lines: usize,
    fit: usize,
    /// uuencode: the last data line was "`" (a zero-length line).
    backtick: bool,
    /// BinHex: the opening ':' was seen.
    colon: bool,
}

impl OpenBlock {
    /// The finished block (None when it decoded to nothing): `closed` is
    /// whether its closing line ("end", "=yend", the second ':') was read.
    fn finish(mut self, closed_by_end: bool) -> Option<EncodedBlock> {
        let b = &mut self.b;
        if b.data.is_empty() {
            return None;
        }
        b.well_formed = match b.kind {
            EncodedKind::Uu => {
                self.lines > 0 && self.fit * 2 > self.lines && (closed_by_end || self.backtick)
            }
            _ => b.well_formed && closed_by_end,
        };
        Some(self.b)
    }
}

/// A uuencoded data line has the length its length character announces
/// (give or take two characters: some encoders add a checksum character,
/// transports strip trailing spaces).
fn uu_line_fits(t: &[u8]) -> bool {
    let Some(&first) = t.first() else {
        return false;
    };
    let n = (first.wrapping_sub(b' ') & 63) as usize;
    let want = 1 + n.div_ceil(3) * 4;
    t.len().abs_diff(want) <= 2
}

/// Put in front of every line Thunderbird would open an attachment at (see
/// [`defang_encoded_lines`]): one space, the smallest change that moves
/// "begin", "=ybegin " or the BinHex marker off column 0. A format=flowed
/// part gets two, as RFC 3676 readers remove one (space-stuffing).
pub(crate) const DEFANG_PREFIX: &[u8] = b" ";

/// The line Thunderbird opens a BinHex attachment at (mimeunty.cpp
/// BINHEX_MAGIC, there "... BinHex 4.0)"; any version here).
const BINHEX_MARKER: &[u8] = b"(This file must be converted with BinHex";

/// Calls `f` with every line of `data` (without its line ending) and the
/// offset it starts at, until `f` returns false. Lines end at LF, CRLF or a
/// bare CR, as in Thunderbird's line buffer (mimebuf.cpp).
fn for_each_line(data: &[u8], mut f: impl FnMut(&[u8], usize) -> bool) {
    let mut i = 0;
    while i < data.len() {
        let j = data[i..]
            .iter()
            .position(|&c| c == b'\n' || c == b'\r')
            .map_or(data.len(), |p| i + p);
        let mut next = j;
        if j < data.len() {
            next = j + 1;
            if data[j] == b'\r' && data.get(next) == Some(&b'\n') {
                next += 1;
            }
        }
        if !f(&data[i..j], i) {
            return;
        }
        i = next;
    }
}

/// "begin 644 name" → name. At least as broad as Thunderbird
/// (MimeUntypedText_uu_begin_line_p): at column 0, "begin", spaces or
/// tabs, three or four octal digits, a space or tab and anything (the
/// name, possibly empty).
fn uu_begin(t: &[u8]) -> Option<String> {
    let r = t.strip_prefix(b"begin")?;
    if !matches!(r.first(), Some(b' ' | b'\t')) {
        return None;
    }
    let r = r.trim_ascii_start();
    let n = r.iter().take_while(|b| (b'0'..=b'7').contains(b)).count();
    if !(3..=4).contains(&n) {
        return None;
    }
    let (&sep, name) = r[n..].split_first()?;
    if sep != b' ' && sep != b'\t' {
        return None;
    }
    Some(crate::mimeproc::header_text(name).trim().to_string())
}

/// A line Thunderbird would open an attachment at, and the name it gives:
/// a uuencode begin line (see [`uu_begin`]), any line starting with
/// "=ybegin " (Thunderbird also wants line=, size= and name=; the name is
/// what follows " name=") or with the BinHex marker.
fn encoded_begin(t: &[u8]) -> Option<(EncodedKind, String)> {
    if let Some(name) = uu_begin(t) {
        return Some((EncodedKind::Uu, name));
    }
    if t.starts_with(b"=ybegin ") {
        let name = t
            .windows(6)
            .position(|w| w == b" name=")
            .map(|i| crate::mimeproc::header_text(&t[i + 6..]).trim().to_string())
            .unwrap_or_default();
        return Some((EncodedKind::Yenc, name));
    }
    t.starts_with(BINHEX_MARKER)
        .then(|| (EncodedKind::BinHex, String::new()))
}

/// Cheap pre-check for [`encoded_begin`] on any line of `data`.
fn may_have_encoded_line(data: &[u8]) -> bool {
    data.windows(5).any(|w| w == b"begin") || data.windows(9).any(|w| w == b"(This fil")
}

/// A line in `data` at which Thunderbird would open a uuencode, yEnc or
/// BinHex attachment (see [`encoded_begin`]).
pub(crate) fn has_encoded_line(data: &[u8]) -> bool {
    if !may_have_encoded_line(data) {
        return false;
    }
    let mut found = false;
    for_each_line(data, |t, _| {
        found = encoded_begin(t).is_some();
        !found
    });
    found
}

/// `data` with `prefix` in front of every line at which Thunderbird would
/// open a uuencode, yEnc or BinHex attachment, and how many lines changed
/// (0: `None`). Nothing else changes. Linear.
pub(crate) fn defang_encoded_lines(data: &[u8], prefix: &[u8]) -> Option<(Vec<u8>, usize)> {
    if !may_have_encoded_line(data) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let (mut last, mut n) = (0, 0);
    for_each_line(data, |t, start| {
        if encoded_begin(t).is_some() {
            if n == 0 {
                out.reserve(data.len() + 16);
            }
            out.extend_from_slice(&data[last..start]);
            out.extend_from_slice(prefix);
            last = start;
            n += 1;
        }
        true
    });
    if n == 0 {
        return None;
    }
    out.extend_from_slice(&data[last..]);
    Some((out, n))
}

/// A line that closes a uuencoded attachment in Thunderbird
/// (MimeUntypedText_uu_end_line_p): one starting with a space, a tab or
/// "end" in any case.
fn uu_end_line(t: &[u8]) -> bool {
    matches!(t.first(), Some(b' ' | b'\t'))
        || t.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(b"end"))
}

fn trim_eol(l: &[u8]) -> &[u8] {
    let l = l.strip_suffix(b"\n").unwrap_or(l);
    l.strip_suffix(b"\r").unwrap_or(l)
}

/// Decodes up to `max` embedded files in `data`, without any guess about
/// whether a block is real: a block opens at every line [`encoded_begin`]
/// recognises and runs to the line that closes it in Thunderbird
/// (uuencode: see [`uu_end_line`]; yEnc: "=yend"; BinHex: the second ':'),
/// the next begin line or the end of the text. Lines are decoded leniently
/// (see [`uu_decode_line`]). A block that decodes to nothing is left out
/// (and does not count against `max`). The offset of the first begin line
/// beyond `max`, if any, comes back too. Linear.
pub(crate) fn encoded_blocks(data: &[u8], max: usize) -> (Vec<EncodedBlock>, Option<usize>) {
    let mut out: Vec<EncodedBlock> = Vec::new();
    let mut more = None;
    if !may_have_encoded_line(data) {
        return (out, more);
    }
    let mut cur: Option<OpenBlock> = None;
    for_each_line(data, |t, start| {
        if let Some((kind, name)) = encoded_begin(t) {
            out.extend(cur.take().and_then(|o| o.finish(false)));
            if out.len() >= max {
                more = Some(start);
                return false;
            }
            let well_formed = match kind {
                EncodedKind::Uu => false,
                EncodedKind::Yenc => [" line=", " size=", " name="]
                    .iter()
                    .all(|k| t.windows(k.len()).any(|w| w == k.as_bytes())),
                EncodedKind::BinHex => {
                    t.starts_with(b"(This file must be converted with BinHex 4.0)")
                }
            };
            let mut b = EncodedBlock {
                kind,
                name,
                data: Vec::new(),
                well_formed,
            };
            if kind == EncodedKind::BinHex {
                b.data.extend_from_slice(t);
                b.data.push(b'\n');
            }
            cur = Some(OpenBlock {
                b,
                lines: 0,
                fit: 0,
                backtick: false,
                colon: false,
            });
            return true;
        }
        let Some(o) = cur.as_mut() else {
            return true;
        };
        match o.b.kind {
            EncodedKind::Uu => {
                if uu_end_line(t) {
                    if t != b"end" {
                        // Thunderbird hands the closing line to the decoder.
                        uu_decode_line(t, &mut o.b.data);
                    }
                    let end = t.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(b"end"));
                    out.extend(cur.take().and_then(|o| o.finish(end)));
                } else {
                    uu_decode_line(t, &mut o.b.data);
                    if !t.is_empty() {
                        o.backtick = t == b"`";
                        if !o.backtick {
                            o.lines += 1;
                            o.fit += usize::from(uu_line_fits(t));
                        }
                    }
                }
            }
            EncodedKind::Yenc => {
                if t.starts_with(b"=yend") {
                    out.extend(cur.take().and_then(|o| o.finish(true)));
                } else if !t.starts_with(b"=ypart ") {
                    y_decode_line(t, &mut o.b.data);
                }
            }
            EncodedKind::BinHex => {
                o.b.data.extend_from_slice(t);
                o.b.data.push(b'\n');
                let mut rest = t;
                if !o.colon {
                    let Some(i) = t.iter().position(|&c| c == b':') else {
                        return true;
                    };
                    o.colon = true;
                    rest = &t[i + 1..];
                }
                if rest.contains(&b':') {
                    out.extend(cur.take().and_then(|o| o.finish(true)));
                }
            }
        }
        true
    });
    if more.is_none() {
        out.extend(cur.and_then(|o| o.finish(false)));
    }
    (out, more)
}

/// Decodes one uuencoded line into `out` as Thunderbird's decoder does
/// (mimeenc.cpp mime_decode_uue_buffer): the length character says how
/// many bytes (capped at what the line holds), characters beyond them are
/// ignored, nothing is range-checked (DEC(c) = (c - ' ') & 077, so
/// lowercase-shifted data decodes the same), and blank and zero-length
/// lines add nothing.
fn uu_decode_line(t: &[u8], out: &mut Vec<u8>) {
    let Some(&first) = t.first() else {
        return;
    };
    let n = ((first.wrapping_sub(b' ') & 63) as usize).min((t.len() - 1) * 3 / 4);
    let v = |c: u8| c.wrapping_sub(b' ') & 63;
    let mut got = 0;
    for ch in t[1..].chunks(4) {
        if got >= n {
            break;
        }
        let mut c = [0u8; 4];
        for (i, x) in c.iter_mut().enumerate() {
            *x = v(*ch.get(i).unwrap_or(&b'`'));
        }
        let bytes = [
            (c[0] << 2) | (c[1] >> 4),
            (c[1] << 4) | (c[2] >> 2),
            (c[2] << 6) | c[3],
        ];
        for &b in bytes.iter().take(n - got) {
            out.push(b);
            got += 1;
        }
    }
}

/// Decodes one yEnc data line into `out`.
fn y_decode_line(t: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < t.len() {
        let mut c = t[i];
        if c == b'=' && i + 1 < t.len() {
            i += 1;
            c = t[i].wrapping_sub(64);
        }
        out.push(c.wrapping_sub(42));
        i += 1;
    }
}

pub fn new_boundary() -> String {
    let mut b = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    format!(
        "secmail-{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    )
}

// ---------------------------------------------------------------------------
// Extraction

/// Rewrite policy (mirrors config.rewrite).
#[derive(Clone, Debug, Default)]
pub struct Options {
    pub keep_inline_images: bool,
    /// Leave (well-formed) multipart/signed messages untouched.
    pub signed_passthrough: bool,
    /// Reject encrypted messages instead of passing them through.
    pub encrypted_reject: bool,
}

/// An attachment removed from the tree.
#[derive(Clone, Debug)]
pub struct Extracted {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

/// What `extract` did.
#[derive(Debug, Default)]
pub struct ExtractResult {
    pub attachments: Vec<Extracted>,
    /// A multipart/signed wrapper was dropped because its content changed.
    pub signature_removed: bool,
    /// "signed" / "encrypted" when policy left the message untouched.
    pub skipped: String,
    /// Lines defanged in kept text parts (uuencode / yEnc / BinHex begin
    /// lines, see [`defang_encoded_lines`]): the message was modified even
    /// when nothing was extracted.
    pub defanged: usize,
    /// A multipart got a new boundary because a line could pass for its
    /// delimiter (see [`CollisionSink`]): the message was modified.
    pub boundary_changed: bool,
    /// Why the whole message was extracted as [`ORIGINAL_NAME`]: its own
    /// structure cannot be told.
    pub whole: Option<&'static str>,
}

/// Name of a message quarantined whole.
pub const ORIGINAL_NAME: &str = "original-message.eml";

/// Why the structure of the message `root` cannot be told (clients would
/// disagree on it), if so.
fn unreadable(root: &Part) -> Option<&'static str> {
    match root.opaque {
        Some(Opaque::Ambiguous) => Some("conflicting duplicate Content-* headers"),
        Some(Opaque::Headers) => Some("too many header fields"),
        Some(_) => Some("too many or too deeply nested parts"),
        None if !root.is_multipart() && root.mt().starts_with("multipart/") => {
            Some("multipart without boundary")
        }
        None => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExtractError {
    Encrypted,
    /// The time allowed was over (see [`extract_until`]).
    TimedOut,
}

fn is_signature_type(mt: &str) -> bool {
    matches!(
        mt,
        "application/pgp-signature"
            | "application/pkcs7-signature"
            | "application/x-pkcs7-signature"
    )
}

/// Largest detached signature kept in a multipart/signed.
const MAX_SIGNATURE: usize = 64 * 1024;

/// The names mail software gives a detached signature (lowercase).
const SIGNATURE_NAMES: [&str; 5] = [
    "smime.p7s",
    "signature.asc",
    // Thunderbird
    "openpgp_signature.asc",
    "openpgp_signature",
    // GpgOL
    "openpgp-digital-signature.asc",
];

/// A detached signature part that may stay in place: a signature media type,
/// nameless or conventionally named ([`SIGNATURE_NAMES`], *.sig — both the Content-Type name and the Content-Disposition filename), not blocked,
/// small, and actually shaped like a signature (an ASCII-armored PGP
/// signature, or a CMS signedData that is detached: no eContent). Anything
/// else in the signature slot is extracted. DLP still text-scans a kept
/// signature ([`signature_text`]), it only does not count as uninspectable.
fn signature_ok(p: &Part, blocked: &dyn Fn(&str) -> bool) -> bool {
    let mt = p.mt();
    if p.is_multipart() || p.opaque.is_some() || !is_signature_type(mt) {
        return false;
    }
    let names_ok = p.safe_names().iter().all(|n| {
        let name = n.to_ascii_lowercase();
        SIGNATURE_NAMES.contains(&name.as_str()) || (name.ends_with(".sig") && name.len() > 4)
    });
    let blocked = |n: &str| blocked(n) || blocked(&n.to_ascii_lowercase());
    if !names_ok || p.blocked_name(&blocked).is_some() {
        return false;
    }
    let body = p.decode_body();
    if body.len() >= MAX_SIGNATURE {
        return false;
    }
    if mt == "application/pgp-signature" {
        body.trim_ascii_start()
            .starts_with(b"-----BEGIN PGP SIGNATURE-----")
            && body.is_ascii()
    } else {
        is_cms_detached_signed(&body)
    }
}

/// Text of a detached signature part for DLP: its decoded body, plus the
/// dearmored packets of a PGP signature, read as lossy UTF-8 (a signature
/// can carry free-form data: notations, certificate fields).
///
/// Binary structure is also walked, so a value is not run together with the
/// length and tag bytes around it (which are often digits): every
/// primitive element of a CMS (BER/DER) signature and every packet and
/// signature subpacket of a PGP signature is emitted on its own line.
pub fn signature_text(p: &Part) -> String {
    let body = p.decode_body();
    let mut t = String::from_utf8_lossy(&body).replace('\0', " ");
    if let Some(b) = dearmor(&body, "PGP SIGNATURE") {
        t.push('\n');
        t.push_str(&String::from_utf8_lossy(&b).replace('\0', " "));
        t.push('\n');
        pgp_strings(&b, &mut t);
    } else {
        t.push('\n');
        ber_strings(&body, 32, &mut t);
    }
    t
}

/// Appends `d` as lossy text on its own line.
fn push_bytes(out: &mut String, d: &[u8]) {
    out.push_str(&String::from_utf8_lossy(d).replace('\0', " "));
    out.push('\n');
}

/// Appends the contents of every primitive BER element in `d` (recursing
/// into constructed ones and into OCTET STRINGs that hold BER, `depth`
/// levels at most), each on its own line; BMPStrings are decoded from
/// UTF-16BE. Undecodable bytes are appended as they are.
fn ber_strings(d: &[u8], depth: usize, out: &mut String) {
    let mut i = 0;
    while i < d.len() {
        let rest = &d[i..];
        let (Some((tag, h, len)), Some(total)) = (ber_header(rest), ber_len(rest, 32)) else {
            return push_bytes(out, rest);
        };
        let content = &rest[h..if len.is_some() { total } else { total - 2 }];
        if tag & 0x20 != 0 && depth > 0 {
            ber_strings(content, depth - 1, out);
        } else if tag == 0x1e {
            let u: Vec<u16> = content
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            out.push_str(&String::from_utf16_lossy(&u));
            out.push('\n');
        } else {
            push_bytes(out, content);
            let nested = content.first().is_some_and(|&t| t & 0x20 != 0)
                && ber_len(content, 32) == Some(content.len());
            if tag == 0x04 && nested && depth > 0 {
                ber_strings(content, depth - 1, out);
            }
        }
        i += total.max(1);
    }
}

/// Appends the body of every OpenPGP packet in `d`, and the data of every
/// subpacket of a signature packet (notations, signer's user ID, ...),
/// each on its own line.
fn pgp_strings(d: &[u8], out: &mut String) {
    let mut i = 0;
    while let Some((tag, hl, len)) = d.get(i..).and_then(pgp_packet) {
        let start = i + hl;
        let Some(end) = len
            .and_then(|n| start.checked_add(n))
            .filter(|&e| e <= d.len())
        else {
            return push_bytes(out, d.get(start..).unwrap_or_default());
        };
        let body = &d[start..end];
        push_bytes(out, body);
        if tag == 2 {
            signature_subpackets(body, out);
        }
        i = end;
    }
    if i < d.len() {
        push_bytes(out, &d[i..]);
    }
}

/// Appends the data of every hashed and unhashed subpacket of a v4/v5/v6
/// signature packet body.
fn signature_subpackets(b: &[u8], out: &mut String) {
    let (count_len, mut i) = match b.first() {
        Some(4) => (2, 4),
        Some(5) | Some(6) => (4, 4),
        _ => return,
    };
    for _ in 0..2 {
        let Some(n) = b.get(i..i + count_len) else {
            return;
        };
        let n = n.iter().fold(0usize, |a, &x| (a << 8) | usize::from(x));
        i += count_len;
        let Some(area) = i.checked_add(n).and_then(|e| b.get(i..e)) else {
            return push_bytes(out, &b[i.min(b.len())..]);
        };
        let mut j = 0;
        while j < area.len() {
            let o = usize::from(area[j]);
            let (hl, sl) = match o {
                0..=191 => (1, o),
                192..=254 => match area.get(j + 1) {
                    Some(&o2) => (2, ((o - 192) << 8) + usize::from(o2) + 192),
                    None => break,
                },
                _ => match area.get(j + 1..j + 5) {
                    Some(x) => (5, u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize),
                    None => break,
                },
            };
            let Some(sp) = (j + hl).checked_add(sl).and_then(|e| area.get(j + hl..e)) else {
                push_bytes(out, &area[j..]);
                break;
            };
            // Type octet, then the data.
            if sp.len() > 1 {
                push_bytes(out, &sp[1..]);
            }
            j += hl + sl;
        }
        i += n;
    }
}

/// A detached signature that is the second child of a multipart/signed
/// (see [`signature_ok`]): signature data, not content.
pub fn is_detached_signature(signed: &Part, idx: usize) -> bool {
    signed.mt() == "multipart/signed"
        && signed.children.len() == 2
        && idx == 1
        && signature_ok(&signed.children[1], &|_| false)
}

/// The PGP/MIME control part (the "Version: 1" application/pgp-encrypted
/// first child of a multipart/encrypted).
pub fn is_pgp_control_part(enc: &Part, idx: usize) -> bool {
    let (mt, params) = enc.media_type();
    let Some(c) = enc.children.get(idx) else {
        return false;
    };
    mt == "multipart/encrypted"
        && idx == 0
        && params
            .get("protocol")
            .map(|p| p.trim().eq_ignore_ascii_case("application/pgp-encrypted"))
            .unwrap_or(false)
        && !c.is_multipart()
        && c.opaque.is_none()
        && c.mt() == "application/pgp-encrypted"
        && c.decode_body().len() < 1024
        && String::from_utf8_lossy(&c.decode_body()).trim() == "Version: 1"
}

/// True only for content that is genuinely opaque ciphertext:
///
/// - PGP/MIME (RFC 3156): multipart/encrypted with
///   protocol="application/pgp-encrypted", exactly an application/pgp-encrypted
///   control part containing "Version: 1" and an application/octet-stream part
///   whose (decoded) body is an ASCII-armored "PGP MESSAGE" that dearmors to
///   PKESK/SKESK packets followed by encrypted data (SEIPD/AEAD/SED), see
///   [`is_pgp_encrypted_packets`] (literal or compressed data does not count);
/// - S/MIME enveloped-data / authEnveloped-data whose decoded body is a CMS
///   ContentInfo with the envelopedData / authEnvelopedData contentType OID
///   directly after the outer SEQUENCE ([`is_cms_enveloped`]) and whose
///   filename, if any, is smime.p7m.
///
/// Anything else claiming to be "encrypted" (pkcs7 signed-data, a text part in
/// a multipart/encrypted, a named executable) is inspected / extracted
/// normally.
pub fn is_opaque_encrypted(p: &Part) -> bool {
    if p.opaque.is_some() {
        return false;
    }
    let (mt, params) = p.media_type();
    match mt.as_str() {
        "multipart/encrypted" => {
            let proto = params
                .get("protocol")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if proto != "application/pgp-encrypted"
                || p.children.len() != 2
                || !p
                    .children
                    .iter()
                    .all(|c| !c.is_multipart() && c.opaque.is_none())
            {
                return false;
            }
            let (ctl, data) = (&p.children[0], &p.children[1]);
            ctl.mt() == "application/pgp-encrypted"
                && String::from_utf8_lossy(&ctl.decode_body()).contains("Version: 1")
                && data.mt() == "application/octet-stream"
                && dearmor_pgp_message(&data.decode_body())
                    .map(|b| is_pgp_encrypted_packets(&b))
                    .unwrap_or(false)
        }
        "application/pkcs7-mime" | "application/x-pkcs7-mime" => {
            let enveloped = params
                .get("smime-type")
                .map(|s| {
                    let s = s.trim().to_ascii_lowercase();
                    s == "enveloped-data" || s == "authenveloped-data"
                })
                .unwrap_or(false);
            let names_ok = p
                .safe_names()
                .iter()
                .all(|n| n.eq_ignore_ascii_case("smime.p7m"));
            !p.is_multipart() && enveloped && names_ok && is_cms_enveloped(&p.decode_body())
        }
        _ => false,
    }
}

/// DER/BER of the envelopedData OID 1.2.840.113549.1.7.3 (tag, length, value).
const OID_ENVELOPED_DATA: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03,
];
/// DER/BER of the signedData OID 1.2.840.113549.1.7.2.
const OID_SIGNED_DATA: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
];
/// DER/BER of the authEnvelopedData OID 1.2.840.113549.1.9.16.1.23.
const OID_AUTH_ENVELOPED_DATA: &[u8] = &[
    0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17,
];

/// The data is a CMS ContentInfo whose contentType (the first element,
/// directly after the outer SEQUENCE header) is envelopedData or
/// authEnvelopedData.
pub fn is_cms_enveloped(d: &[u8]) -> bool {
    cms_content_type_is(d, OID_ENVELOPED_DATA) || cms_content_type_is(d, OID_AUTH_ENVELOPED_DATA)
}

/// One BER element header (single-byte tags): (tag, header length, content
/// length; None for the indefinite form).
fn ber_header(d: &[u8]) -> Option<(u8, usize, Option<usize>)> {
    let tag = *d.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    match *d.get(1)? {
        0x80 => Some((tag, 2, None)),
        n if n < 0x80 => Some((tag, 2, Some(usize::from(n)))),
        n if (0x81..=0x84).contains(&n) => {
            let k = usize::from(n & 0x7f);
            let mut len = 0usize;
            for &b in d.get(2..2 + k)? {
                len = len.checked_mul(256)?.checked_add(usize::from(b))?;
            }
            Some((tag, 2 + k, Some(len)))
        }
        _ => None,
    }
}

/// Encoded length of the BER element at the start of `d` (an indefinite
/// length is resolved by walking to its end-of-contents, `depth` levels
/// at most); None when it does not fit in `d`.
fn ber_len(d: &[u8], depth: usize) -> Option<usize> {
    let (tag, h, len) = ber_header(d)?;
    if let Some(n) = len {
        let end = h.checked_add(n)?;
        return (end <= d.len()).then_some(end);
    }
    if tag & 0x20 == 0 || depth == 0 {
        return None;
    }
    let mut i = h;
    loop {
        let rest = d.get(i..)?;
        if rest.starts_with(&[0, 0]) {
            return Some(i + 2);
        }
        i += ber_len(rest, depth - 1)?;
    }
}

/// (tag, contents) of the BER element at the start of `d`.
fn ber_contents(d: &[u8]) -> Option<(u8, &[u8])> {
    let (tag, h, len) = ber_header(d)?;
    let total = ber_len(d, 32)?;
    let end = if len.is_some() { total } else { total - 2 };
    Some((tag, &d[h..end]))
}

/// The data is a CMS ContentInfo of a *detached* signedData: its
/// encapContentInfo holds the eContentType only, no eContent.
fn is_cms_detached_signed(d: &[u8]) -> bool {
    let detached = || -> Option<bool> {
        let (t, ci) = ber_contents(d)?;
        let rest = ci.strip_prefix(OID_SIGNED_DATA)?;
        if t != 0x30 {
            return None;
        }
        let (t, explicit) = ber_contents(rest)?;
        if t != 0xa0 {
            return None;
        }
        let (t, sd) = ber_contents(explicit)?;
        if t != 0x30 {
            return None;
        }
        // version INTEGER, digestAlgorithms SET, encapContentInfo SEQUENCE.
        let mut i = 0;
        for want in [0x02, 0x31] {
            if ber_header(&sd[i..])?.0 != want {
                return None;
            }
            i += ber_len(&sd[i..], 32)?;
        }
        let (t, eci) = ber_contents(&sd[i..])?;
        if t != 0x30 || ber_header(eci)?.0 != 0x06 {
            return None;
        }
        Some(ber_len(eci, 32)? == eci.len())
    };
    detached().unwrap_or(false)
}

/// The data is a CMS ContentInfo whose contentType (directly after the
/// outer SEQUENCE header) is the encoded `oid`.
fn cms_content_type_is(d: &[u8], oid: &[u8]) -> bool {
    if d.len() < 2 || d[0] != 0x30 {
        return false;
    }
    // Definite short, definite long (1-4 length octets) or indefinite form.
    let hdr = match d[1] {
        0x80 => 2,
        n if n < 0x80 => 2,
        n if (0x81..=0x84).contains(&n) => 2 + usize::from(n & 0x7f),
        _ => return false,
    };
    d.get(hdr..).map(|r| r.starts_with(oid)).unwrap_or(false)
}

/// The binary payload of an ASCII-armored "PGP MESSAGE" block (armor
/// headers and the CRC line skipped), or None when the text is not one.
pub fn dearmor_pgp_message(d: &[u8]) -> Option<Vec<u8>> {
    dearmor(d, "PGP MESSAGE")
}

/// The binary payload of an ASCII-armored block of the given `kind`
/// ("PGP MESSAGE", "PGP SIGNATURE").
fn dearmor(d: &[u8], kind: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let t = std::str::from_utf8(d).ok()?;
    let t = t.trim_start();
    let rest = t.strip_prefix(&format!("-----BEGIN {kind}-----"))?;
    let end = rest.find(&format!("-----END {kind}-----"))?;
    let mut lines = rest[..end].lines();
    // The rest of the BEGIN line must be empty.
    if !lines.next()?.trim().is_empty() {
        return None;
    }
    // Armor headers ("Key: value") up to the first blank line, if any.
    let body: Vec<&str> = lines.collect();
    let start = if body.first().map(|l| l.contains(": ")).unwrap_or(false) {
        body.iter().position(|l| l.trim().is_empty())? + 1
    } else {
        0
    };
    let mut b64 = String::new();
    let mut crc = None;
    for l in &body[start..] {
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        if crc.is_some() {
            return None; // data after the checksum
        }
        match l.strip_prefix('=') {
            Some(c) if c.len() == 4 => crc = Some(c),
            _ => b64.push_str(l),
        }
    }
    let decode = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).ok();
    let out = decode(&b64)?;
    if let Some(c) = crc {
        if decode(c)? != crc24(&out).to_be_bytes()[1..] {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The checksum of ASCII armor (RFC 9580 section 6.1).
fn crc24(b: &[u8]) -> u32 {
    let mut c = 0xB7_04CE;
    for x in b {
        c ^= u32::from(*x) << 16;
        for _ in 0..8 {
            c <<= 1;
            if c & 0x100_0000 != 0 {
                c ^= 0x186_4CFB;
            }
        }
    }
    c & 0xFF_FFFF
}

/// One OpenPGP packet header: (tag, header length, body length; None for
/// an indeterminate / partial length).
fn pgp_packet(d: &[u8]) -> Option<(u8, usize, Option<usize>)> {
    let h = *d.first()?;
    if h & 0x80 == 0 {
        return None;
    }
    if h & 0x40 != 0 {
        // New format.
        let tag = h & 0x3f;
        let l0 = usize::from(*d.get(1)?);
        Some(match l0 {
            0..=191 => (tag, 2, Some(l0)),
            192..=223 => (
                tag,
                3,
                Some(((l0 - 192) << 8) + usize::from(*d.get(2)?) + 192),
            ),
            255 => {
                let b = d.get(2..6)?;
                (
                    tag,
                    6,
                    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize),
                )
            }
            _ => (tag, 2, None), // partial body length
        })
    } else {
        // Old format.
        let tag = (h >> 2) & 0x0f;
        Some(match h & 3 {
            0 => (tag, 2, Some(usize::from(*d.get(1)?))),
            1 => {
                let b = d.get(1..3)?;
                (tag, 3, Some(usize::from(u16::from_be_bytes([b[0], b[1]]))))
            }
            2 => {
                let b = d.get(1..5)?;
                (
                    tag,
                    5,
                    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize),
                )
            }
            _ => (tag, 1, None),
        })
    }
}

/// OpenPGP packets of an encrypted message: one or more PKESK (1) / SKESK
/// (3) session-key packets followed by encrypted data (SEIPD 18, AEAD 20 or
/// legacy SED 9). Literal, compressed or signed data does not count.
pub fn is_pgp_encrypted_packets(d: &[u8]) -> bool {
    let mut i = 0;
    let mut esk = 0;
    while let Some((tag, hl, len)) = d.get(i..).and_then(pgp_packet) {
        match tag {
            1 | 3 => {
                let Some(len) = len else {
                    return false; // ESK packets have definite lengths
                };
                let version = d.get(i + hl);
                if len < 2
                    || !version.is_some_and(|v| {
                        if tag == 1 {
                            matches!(v, 3 | 6)
                        } else {
                            (4..=6).contains(v)
                        }
                    })
                {
                    return false;
                }
                esk += 1;
                i = match i.checked_add(hl + len) {
                    Some(n) if n < d.len() => n,
                    _ => return false,
                };
            }
            9 | 18 | 20 => return esk > 0,
            _ => return false,
        }
    }
    false
}

/// Any entity in the tree carries a blocked name (Content-Disposition
/// filename or Content-Type name) or could not be interpreted (opaque, an
/// unsplit multipart, an invalid Content-Type, or, in an embedded message or a
/// [`Part::headerless_reading`], a boundary collision, see [`CollisionSink`]:
/// whoever opens it may see other parts), or a text/plain leaf, a preamble or an
/// epilogue has a line at which Thunderbird would open a uuencode, yEnc or BinHex attachment (see
/// [`has_encoded_line`]).
fn any_blocked_name(p: &Part, blocked: &dyn Fn(&str) -> bool) -> bool {
    any_blocked_name_in(p, blocked, 0)
}

/// Embedded messages searched for blocked names; deeper ones count as
/// blocked (they cannot be checked).
const MAX_BLOCKED_SEARCH_DEPTH: usize = 3;

fn any_blocked_name_in(p: &Part, blocked: &dyn Fn(&str) -> bool, msg_depth: usize) -> bool {
    if p.blocked_name(blocked).is_some() {
        return true;
    }
    if p.name_parts().is_none()
        || p.hides_parts()
        || match p.headerless_reading() {
            Headerless::None => false,
            Headerless::Unread => true,
            Headerless::Read(r) => {
                msg_depth >= MAX_BLOCKED_SEARCH_DEPTH
                    || !find_collisions(r).is_empty()
                    || any_blocked_name_in(r, blocked, msg_depth + 1)
            }
        }
    {
        return true;
    }
    if p.opaque.is_some()
        || (!p.is_multipart() && (p.mt().starts_with("multipart/") || p.has_invalid_type()))
    {
        return true;
    }
    let frames = [p.preamble.as_deref().unwrap_or_default(), &p.epilogue];
    if frames
        .iter()
        .any(|b| has_encoded_line(b) || paramread::frame_has_part(b))
    {
        return true; // must be defanged (see defang_frames)
    }
    let mt = p.mt();
    if !p.is_multipart() && mt.starts_with("message/") && !is_report_message(mt) {
        // An attached message: its own attachments count too. Software that
        // ignores the transfer encoding (Dovecot) reads the body as it is
        // (without a colon, as base64, it holds no header).
        if msg_depth >= MAX_BLOCKED_SEARCH_DEPTH {
            return true;
        }
        let decoded = p.decode_body();
        let raw = (decoded != p.body && p.body.contains(&b':')).then_some(&p.body);
        return [Some(&decoded), raw].into_iter().flatten().any(|b| {
            // Over the allowance: cannot be checked.
            p.parse_inside(b).is_none_or(|inner| {
                !find_collisions(&inner).is_empty()
                    || any_blocked_name_in(&inner, blocked, msg_depth + 1)
            })
        });
    }
    if !p.is_multipart()
        && p.opaque.is_none()
        && p.is_uuencoded_cte()
        && p.uu_names()
            .iter()
            .all(|n| crate::mimeproc::sanitize_filename(n).is_empty())
    {
        // A uuencoded file whose name cannot be checked.
        return true;
    }
    if !p.is_multipart() && p.opaque.is_none() && mt == "text/plain" {
        // Undecodable text is quarantined whole; a line Thunderbird opens
        // an embedded attachment at (in any reading of the body) must be
        // defanged: either breaks a signature (no passthrough).
        if !p.is_decodable_cte()
            || (is_defang_target(p) && text_views(p).iter().any(|v| has_encoded_line(v)))
        {
            return true;
        }
    }
    p.children
        .iter()
        .any(|c| any_blocked_name_in(c, blocked, msg_depth))
}

/// A multipart/signed with exactly the content part and one acceptable
/// signature part.
fn is_well_formed_signed(p: &Part, blocked: &dyn Fn(&str) -> bool) -> bool {
    p.children.len() == 2 && signature_ok(&p.children[1], blocked)
}

/// Most attachments extracted from one message. Once reached, everything
/// further is gathered into one last, uninspectable blob
/// ([`OVERFLOW_NAME`]), so a hostile message can never turn into an
/// unbounded number of stored objects, rows and jobs.
pub const MAX_ATTACHMENTS: usize = 500;

/// Name of the blob holding everything beyond [`MAX_ATTACHMENTS`] (and
/// uuencoded files beyond the entity budget).
pub const OVERFLOW_NAME: &str = "remaining-attachments.bin";

struct Ctx<'a> {
    opts: &'a Options,
    blocked: &'a dyn Fn(&str) -> bool,
    deadline: Option<Instant>,
    res: ExtractResult,
    /// Entities left in the per-message budget ([`MAX_PARTS`], shared by MIME
    /// entities and uuencoded files).
    budget: usize,
    /// Content beyond [`MAX_ATTACHMENTS`] (one uninspectable blob).
    overflow: Option<Vec<u8>>,
}

impl Ctx<'_> {
    fn timed_out(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// Records an extracted attachment, or appends it to the overflow blob
    /// once [`MAX_ATTACHMENTS`] - 1 are recorded.
    fn push(&mut self, e: Extracted) {
        if self.overflow.is_none() && self.res.attachments.len() + 1 < MAX_ATTACHMENTS {
            self.res.attachments.push(e);
            return;
        }
        let o = self.overflow.get_or_insert_with(Vec::new);
        o.extend_from_slice(
            format!(
                "\r\n----- {} ({}, {} bytes) -----\r\n",
                e.filename,
                e.content_type,
                e.data.len()
            )
            .as_bytes(),
        );
        o.extend_from_slice(&e.data);
    }

    /// Appends raw, undecoded content (uuencoded text beyond the budget) to
    /// the overflow blob.
    fn push_raw(&mut self, data: Vec<u8>) {
        match self.overflow.as_mut() {
            None => self.overflow = Some(data),
            Some(o) => {
                o.extend_from_slice(b"\r\n----- uuencoded remainder -----\r\n");
                o.extend_from_slice(&data);
            }
        }
    }

    fn finish(mut self) -> ExtractResult {
        if let Some(data) = self.overflow.take() {
            self.res.attachments.push(Extracted {
                filename: OVERFLOW_NAME.into(),
                content_type: "application/octet-stream".into(),
                data,
            });
        }
        self.res
    }
}

/// Number of entities in a tree.
fn count_parts(p: &Part) -> usize {
    1 + p.children.iter().map(count_parts).sum::<usize>()
}

/// Removes attachment parts from `root` in place.
pub fn extract(root: &mut Part, opts: &Options) -> Result<ExtractResult, ExtractError> {
    extract_with(root, opts, &|_| false)
}

/// Like [`extract`]; `blocked(sanitized_name)` reports a blocked file
/// extension, and a part the policy would otherwise keep (an inline image, a
/// passed-through encrypted or signed message) is extracted when its name is
/// blocked.
pub fn extract_with(
    root: &mut Part,
    opts: &Options,
    blocked: &dyn Fn(&str) -> bool,
) -> Result<ExtractResult, ExtractError> {
    extract_until(root, opts, blocked, None)
}

/// [`extract_with`] that gives up at `deadline` (`root` is then of no use).
pub fn extract_until(
    root: &mut Part,
    opts: &Options,
    blocked: &dyn Fn(&str) -> bool,
    deadline: Option<Instant>,
) -> Result<ExtractResult, ExtractError> {
    let mut ctx = Ctx {
        opts,
        blocked,
        deadline,
        res: ExtractResult::default(),
        budget: MAX_PARTS.saturating_sub(count_parts(root)),
        overflow: None,
    };
    if is_opaque_encrypted(root) && !any_blocked_name(root, blocked) {
        if opts.encrypted_reject {
            return Err(ExtractError::Encrypted);
        }
        ctx.res.skipped = "encrypted".into();
        let mut res = ctx.finish();
        res.fix_boundaries(root);
        return Ok(res);
    }
    let mt = root.mt().to_string();
    if mt == "multipart/signed"
        && root.opaque.is_none()
        && opts.signed_passthrough
        && is_well_formed_signed(root, blocked)
        && !any_blocked_name(root, blocked)
        && find_collisions(&root.children[0]).is_empty()
    {
        // (A new boundary for the wrapper itself keeps the signature.)
        ctx.res.skipped = "signed".into();
        let mut res = ctx.finish();
        res.fix_boundaries(root);
        return Ok(res);
    }
    if !root.is_multipart() {
        ctx.res.whole = unreadable(root);
        // (One with a blocked name keeps it, and is blocked.)
        if ctx.res.whole.is_some() && !blocked(&extracted_name(root, blocked)) {
            ctx.push(Extracted {
                filename: ORIGINAL_NAME.into(),
                content_type: "message/rfc822".into(),
                data: root.to_bytes(),
            });
            root.make_multipart_mixed();
        } else if is_attachment(root, &ctx) {
            ctx.push(extract_leaf(root, ctx.blocked));
            root.make_multipart_mixed();
        } else {
            defang_text(root, &mut ctx);
        }
        if ctx.timed_out() {
            return Err(ExtractError::TimedOut);
        }
        return Ok(ctx.finish());
    }
    walk(root, &mut ctx)?;
    if ctx.timed_out() {
        return Err(ExtractError::TimedOut);
    }
    if root.is_multipart() && root.children.is_empty() {
        root.make_multipart_mixed();
    }
    // Rewritten or not, no kept line may pass for a delimiter.
    let mut res = ctx.finish();
    res.fix_boundaries(root);
    Ok(res)
}

impl ExtractResult {
    fn fix_boundaries(&mut self, root: &mut Part) {
        if let Some(signature_removed) = fix_boundary_collisions(root) {
            self.boundary_changed = true;
            self.signature_removed |= signature_removed;
        }
    }
}

/// Extracts from multipart `p`; returns whether it changed.
fn walk(p: &mut Part, ctx: &mut Ctx) -> Result<bool, ExtractError> {
    let framed = defang_frames(p, ctx);
    Ok(walk_children(p, ctx)? || framed)
}

/// Treats the preamble and epilogue of multipart `p` (relayed as they are)
/// like the text of a kept text/plain body (see [`defang_text`]): every line
/// Thunderbird would open an embedded file at is defanged, and a decoded copy
/// of each block is extracted. One that looks like a part
/// ([`paramread::frame_has_part`]) is extracted whole. Returns whether one
/// changed.
fn defang_frames(p: &mut Part, ctx: &mut Ctx) -> bool {
    let mut changed = false;
    for (b, name) in [
        (p.preamble.as_deref(), "preamble.txt"),
        (Some(&p.epilogue[..]), "epilogue.txt"),
    ] {
        let Some(b) = b.filter(|b| paramread::frame_has_part(b)) else {
            continue;
        };
        let none = Limits::new(0);
        let limits = p.limits.as_deref().unwrap_or(&none);
        let names = paramread::name_readings(b, limits).unwrap_or_default();
        let blocked = names
            .names
            .iter()
            .chain(&names.parts)
            .map(|n| {
                let n = crate::mimeproc::decode_header(tail_str(n, MAX_RAW_NAME));
                crate::mimeproc::sanitize_filename(&n)
            })
            .find(|n| (ctx.blocked)(n));
        ctx.push(Extracted {
            filename: blocked.unwrap_or_else(|| name.into()),
            content_type: "text/plain".into(),
            data: b.to_vec(),
        });
        changed = true;
    }
    if p.preamble.as_deref().is_some_and(paramread::frame_has_part) {
        p.preamble = None;
    }
    if paramread::frame_has_part(&p.epilogue) {
        p.epilogue = b"\r\n".to_vec();
    }
    for b in [p.preamble.as_mut(), Some(&mut p.epilogue)]
        .into_iter()
        .flatten()
    {
        let Some((text, n)) = defang_encoded_lines(b, DEFANG_PREFIX) else {
            continue;
        };
        let max = ctx.budget.min(MAX_ATTACHMENTS);
        let (blocks, more) = encoded_blocks(b, max);
        ctx.budget = ctx.budget.saturating_sub(blocks.len());
        for f in blocks {
            ctx.push(encoded_copy(f));
        }
        if let Some(off) = more {
            ctx.push_raw(b[off..].to_vec());
        }
        ctx.res.defanged += n;
        *b = text;
        changed = true;
    }
    changed
}

/// [`walk`] after the preamble and epilogue.
fn walk_children(p: &mut Part, ctx: &mut Ctx) -> Result<bool, ExtractError> {
    let mt = p.mt().to_string();
    if mt == "multipart/signed" {
        if p.children.is_empty() {
            return Ok(false);
        }
        let mut kids = std::mem::take(&mut p.children);
        // Keep only the content part and one acceptable signature part; every
        // other child (a smuggled third part, a non-signature or suspicious
        // second part) is removed.
        let keep_n = if kids.len() >= 2 && signature_ok(&kids[1], ctx.blocked) {
            2
        } else {
            1
        };
        let mut changed = false;
        for extra in kids.drain(keep_n..) {
            ctx.push(extract_whole(&extra, ctx.blocked));
            changed = true;
        }
        let content = kids.remove(0);
        let (kept, sub) = process_child(content, ctx)?;
        if !sub && !changed {
            p.children = kept.into_iter().chain(kids).collect();
            return Ok(false);
        }
        ctx.res.signature_removed = true;
        match kept {
            Some(c) if !(c.is_multipart() && c.children.is_empty()) => p.replace_content(c),
            _ => p.children.clear(),
        }
        p.close_end();
        return Ok(true);
    }

    let mut changed = false;
    let mixed = p.mt() == "multipart/mixed";
    let kids = std::mem::take(&mut p.children);
    for (i, c) in kids.into_iter().enumerate() {
        // A text/html leaf after the first part of multipart/mixed is not the
        // message body: clients list it as an attachment (ATT00001.htm) and
        // render it in a browser, so it is quarantined like one (HTML
        // smuggling).
        if mixed && i > 0 && !c.is_multipart() && c.opaque.is_none() && c.mt() == "text/html" {
            ctx.push(extract_leaf(&c, ctx.blocked));
            changed = true;
            continue;
        }
        let (kept, ch) = process_child(c, ctx)?;
        changed |= ch;
        if let Some(k) = kept {
            p.children.push(k);
        }
    }
    if changed {
        p.close_end();
    }
    Ok(changed)
}

/// Processes one child: returns the part to keep (if any) and whether anything
/// was removed.
fn process_child(c: Part, ctx: &mut Ctx) -> Result<(Option<Part>, bool), ExtractError> {
    if ctx.timed_out() {
        return Err(ExtractError::TimedOut);
    }
    if is_opaque_encrypted(&c) {
        // A nested encrypted container cannot be inspected: extract it whole.
        if ctx.opts.encrypted_reject {
            return Err(ExtractError::Encrypted);
        }
        ctx.push(extract_whole(&c, ctx.blocked));
        return Ok((None, true));
    }
    if c.is_multipart() {
        let mut c = c;
        let ch = walk(&mut c, ctx)?;
        if ch && c.is_multipart() && c.children.is_empty() {
            return Ok((None, true)); // drop now-empty container
        }
        return Ok((Some(c), ch));
    }
    if is_attachment(&c, ctx) {
        ctx.push(extract_leaf(&c, ctx.blocked));
        return Ok((None, true));
    }
    let mut c = c;
    let ch = defang_text(&mut c, ctx);
    Ok((Some(c), ch))
}

/// Defangs a kept text/plain leaf (also a part without a Content-Type:
/// Thunderbird looks for embedded files there, not in text/html): every
/// line Thunderbird would open a uuencode, yEnc or BinHex attachment at
/// gets [`DEFANG_PREFIX`] in front of it (see [`defang_encoded_lines`]),
/// the rest of the text is left as it is, and the body is re-encoded in its
/// own transfer encoding (charset untouched). Three readings of the body
/// are searched ([`text_views`]): the decoded bytes, the raw (still
/// encoded) lines, which Thunderbird scans in an untyped part whatever the
/// transfer encoding, and the text in its charset (UTF-7 "+AGI-egin" is
/// "begin" there). When a begin line only shows in the charset reading,
/// the body is rewritten as defanged UTF-8 (quoted-printable). A decoded
/// copy of every non-empty block is extracted as an attachment named from
/// its begin line, within the per-message entity budget (the text beyond
/// it goes undecoded into the overflow blob). Returns true when the body
/// changed. Stops at the deadline (the caller then fails).
fn defang_text(p: &mut Part, ctx: &mut Ctx) -> bool {
    if ctx.timed_out() || !is_defang_target(p) {
        return false;
    }
    let views = text_views(p);
    if ctx.timed_out() || !views.iter().any(|v| has_encoded_line(v)) {
        return false;
    }
    let mut prefix = DEFANG_PREFIX.to_vec();
    if p.media_type()
        .1
        .get("format")
        .is_some_and(|f| f.trim().eq_ignore_ascii_case("flowed"))
    {
        prefix.extend_from_slice(DEFANG_PREFIX);
    }
    // The copies, each once whichever readings show it.
    let max = ctx.budget.min(MAX_ATTACHMENTS);
    let hasher = std::collections::hash_map::RandomState::new();
    let mut seen = std::collections::HashSet::new();
    let mut copies: Vec<EncodedBlock> = Vec::new();
    let mut rest: Option<Vec<u8>> = None;
    for v in &views {
        if ctx.timed_out() {
            return false;
        }
        let (blocks, more) = encoded_blocks(v, max);
        let mut found = Vec::new();
        for b in blocks {
            use std::hash::BuildHasher;
            let h = hasher.hash_one((b.kind as u8, &b.name, &b.data));
            if seen.contains(&h) {
                // Already found in an earlier reading.
                continue;
            }
            found.push(h);
            if copies.len() >= max {
                rest.get_or_insert_with(|| v.clone());
                break;
            }
            copies.push(b);
        }
        seen.extend(found);
        if let (Some(off), None) = (more, &rest) {
            rest = Some(v[off..].to_vec());
        }
    }
    ctx.budget = ctx.budget.saturating_sub(copies.len());
    for b in copies {
        ctx.push(encoded_copy(b));
    }
    if let Some(r) = rest {
        // Beyond the budget: the rest of the text, undecoded, as one blob.
        ctx.push_raw(r);
    }
    if ctx.timed_out() {
        return false;
    }
    let decoded = &views[0];
    let (text, mut n) = defang_encoded_lines(decoded, &prefix).unwrap_or((decoded.clone(), 0));
    let utf8 = p
        .charset_texts(&text)
        .into_iter()
        .find(|t| t.as_bytes() != text.as_slice() && has_encoded_line(t.as_bytes()));
    match utf8 {
        Some(t) => {
            // Only the charset reading opens an attachment: rewritten as
            // the defanged text in UTF-8.
            let (t, m) =
                defang_encoded_lines(t.as_bytes(), &prefix).unwrap_or_else(|| (t.into_bytes(), 0));
            n = m;
            let (mt, mut params) = p.media_type();
            params.insert("charset".into(), "utf-8".into());
            p.set_header("Content-Type", &format_media_type(&mt, &params));
            p.set_header("Content-Transfer-Encoding", "quoted-printable");
            p.body = encode_qp_safe(&t);
        }
        None => {
            p.body = match p.cte().as_str() {
                "base64" => encode_base64_lines(&text),
                "quoted-printable" => encode_qp_safe(&text),
                // 7bit, 8bit, binary, none: the decoded body is the body.
                _ => text,
            };
        }
    }
    // The raw lines too (a quoted-printable soft break can put a begin
    // line at column 0 of the encoded text).
    if let Some((b, m)) = defang_encoded_lines(&p.body, &prefix) {
        p.body = b;
        n += m;
    }
    if n == 0 {
        // Only raw lines of a re-encoded body (gone with the re-encoding).
        n = views[1..].iter().filter(|v| has_encoded_line(v)).count();
    }
    p.has_sep = true;
    p.touch(); // the body changed
    ctx.res.defanged += n;
    true
}

/// A kept leaf [`defang_text`] works on: text/plain (or untyped) in a
/// transfer encoding it decodes, not uuencode (that is an attachment).
fn is_defang_target(p: &Part) -> bool {
    !p.is_multipart()
        && p.opaque.is_none()
        && !p.is_uuencoded_cte()
        && p.is_decodable_cte()
        && p.mt() == "text/plain"
}

/// The readings of a text leaf's body searched for embedded files: the
/// decoded bytes first, then the raw body when the transfer encoding is not
/// the identity, then the text in its charset when it differs from the
/// decoded bytes (both the BOM-directed and the label-directed reading when
/// a byte-order mark makes them differ, see [`Part::charset_texts`]).
pub(crate) fn text_views(p: &Part) -> Vec<Vec<u8>> {
    let decoded = p.decode_body();
    let mut views = Vec::with_capacity(3);
    if decoded != p.body {
        views.push(p.body.clone());
    }
    for t in p.charset_texts(&decoded) {
        if t.as_bytes() != decoded.as_slice() {
            views.push(t.into_bytes());
        }
    }
    views.insert(0, decoded);
    views
}

/// The quarantined copy of an embedded file, named from its begin line
/// (sanitized like any filename, so "invoice.exe ." is invoice.exe for the
/// blocked-extension check).
fn encoded_copy(b: EncodedBlock) -> Extracted {
    let mut filename = crate::mimeproc::sanitize_filename(&b.name);
    let mut content_type = "application/octet-stream";
    if b.kind == EncodedKind::BinHex {
        filename = "attachment.hqx".into();
        content_type = "application/mac-binhex40";
    } else if filename.is_empty() {
        filename = "attachment.bin".into();
    }
    Extracted {
        filename,
        content_type: content_type.into(),
        data: b.data,
    }
}

/// Base64 in CRLF-terminated lines of 76 characters.
fn encode_base64_lines(b: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let enc = base64::engine::general_purpose::STANDARD.encode(b);
    let mut out = Vec::with_capacity(enc.len() + enc.len() / 38 + 2);
    for chunk in enc.as_bytes().chunks(76) {
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// [`encode_qp`], with a '-', 'b' or '(' at the start of any encoded line
/// (after a hard or a soft line break) hex-encoded ("=2D", "=62", "=28";
/// '=' is always "=3D"), so no raw line of the body can be taken for a
/// multipart boundary or open an embedded file (uuencode "begin", yEnc
/// "=ybegin", the BinHex marker). Lines stay within 76 characters.
fn encode_qp_safe(b: &[u8]) -> Vec<u8> {
    encode_qp_with(b, true)
}

fn is_raster_image(mt: &str) -> bool {
    matches!(
        mt,
        "image/png"
            | "image/jpeg"
            | "image/jpg"
            | "image/pjpeg"
            | "image/gif"
            | "image/webp"
            | "image/bmp"
            | "image/x-ms-bmp"
    )
}

/// The decoded content is structurally a picture of the declared raster
/// type, beyond its magic bytes: a valid header with non-zero dimensions
/// and, where the format has one, its end marker (PNG IHDR + IEND, JPEG
/// SOFn + EOI, GIF logical screen descriptor + trailer, BMP DIB header,
/// WebP VP8/VP8L/VP8X chunk).
fn raster_image_ok(mt: &str, d: &[u8]) -> bool {
    let be32 = |i: usize| u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
    let le16 = |i: usize| u32::from(d[i]) | u32::from(d[i + 1]) << 8;
    let le32 = |i: usize| u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
    let tail = |m: &[u8], within: usize| {
        let t = &d[d.len().saturating_sub(within)..];
        t.windows(m.len()).any(|w| w == m)
    };
    match mt {
        "image/png" => {
            d.len() >= 8 + 25 + 12
                && d.starts_with(b"\x89PNG\r\n\x1a\n")
                && be32(8) == 13
                && &d[12..16] == b"IHDR"
                && be32(16) > 0
                && be32(20) > 0
                && tail(b"IEND", 64)
        }
        "image/jpeg" | "image/jpg" | "image/pjpeg" => jpeg_ok(d),
        "image/gif" => {
            d.len() > 6 + 7
                && (d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a"))
                && le16(6) > 0
                && le16(8) > 0
                && gif_blocks_ok(d)
        }
        "image/webp" => {
            d.len() >= 30
                && &d[..4] == b"RIFF"
                && &d[8..12] == b"WEBP"
                && le32(4) >= 22
                && match &d[12..16] {
                    b"VP8 " => {
                        d[23..26] == [0x9D, 0x01, 0x2A]
                            && le16(26) & 0x3FFF > 0
                            && le16(28) & 0x3FFF > 0
                    }
                    b"VP8L" => d[20] == 0x2F,
                    b"VP8X" => true,
                    _ => false,
                }
        }
        "image/bmp" | "image/x-ms-bmp" => {
            if d.len() < 26 || !d.starts_with(b"BM") {
                return false;
            }
            match le32(14) {
                12 => le16(18) > 0 && le16(20) > 0,
                40 | 52 | 56 | 108 | 124 => {
                    d.len() >= 30 && le32(18) as i32 != 0 && le32(22) as i32 != 0
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// The JPEG's marker structure is valid from SOI to EOI: length-prefixed
/// segments, a frame header (SOFn, non-zero dimensions) before the first
/// scan, entropy-coded data after each SOS (stuffed 0xFF00 bytes and RSTn
/// markers), more segments between scans (progressive), then EOI. Data
/// after EOI is allowed (Samsung SEFT trailers, Motion Photo videos, MPF
/// secondary images). A JPEG/script polyglot with a valid structure still
/// has to pass the name checks.
fn jpeg_ok(d: &[u8]) -> bool {
    if !d.starts_with(b"\xFF\xD8\xFF") {
        return false;
    }
    let be16 = |i: usize| usize::from(d[i]) << 8 | usize::from(d[i + 1]);
    let mut frame = false;
    let mut i = 2;
    loop {
        // A marker: fill bytes, then its code.
        if d.get(i) != Some(&0xFF) {
            return false;
        }
        while d.get(i) == Some(&0xFF) {
            i += 1;
        }
        let Some(&m) = d.get(i) else {
            return false;
        };
        i += 1;
        match m {
            0xD9 => return frame,
            0xD8 | 0x00 => return false,
            0x01 | 0xD0..=0xD7 => continue, // TEM / RSTn: no length
            _ => {}
        }
        if i + 2 > d.len() {
            return false;
        }
        let len = be16(i);
        if len < 2 || i + len > d.len() {
            return false;
        }
        if matches!(m, 0xC0..=0xCF) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
            if len < 8 || be16(i + 3) == 0 || be16(i + 5) == 0 {
                return false;
            }
            frame = true;
        }
        i += len;
        if m == 0xDA {
            if !frame {
                return false; // scan data before any frame header
            }
            // Entropy-coded data up to the next marker that is not a
            // stuffed byte or a restart marker.
            loop {
                let Some(k) = d[i..].iter().position(|&b| b == 0xFF) else {
                    return false;
                };
                i += k;
                match d.get(i + 1) {
                    Some(0x00 | 0xD0..=0xD7) => i += 2,
                    Some(_) => break,
                    None => return false,
                }
            }
        }
    }
}

/// The GIF's block stream after the logical screen descriptor is well
/// formed: (global colour table,) extensions and images made of
/// length-prefixed sub-blocks, at least one image, then the trailer
/// (only padding after it).
fn gif_blocks_ok(d: &[u8]) -> bool {
    let table = |flags: u8| {
        if flags & 0x80 != 0 {
            3usize << ((flags & 7) + 1)
        } else {
            0
        }
    };
    // Skips data sub-blocks starting at `i`; the index after the terminator.
    let sub_blocks = |mut i: usize| -> Option<usize> {
        loop {
            let n = *d.get(i)? as usize;
            i += 1 + n;
            if n == 0 {
                return Some(i);
            }
        }
    };
    let mut i = 13 + table(d[10]);
    let mut images = 0;
    loop {
        match d.get(i) {
            Some(0x21) => match d.get(i + 1).and_then(|_| sub_blocks(i + 2)) {
                Some(j) => i = j,
                None => return false,
            },
            Some(0x2C) => {
                let Some(&flags) = d.get(i + 9) else {
                    return false;
                };
                // Descriptor, local colour table, LZW minimum code size.
                match sub_blocks(i + 10 + table(flags) + 1) {
                    Some(j) => {
                        i = j;
                        images += 1;
                    }
                    None => return false,
                }
            }
            Some(0x3B) => return images > 0 && d[i + 1..].iter().all(|&b| b == 0),
            _ => return false,
        }
    }
}

fn has_raster_ext(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"]
        .iter()
        .any(|e| n.ends_with(e))
}

/// Extensions no section of an inline image's name may end in, whatever the
/// configured list of blocked ones.
const PROGRAM_EXTS: [&str; 18] = [
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "js", "jse", "vbs", "vbe", "wsf", "wsh",
    "hta", "msi", "lnk", "cpl", "jar",
];

/// message/* types that are reports or headers only (no attachments of their
/// own) and stay inline.
fn is_report_message(mt: &str) -> bool {
    matches!(
        mt,
        "message/delivery-status"
            | "message/disposition-notification"
            | "message/rfc822-headers"
            | "message/global-delivery-status"
            | "message/global-disposition-notification"
            | "message/global-headers"
    )
}

fn is_attachment(p: &Part, ctx: &Ctx) -> bool {
    let mt = p.mt().to_string();
    if p.opaque.is_some() || mt.starts_with("multipart/") {
        return true; // opaque, or an unsplit multipart (no boundary)
    }
    if p.hides_parts()
        || match p.headerless_reading() {
            Headerless::None => false,
            Headerless::Unread => true,
            Headerless::Read(r) => is_attachment(r, ctx),
        }
    {
        return true;
    }
    if p.is_uuencoded_cte() {
        return true; // a file, named on its begin line or not
    }
    if mt == "text/plain" && !p.is_decodable_cte() {
        // Text this gateway cannot decode (an unknown transfer encoding)
        // cannot be checked for embedded files: fails closed.
        return true;
    }
    if p.is_attachment_disposition() {
        return true;
    }
    // A headers-only report type that carries a body after its header block
    // (an embedded message in disguise) is extracted like a message.
    let headers_with_body = || {
        if !mt.ends_with("-headers") {
            return false;
        }
        let d = p.decode_body();
        let b = crlf(&d);
        let b = b.trim_ascii_start();
        match b.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(i) => !b[i + 4..].trim_ascii().is_empty(),
            None => false,
        }
    };
    if mt.starts_with("message/") && (!is_report_message(&mt) || headers_with_body()) {
        return true; // forwarded mails / news may carry their own attachments
    }
    let name = p.filename();
    if ctx.opts.keep_inline_images && is_raster_image(&mt) && p.header("content-id").is_some() {
        // Every name (CD filename and CT name, each as both a quote-aware
        // and a naive parser reads it) must be a raster name, the readings
        // must agree, and the body must really be such a picture.
        if !p.names_disagree()
            && p.safe_names()
                .iter()
                .all(|n| has_raster_ext(n) && !(ctx.blocked)(n))
            // A section of a cut name says nothing by itself, unless it reads
            // as the name of a program (filename*0="evil.exe"; filename*1=".png").
            && p.name_parts().is_some_and(|parts| {
                !parts
                    .iter()
                    .any(|n| PROGRAM_EXTS.contains(&name_ext(n).as_str()) || (ctx.blocked)(n))
            })
            && raster_image_ok(&mt, &p.decode_body())
        {
            return false;
        }
    }
    // Any name (CD filename or CT name, in any reading) makes it a file to
    // clients, whichever one a client shows.
    if !name.is_empty() || !p.safe_names().is_empty() || p.may_have_name() {
        return true;
    }
    if mt.starts_with("text/") || mt.starts_with("message/") {
        return false;
    }
    true // nameless non-text leaves (signature parts outside multipart/signed too)
}

/// The name an extracted entity is stored under: a blocked one if any of
/// its names is (so the blocked-extension gate sees it whichever name a
/// client uses), else its filename, else any other name it carries.
fn extracted_name(p: &Part, blocked: &dyn Fn(&str) -> bool) -> String {
    if let Some(n) = p.blocked_name(blocked) {
        return n;
    }
    let f = p.filename();
    if !crate::mimeproc::sanitize_filename(&f).is_empty() {
        return f;
    }
    p.safe_names().first().cloned().unwrap_or_default()
}

fn extract_leaf(p: &Part, blocked: &dyn Fn(&str) -> bool) -> Extracted {
    let mt = p.mt().to_string();
    let whole = p.opaque.is_some() || p.is_multipart() || mt.starts_with("multipart/");
    let mut name = extracted_name(p, blocked);
    if name.is_empty() {
        name = if p.opaque.is_some() {
            "uninspectable.eml".into()
        } else if mt.starts_with("message/") || whole {
            "forwarded-message.eml".into()
        } else {
            format!("attachment{}", ext_for(&mt))
        };
    }
    let data = if whole { p.to_bytes() } else { p.decode_body() };
    let content_type = if p.opaque.is_some() {
        "message/rfc822".into()
    } else {
        mt
    };
    Extracted {
        filename: crate::mimeproc::sanitize_filename(&name),
        content_type,
        data,
    }
}

/// Extracts a whole entity (leaf or container) as one attachment.
fn extract_whole(p: &Part, blocked: &dyn Fn(&str) -> bool) -> Extracted {
    if !p.is_multipart() {
        return extract_leaf(p, blocked);
    }
    let mt = p.mt().to_string();
    let mut name = extracted_name(p, blocked);
    if name.is_empty() {
        name = "attachment.eml".into();
    }
    Extracted {
        filename: crate::mimeproc::sanitize_filename(&name),
        content_type: mt,
        data: p.to_bytes(),
    }
}

fn ext_for(mt: &str) -> &'static str {
    match mt {
        "application/pdf" => ".pdf",
        "application/zip" => ".zip",
        "image/png" => ".png",
        "image/jpeg" => ".jpg",
        "image/gif" => ".gif",
        "text/calendar" => ".ics",
        "text/html" => ".html",
        "application/msword" => ".doc",
        "application/pkcs7-mime" | "application/x-pkcs7-mime" => ".p7m",
        _ => ".bin",
    }
}

// ---------------------------------------------------------------------------
// Banner

/// Text and HTML renderings of the download banner.
#[derive(Clone, Debug, Default)]
pub struct Banner {
    pub text: String,
    pub html: String,
}

/// Appends the banner to the text/plain and text/html bodies a client
/// displays (see [`find_bodies`]). A body that cannot be rewritten without
/// loss (see [`banner_target_text`]), or that is signed content, while the
/// other one could is wrapped in place as multipart/mixed [the body
/// unchanged, a banner part of its type in UTF-8] (see
/// [`banner_wrap_target`]), so every view shows the banner. With no
/// displayed body, or none that could be rewritten, a new banner part is
/// added ([`add_banner_part`]): a text part no view displays (an inline
/// text/plain beside the body, say) never gets the banner, which would
/// show it a second time.
pub fn insert_banner(root: &mut Part, b: &Banner) {
    let mut plain: Option<Vec<usize>> = None;
    let mut html: Option<Vec<usize>> = None;
    find_bodies(root, &mut Vec::new(), &mut plain, &mut html);
    let ok_plain = plain.as_ref().is_some_and(|path| {
        signed_ancestor(root, path).is_none()
            && append_to_text(node_mut(root, path), &b.text, false)
    });
    let ok_html = html.as_ref().is_some_and(|path| {
        signed_ancestor(root, path).is_none() && append_to_text(node_mut(root, path), &b.html, true)
    });
    if !(ok_plain || ok_html) {
        add_banner_part(root, b);
    } else {
        for path in [&plain, &html].into_iter().flatten() {
            if signed_ancestor(root, path).is_none() {
                root.close_ends(path);
            }
        }
        // At most one of the two is refused here, and its wrap target
        // holds no other body, so the paths stay valid.
        if let (Some(path), false) = (&plain, ok_plain) {
            let t = banner_wrap_target(root, path);
            let banner = leaf("text/plain; charset=utf-8", &format!("{}\r\n", b.text));
            wrap_with(node_mut(root, &t), banner, t.is_empty());
        }
        if let (Some(path), false) = (&html, ok_html) {
            let t = banner_wrap_target(root, path);
            let banner = leaf(
                "text/html; charset=utf-8",
                &format!("<html><body>{}</body></html>\r\n", b.html),
            );
            wrap_with(node_mut(root, &t), banner, t.is_empty());
        }
    }
    // The banner changes no part inside a multipart/signed (find_bodies
    // skips them) and extract already fixed the collisions its rewrite made,
    // so no signature is removed here in practice (the notice is already in
    // the banner).
    let removed = fix_boundary_collisions(root);
    debug_assert!(
        removed != Some(true),
        "insert_banner removed a signature extract did not announce"
    );
}

fn node<'a>(root: &'a Part, path: &[usize]) -> &'a Part {
    path.iter().fold(root, |n, &i| &n.children[i])
}

fn trim_content_id(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_prefix('<').unwrap_or(s);
    s.strip_suffix('>').unwrap_or(s).trim()
}

/// Index of the root of multipart/related `p` (RFC 2387): the child whose
/// Content-ID the start parameter names, else the first one.
fn related_root_index(p: &Part) -> usize {
    let (_, params) = p.media_type();
    let start = params.get("start").map_or("", |s| trim_content_id(s));
    if !start.is_empty() {
        if let Some(i) = p.children.iter().position(|c| {
            c.header("content-id")
                .is_some_and(|id| trim_content_id(&id) == start)
        }) {
            return i;
        }
    }
    0
}

/// `path` lifted through every multipart/related it is the root of: that
/// related is what its parent displays.
fn displayed_node<'a>(root: &Part, mut path: &'a [usize]) -> &'a [usize] {
    while let Some((&last, up)) = path.split_last() {
        let parent = node(root, up);
        if parent.mt() != "multipart/related" || related_root_index(parent) != last {
            break;
        }
        path = up;
    }
    path
}

/// Path of the outermost multipart/signed the node at `path` is inside.
fn signed_ancestor<'a>(root: &Part, path: &'a [usize]) -> Option<&'a [usize]> {
    let mut n = root;
    for (k, &i) in path.iter().enumerate() {
        if n.mt() == "multipart/signed" {
            return Some(&path[..k]);
        }
        n = &n.children[i];
    }
    None
}

/// The node to wrap with a banner of its own for the refused displayed
/// body at `body` (see [`find_bodies`]): the body, or the outermost
/// multipart/signed it is the content of (which stays intact), lifted
/// through the multipart/related it is the root of (so the related keeps
/// its root, start and type). The parent displays that node, so it
/// displays the banner beside it.
fn banner_wrap_target(root: &Part, body: &[usize]) -> Vec<usize> {
    let t = signed_ancestor(root, body).unwrap_or(body);
    displayed_node(root, t).to_vec()
}

/// Invariant of a relayed tree: no line can pass for a delimiter it is not
/// (see [`CollisionSink`]; a client could take it for one and see a part the
/// gateway never inspected). A multipart whose boundary collides gets a fresh
/// one. A new boundary inside the signed content of a multipart/signed breaks
/// its signature: that wrapper (and every multipart/signed around it) is
/// first replaced by its content, as [`walk`] does when content changes.
/// Returns whether a signature was removed so; `None` when nothing collided.
pub(crate) fn fix_boundary_collisions(root: &mut Part) -> Option<bool> {
    let (mut changed, mut removed) = (false, false);
    for _ in 0..8 {
        let hits = find_collisions(root);
        if hits.is_empty() {
            break;
        }
        changed = true;
        // multipart/signed proper ancestors of the multiparts to change.
        let mut signed: Vec<Vec<usize>> = Vec::new();
        for path in &hits {
            for k in 0..path.len() {
                let anc = &path[..k];
                if node_mut(root, anc).mt() == "multipart/signed"
                    && !signed.iter().any(|s| s == anc)
                {
                    signed.push(anc.to_vec());
                }
            }
        }
        if !signed.is_empty() {
            // Deepest first: unwrapping one leaves the paths of its
            // ancestors as they are.
            signed.sort_by_key(|s| std::cmp::Reverse(s.len()));
            for s in signed {
                let n = node_mut(root, &s);
                if n.children.is_empty() {
                    continue;
                }
                let c = n.children.remove(0);
                n.replace_content(c);
                n.close_end();
            }
            removed = true;
            continue; // the paths changed: look again
        }
        for path in hits {
            let n = node_mut(root, &path);
            let b = new_boundary();
            let (mt, mut params) = n.media_type();
            if !parse_params(&n.header("content-type").unwrap_or_default())
                .1
                .contains_key("charset")
            {
                params.remove("charset"); // the default
            }
            params.insert("boundary".into(), b.clone());
            let mut ct = format_media_type(&mt, &params);
            if paramread::delimiters(ct.as_bytes(), &b).ambiguous {
                ct = format!("{mt}; boundary=\"{b}\""); // odd parameters
            }
            n.set_header("Content-Type", &ct);
            n.boundary = Some(b);
            n.close_end();
        }
    }
    changed.then_some(removed)
}

/// Paths of the multiparts in the tree whose boundary collides with a line
/// (see [`CollisionSink`]).
fn find_collisions(root: &Part) -> Vec<Vec<usize>> {
    fn paths(
        p: &Part,
        path: &mut Vec<usize>,
        n: &mut usize,
        hits: &std::collections::BTreeSet<usize>,
        out: &mut Vec<Vec<usize>>,
    ) {
        if !p.is_multipart() || p.verbatim {
            return;
        }
        if hits.contains(n) {
            out.push(path.clone());
        }
        *n += 1; // numbered as CollisionSink::open does
        for (i, c) in p.children.iter().enumerate() {
            path.push(i);
            paths(c, path, n, hits, out);
            path.pop();
        }
    }
    if !root.is_multipart() {
        return Vec::new();
    }
    let mut sink = CollisionSink::default();
    root.write(&mut sink);
    let mut out = Vec::new();
    if !sink.hits.is_empty() {
        paths(root, &mut Vec::new(), &mut 0, &sink.hits, &mut out);
    }
    out
}

fn node_mut<'a>(root: &'a mut Part, path: &[usize]) -> &'a mut Part {
    let mut n = root;
    for &i in path {
        n = &mut n.children[i];
    }
    n
}

/// Sets the paths of the text/plain and text/html leaves a client displays
/// that are not attachments. A leaf is displayed when every step from the
/// root to it is one a client shows: the first child of a multipart/mixed
/// (or of any other multipart, multipart/signed included), the root of a
/// multipart/related ([`related_root_index`]) or any child of a
/// multipart/alternative. Of the alternatives, the last one holding a body
/// of the type is taken, as clients prefer the last alternative they can
/// show. Encrypted content is not looked into.
fn find_bodies(
    p: &Part,
    path: &mut Vec<usize>,
    plain: &mut Option<Vec<usize>>,
    html: &mut Option<Vec<usize>>,
) {
    let mt = p.mt().to_string();
    if p.is_multipart() {
        if mt == "multipart/encrypted" || p.children.is_empty() {
            return;
        }
        let mut next = |i: usize, plain: &mut Option<Vec<usize>>, html: &mut Option<Vec<usize>>| {
            path.push(i);
            find_bodies(&p.children[i], path, plain, html);
            path.pop();
        };
        match mt.as_str() {
            "multipart/alternative" => {
                for i in (0..p.children.len()).rev() {
                    next(i, plain, html);
                }
            }
            "multipart/related" => next(related_root_index(p), plain, html),
            _ => next(0, plain, html),
        }
        return;
    }
    if p.is_attachment_disposition() {
        return;
    }
    match mt.as_str() {
        "text/plain" if plain.is_none() => *plain = Some(path.clone()),
        "text/html" if html.is_none() => *html = Some(path.clone()),
        _ => {}
    }
}

/// Labels of US-ASCII (encoding_rs reads them as windows-1252).
const ASCII_LABELS: [&str; 11] = [
    "us-ascii",
    "ascii",
    "us",
    "ansi_x3.4-1968",
    "ansi_x3.4-1986",
    "iso646-us",
    "iso_646.irv:1991",
    "iso-ir-6",
    "cp367",
    "ibm367",
    "csascii",
];

/// `data` decoded exactly in the charset `label` names (aliases as in
/// [`crate::mimeproc::charset_label`]): None for a label encoding_rs does
/// not know, a replacement encoding (ISO-2022-KR, HZ-GB-2312, ...: the
/// whole text would be one U+FFFD), any malformed sequence, or non-ASCII
/// bytes under a US-ASCII label.
///
/// Byte-order marks: under a UTF-16 label a UTF-16 BOM decides the byte
/// order and is dropped (RFC 2781; `charset=utf-16` with FE FF is
/// big-endian). Bare UTF-16 labels (`utf-16`, `unicode`, `ucs-2`, ...)
/// without a BOM are None: RFC 2781 reads them big-endian, WHATWG decoders
/// little-endian, so what the recipient sees is not known. A BOM of another
/// encoding than the label's (e.g. FF FE under windows-1252, which a
/// BOM-sniffing client shows as UTF-16) is None too.
fn decode_exact(label: &str, data: &[u8]) -> Option<String> {
    use encoding_rs::{Encoding, REPLACEMENT, UTF_16BE, UTF_16LE};
    let label = crate::mimeproc::charset_label(label);
    if ASCII_LABELS.iter().any(|l| label.eq_ignore_ascii_case(l)) {
        return data
            .is_ascii()
            .then(|| String::from_utf8_lossy(data).into_owned());
    }
    let enc = Encoding::for_label(label.as_bytes())?;
    if enc == REPLACEMENT {
        return None;
    }
    let bom = Encoding::for_bom(data);
    let (enc, data) = if enc == UTF_16LE || enc == UTF_16BE {
        match bom {
            Some((b, n)) if b == UTF_16LE || b == UTF_16BE => (b, &data[n..]),
            Some(_) => return None,
            None if !(label.eq_ignore_ascii_case("utf-16le")
                || label.eq_ignore_ascii_case("utf-16be")
                || label.eq_ignore_ascii_case("unicodefffe")) =>
            {
                return None
            }
            None => (enc, data),
        }
    } else {
        if bom.is_some_and(|(b, _)| b != enc) {
            return None;
        }
        (enc, data)
    };
    enc.decode_without_bom_handling_and_without_replacement(data)
        .map(|t| t.into_owned())
}

/// The charset an HTML document declares in a `<meta charset=...>` or
/// `<meta http-equiv="Content-Type" content="...; charset=...">` tag within
/// its first 1024 bytes.
fn html_meta_charset(data: &[u8]) -> Option<String> {
    let r = html_meta_charsets(data, 1024).into_iter().next()?;
    Some(String::from_utf8_lossy(&data[r]).into_owned())
}

/// The byte ranges of the charset values the `<meta>` tags within the
/// first `limit` bytes of an HTML document declare (see
/// [`html_meta_charset`]), in order.
fn html_meta_charsets(data: &[u8], limit: usize) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    let head = data[..data.len().min(limit)].to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = head[from..].windows(5).position(|w| w == b"<meta") {
        let start = from + i + 5;
        let end = head[start..]
            .iter()
            .position(|&c| c == b'>')
            .map_or(head.len(), |e| start + e);
        let tag = &head[start..end];
        let mut at = 0;
        while let Some(k) = tag[at..].windows(7).position(|w| w == b"charset") {
            let mut j = at + k + 7;
            at = j;
            while tag.get(j).is_some_and(u8::is_ascii_whitespace) {
                j += 1;
            }
            if tag.get(j) != Some(&b'=') {
                continue;
            }
            j += 1;
            while tag
                .get(j)
                .is_some_and(|c| c.is_ascii_whitespace() || matches!(c, b'"' | b'\''))
            {
                j += 1;
            }
            let n = tag[j..]
                .iter()
                .take_while(|c| !c.is_ascii_whitespace() && !b"\"';>/".contains(c))
                .count();
            if n > 0 {
                out.push(start + j..start + j + n);
            }
            at = j + n;
        }
        from = end;
    }
    out
}

/// `html` (rewritten as UTF-8) with every `<meta>` charset declaration in
/// its head ([`html_meta_charsets`]; a UTF-8 text can be up to three times
/// as long as the original bytes, so the first 3 KiB) changed to "utf-8",
/// so the document no longer contradicts its new MIME charset.
fn html_meta_to_utf8(html: &str) -> String {
    let mut out = html.to_string();
    for r in html_meta_charsets(html.as_bytes(), 3 * 1024)
        .into_iter()
        .rev()
    {
        if html.is_char_boundary(r.start) && html.is_char_boundary(r.end) {
            out.replace_range(r, "utf-8");
        }
    }
    out
}

/// The text of a body part the banner may be appended to, decoded exactly
/// (see [`decode_exact`]) in its declared charset; without one, as UTF-8
/// (pure ASCII included) or, for HTML, a UTF-8 `<meta>` declaration. None
/// when the text cannot be read without loss: the part is then left
/// byte-identical and the banner goes into a part of its own.
fn banner_target_text(p: &Part, is_html: bool) -> Option<String> {
    if p.opaque.is_some() || p.is_multipart() || !p.is_decodable_cte() || p.is_uuencoded_cte() {
        return None;
    }
    let data = p.decode_body();
    // The declared charset ([`Part::media_type`] defaults it to US-ASCII).
    let declared = parse_params(&p.header("content-type").unwrap_or_default())
        .1
        .remove("charset")
        .filter(|c| !c.trim().is_empty());
    if let Some(cs) = declared {
        return decode_exact(&cs, &data);
    }
    if is_html {
        if let Some(cs) = html_meta_charset(&data) {
            // The rewritten part is labelled UTF-8 while the tag stays:
            // only a UTF-8 declaration agrees with that.
            let enc = crate::mimeproc::charset_encoding(&cs)?;
            if enc != encoding_rs::UTF_8 {
                return None;
            }
        }
    }
    String::from_utf8(data).ok()
}

fn append_to_text(p: &mut Part, banner: &str, is_html: bool) -> bool {
    let (mt, mut params) = p.media_type();
    let Some(text) = banner_target_text(p, is_html) else {
        return false;
    };
    let text = if is_html {
        insert_before_body_end(&html_meta_to_utf8(&text), banner)
    } else {
        format!(
            "{}\r\n\r\n{}\r\n",
            text.trim_end_matches(['\r', '\n']),
            banner
        )
    };
    // The text is rewritten after its charset conversion: a line that
    // opens an embedded file only there (e.g. a UTF-16 "begin" line) is
    // defanged here too (defang_text searched the charset reading for the
    // copies). A part left as it is (None above) was defanged in place by
    // defang_text already.
    let mut text = text.into_bytes();
    if !is_html {
        if let Some((t, _)) = defang_encoded_lines(&text, DEFANG_PREFIX) {
            text = t;
        }
        debug_assert!(!has_encoded_line(&text));
    }
    params.insert("charset".into(), "utf-8".into());
    params.remove("format"); // appending breaks format=flowed / delsp
    params.remove("delsp");
    p.set_header("Content-Type", &format_media_type(&mt, &params));
    p.set_header("Content-Transfer-Encoding", "quoted-printable");
    // No raw line may start with '-' (a decoded "--boundary" line, e.g.
    // from UTF-16, would end the part) or open an embedded file.
    p.body = encode_qp_safe(&text);
    p.has_sep = true;
    p.touch();
    true
}

fn format_media_type(mt: &str, params: &BTreeMap<String, String>) -> String {
    let mut s = mt.to_string();
    for (k, v) in params {
        if v.is_empty() {
            continue;
        }
        // Decoded RFC 2231 values may hold control characters (CR/LF).
        let v: String = v.chars().filter(|c| !c.is_control()).collect();
        let esc = v.replace('\\', "\\\\").replace('"', "\\\"");
        s.push_str(&format!("; {k}=\"{esc}\""));
    }
    s
}

fn insert_before_body_end(html: &str, banner: &str) -> String {
    match html.to_ascii_lowercase().rfind("</body>") {
        Some(i) => format!("{}{}{}", &html[..i], banner, &html[i..]),
        None => format!("{html}{banner}"),
    }
}

/// Quoted-printable encoding (RFC 2045 §6.7) with CRLF hard breaks and
/// soft breaks keeping lines within 76 characters.
pub fn encode_qp(b: &[u8]) -> Vec<u8> {
    encode_qp_with(b, false)
}

/// [`encode_qp`]; with `safe`, a '-', 'b' or '(' starting an encoded line
/// (after a hard or a soft break) is hex-encoded ('=' always is), so no raw
/// line can start a multipart delimiter, a uuencode / yEnc begin line or
/// the BinHex marker.
fn encode_qp_with(b: &[u8], safe: bool) -> Vec<u8> {
    let text = crlf(b);
    let mut out = Vec::with_capacity(text.len() * 11 / 10);
    let mut lines = text.split(|&c| c == b'\n').peekable();
    while let Some(raw_line) = lines.next() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let mut col = 0;
        for (i, &c) in line.iter().enumerate() {
            let last = i + 1 == line.len();
            let plain = (c == b' ' || c == b'\t' || (33..=126).contains(&c) && c != b'=')
                && !((c == b' ' || c == b'\t') && last);
            let width = |col: usize| {
                if plain && !(safe && col == 0 && matches!(c, b'-' | b'b' | b'(')) {
                    1
                } else {
                    3
                }
            };
            if col + width(col) > 75 {
                out.extend_from_slice(b"=\r\n");
                col = 0;
            }
            if width(col) == 1 {
                out.push(c);
            } else {
                out.extend_from_slice(format!("={c:02X}").as_bytes());
            }
            col += width(col);
        }
        if lines.peek().is_some() {
            out.extend_from_slice(b"\r\n");
        }
    }
    out
}

fn leaf(ct: &str, body: &str) -> Part {
    let mut p = Part::default();
    p.add_header("Content-Type", ct);
    p.add_header("Content-Transfer-Encoding", "quoted-printable");
    p.body = encode_qp_safe(body.as_bytes());
    p
}

fn add_banner_part(root: &mut Part, b: &Banner) {
    let ab = new_boundary();
    let mut alt = Part::default();
    alt.add_header(
        "Content-Type",
        &format!("multipart/alternative; boundary=\"{ab}\""),
    );
    alt.boundary = Some(ab);
    alt.children = vec![
        leaf("text/plain; charset=utf-8", &format!("{}\r\n", b.text)),
        leaf(
            "text/html; charset=utf-8",
            &format!("<html><body>{}</body></html>\r\n", b.html),
        ),
    ];
    let mt = root.mt().to_string();
    if mt == "multipart/mixed" && root.is_multipart() {
        root.children.insert(0, alt);
        return;
    }
    // Wrap the existing content into a new multipart/mixed root.
    let inner = take_content(root);
    root.make_multipart_mixed();
    root.children = vec![alt, inner];
}

/// Turns the body part `n` (a leaf, or a multipart/related whose root is
/// the body) into multipart/mixed [`n`'s content unchanged, `extra`]; `n`
/// keeps its place and its other headers.
fn wrap_with(n: &mut Part, extra: Part, is_root: bool) {
    let inner = take_content(n);
    n.make_multipart_mixed();
    if !is_root {
        n.epilogue.clear(); // the parent writes the CRLF after its child
    }
    n.children = vec![inner, extra];
}

/// A new entity carrying `root`'s content (its content headers, body or
/// children) as it is; `root` is left without it.
fn take_content(root: &mut Part) -> Part {
    let mut inner = Part {
        body: std::mem::take(&mut root.body),
        children: std::mem::take(&mut root.children),
        preamble: root.preamble.take(),
        epilogue: std::mem::take(&mut root.epilogue),
        boundary: root.boundary.take(),
        open_ended: root.open_ended,
        opaque: root.opaque,
        verbatim: root.verbatim,
        fields: root
            .fields
            .iter()
            .filter(|f| f.name.starts_with("content-"))
            .cloned()
            .collect(),
        ..Default::default()
    };
    inner.has_sep = root.has_sep;
    if inner.fields.is_empty() {
        inner.add_header("Content-Type", "text/plain; charset=us-ascii");
    }
    inner.limits = root.limits.clone();
    root.touch();
    inner
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Smallest valid pictures (base64), for the inline-image keep path.
    pub(crate) const PNG_1X1: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";
    pub(crate) const GIF_1X1: &str = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

    const MIXED: &str = "From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\npreamble\r\n--XX\r\nContent-Type: multipart/alternative; boundary=\"YY\"\r\n\r\n--YY\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=E9 menu\r\n--YY\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Hello</p></body></html>\r\n--YY--\r\n--XX\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--XX\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==\r\n--XX--\r\n";

    fn banner() -> Banner {
        Banner {
            text: "BANNER-TEXT https://gw/dl/t".into(),
            html: "<div>BANNER-HTML</div>".into(),
        }
    }

    #[test]
    fn roundtrip_is_byte_exact() {
        let p = parse(MIXED.as_bytes());
        assert_eq!(p.to_bytes(), MIXED.as_bytes());
    }

    #[test]
    fn extracts_and_banners_preserving_structure() {
        let mut p = parse(MIXED.as_bytes());
        let r = extract(
            &mut p,
            &Options {
                keep_inline_images: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].filename, "report.pdf");
        assert_eq!(r.attachments[0].data, b"%PDF-1.4\n");
        insert_banner(&mut p, &banner());
        let out = p.to_bytes();
        let s = String::from_utf8_lossy(&out);
        // Original envelope headers survive.
        for h in [
            "From: a@example.com",
            "To: b@example.com",
            "Date: Mon",
            "Subject: hi",
        ] {
            assert!(s.contains(h), "{h} missing");
        }
        assert!(!s.contains("report.pdf"));
        assert!(s.contains("Content-ID: <logo>"), "inline image kept");
        // Both bodies carry the banner; text re-encoded as UTF-8.
        let m = mailparse::parse_mail(&out).unwrap();
        let alt = &m.subparts[0];
        let plain = alt.subparts[0].get_body().unwrap();
        assert!(plain.contains("Café menu"));
        assert!(plain.contains("BANNER-TEXT https://gw/dl/t"));
        let html = alt.subparts[1].get_body().unwrap();
        assert!(html.contains("<p>Hello</p><div>BANNER-HTML</div></body>"));
    }

    #[test]
    fn inline_image_dropped_by_default() {
        let mut p = parse(MIXED.as_bytes());
        let r = extract(&mut p, &Options::default()).unwrap();
        assert_eq!(r.attachments.len(), 2);
        assert_eq!(r.attachments[1].filename, "attachment.png");
    }

    #[test]
    fn single_part_attachment_becomes_banner_message() {
        let raw = b"From: a@x.com\r\nSubject: s\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"a.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC\r\n";
        let mut p = parse(raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert_eq!(r.attachments[0].data, vec![0, 1, 2]);
        insert_banner(&mut p, &banner());
        let out = p.to_bytes();
        let m = mailparse::parse_mail(&out).unwrap();
        assert_eq!(m.ctype.mimetype, "multipart/mixed");
        assert_eq!(
            m.headers.iter().filter(|h| h.get_key() == "From").count(),
            1
        );
        let alt = &m.subparts[0];
        assert_eq!(alt.ctype.mimetype, "multipart/alternative");
        assert!(alt.subparts[0].get_body().unwrap().contains("BANNER-TEXT"));
    }

    #[test]
    fn plain_message_wrapped_when_no_text_body() {
        let raw = b"From: a@x.com\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0K\r\n";
        let mut p = parse(raw);
        insert_banner(&mut p, &banner()); // no extraction: wraps the content
        let out = p.to_bytes();
        let m = mailparse::parse_mail(&out).unwrap();
        assert_eq!(m.subparts.len(), 2);
        assert_eq!(m.subparts[1].ctype.mimetype, "image/png");
    }

    #[test]
    fn signed_wrapper_unwrapped_when_modified() {
        let raw = "From: a@x.com\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=\"S\"\r\n\r\n--S\r\nContent-Type: multipart/mixed; boundary=\"M\"\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\nbody\r\n--M\r\nContent-Type: application/zip; name=\"z.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\nUEsDBA==\r\n--M--\r\n--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\nSIG\r\n--S--\r\n";
        let mut p = parse(raw.as_bytes());
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(r.signature_removed);
        assert_eq!(r.attachments.len(), 1);
        let s = String::from_utf8(p.to_bytes()).unwrap();
        assert!(!s.contains("multipart/signed"));
        assert!(!s.contains("SIG"));
        assert!(s.contains("From: a@x.com"));

        let mut p = parse(raw.as_bytes());
        let r = extract(
            &mut p,
            &Options {
                signed_passthrough: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r.skipped, "signed");
        assert_eq!(p.to_bytes(), raw.as_bytes());
    }

    #[test]
    fn encrypted_policy() {
        let raw = b"From: a@x.com\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIA=\r\n";
        let mut p = parse(raw);
        assert_eq!(
            extract(
                &mut p,
                &Options {
                    encrypted_reject: true,
                    ..Default::default()
                }
            )
            .unwrap_err(),
            ExtractError::Encrypted
        );
        assert_eq!(
            extract(&mut p, &Options::default()).unwrap().skipped,
            "encrypted"
        );
    }

    #[test]
    fn qp_encoding() {
        assert_eq!(encode_qp(b"a=b \r\nc\t"), b"a=3Db=20\r\nc=09");
        let long = "x".repeat(200);
        let enc = encode_qp(long.as_bytes());
        assert!(enc.split(|&c| c == b'\n').all(|l| l.len() <= 77));
        let m = format!(
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n{}",
            String::from_utf8(encode_qp("한글 é".as_bytes())).unwrap()
        );
        assert_eq!(
            mailparse::parse_mail(m.as_bytes())
                .unwrap()
                .get_body_raw()
                .unwrap(),
            "한글 é".as_bytes()
        );
    }

    fn names(raw: &[u8], o: &Options) -> (Vec<String>, String) {
        let mut p = parse(raw);
        let r = extract(&mut p, o).unwrap();
        (
            r.attachments.iter().map(|a| a.filename.clone()).collect(),
            String::from_utf8_lossy(&p.to_bytes()).into_owned(),
        )
    }

    #[test]
    fn signed_extra_child_is_extracted() {
        let raw = b"From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhi\r\n--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\nSIG\r\n--S\r\nContent-Type: application/x-msdownload; name=\"evil.exe\"\r\nContent-Disposition: attachment; filename=\"evil.exe\"\r\n\r\nMZ\r\n--S--\r\n";
        let (n, out) = names(raw, &Options::default());
        assert_eq!(n, vec!["evil.exe".to_string()]);
        assert!(!out.contains("evil.exe") && !out.contains("MZ"));
        assert!(out.contains("hi"));
        // Even under signed passthrough a malformed signed message is processed.
        let (n, out) = names(
            raw,
            &Options {
                signed_passthrough: true,
                ..Default::default()
            },
        );
        assert_eq!(n, vec!["evil.exe".to_string()]);
        assert!(!out.contains("evil.exe"));
        // A non-signature second child is not trusted as "the signature".
        let raw2 = b"From: a@x\r\nContent-Type: multipart/signed; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhi\r\n--S\r\nContent-Type: application/octet-stream\r\n\r\nMZ\r\n--S--\r\n";
        let (n, out) = names(raw2, &Options::default());
        assert_eq!(n.len(), 1);
        assert!(!out.contains("MZ"));
    }

    #[test]
    fn inline_image_with_bad_name_is_extracted() {
        let keep = Options {
            keep_inline_images: true,
            ..Default::default()
        };
        let mkb = |ct: &str, cd: &str, b64: &str| {
            format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {ct}\r\nContent-ID: <x>\r\nContent-Disposition: {cd}\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--B--\r\n")
        };
        // Real magic bytes for the declared type.
        let mk = |ct: &str, cd: &str| {
            let b64 = if ct.starts_with("image/gif") {
                GIF_1X1
            } else if ct.starts_with("image/png") {
                PNG_1X1
            } else {
                "TVo="
            };
            mkb(ct, cd, b64)
        };
        // Content that is not the declared raster type is never kept.
        let raw = mkb("image/png", "inline", "TVo=");
        assert_eq!(names(raw.as_bytes(), &keep).0.len(), 1);
        let raw = mk(
            "image/png; name=\"evil.exe\"",
            "inline; filename=\"evil.exe\"",
        );
        let (n, out) = names(raw.as_bytes(), &keep);
        assert_eq!(n, vec!["evil.exe".to_string()]);
        assert!(!out.contains("evil.exe"));
        // SVG (scriptable) is never kept inline.
        let raw = mk("image/svg+xml", "inline");
        assert_eq!(names(raw.as_bytes(), &keep).0.len(), 1);
        // A raster image with a raster name (or none) is kept.
        let raw = mk("image/png; name=\"logo.png\"", "inline");
        assert!(names(raw.as_bytes(), &keep).0.is_empty());
        let raw = mk("image/gif", "inline");
        assert!(names(raw.as_bytes(), &keep).0.is_empty());
        // ...unless the blocked-extension gate says otherwise.
        let mut p = parse(mk("image/png; name=\"logo.png\"", "inline").as_bytes());
        let r = extract_with(&mut p, &keep, &|n: &str| n.ends_with(".png")).unwrap();
        assert_eq!(r.attachments.len(), 1);
    }

    #[test]
    fn params_are_parsed_quote_aware_with_rfc2231() {
        let (t, p) = parse_params(r#"image/gif; name="logo.gif;.js"; x=1"#);
        assert_eq!(t, "image/gif");
        assert_eq!(p["name"], "logo.gif;.js");
        assert_eq!(p["x"], "1");
        let (_, p) = parse_params(r#"inline; filename="a\"b;c=d.gif" ; size = 3"#);
        assert_eq!(p["filename"], "a\"b;c=d.gif");
        assert_eq!(p["size"], "3");
        assert!(!p.contains_key("c"));
        // RFC 2231 continuations with charset, and an extended value.
        let (_, p) =
            parse_params("attachment; filename*0*=utf-8''%EB%B3%B4; filename*1*=%EA%B3%A0.txt");
        assert_eq!(p["filename"], "보고.txt");
        let (_, p) = parse_params("attachment; filename*0=\"a;b\"; filename*1=\".txt\"");
        assert_eq!(p["filename"], "a;b.txt");
        let (_, p) = parse_params("attachment; filename*=iso-8859-1'en'caf%E9.pdf");
        assert_eq!(p["filename"], "café.pdf");
        // A quoted boundary with ';' is used whole.
        let raw = b"From: a@x\r\nContent-Type: multipart/mixed; boundary=\"a;b\"\r\n\r\n--a;b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--a;b--\r\n";
        assert_eq!(parse(raw).children().len(), 1);
    }

    #[test]
    fn polyglot_inline_image_with_quoted_semicolon_name_is_extracted() {
        use base64::Engine;
        let keep = Options {
            keep_inline_images: true,
            ..Default::default()
        };
        let js = |n: &str| n.to_ascii_lowercase().ends_with(".js");
        let mk = |name: &str, b64: &str| {
            format!("From: a@x\r\nTo: b@y\r\nMIME-Version: 1.0\r\nContent-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n<img src=\"cid:x\">\r\n--B\r\nContent-Type: image/gif; name=\"{name}\"\r\nContent-Disposition: inline; filename=\"{name}\"\r\nContent-ID: <x>\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--B--\r\n")
        };
        // A valid GIF whose quoted name hides ".js" after a ';', and a
        // GIF/JS polyglot that only has the magic bytes.
        let poly = base64::engine::general_purpose::STANDARD
            .encode(b"GIF89a=1;new ActiveXObject('WScript.Shell').Run('calc');");
        for (name, body) in [
            ("logo.gif;.js", GIF_1X1),
            ("logo.gif;.js", poly.as_str()),
            ("logo.gif\\\";.js", GIF_1X1),
            ("logo.gif", poly.as_str()),
        ] {
            let mut p = parse(mk(name, body).as_bytes());
            let r = extract_with(&mut p, &keep, &js).unwrap();
            let out = String::from_utf8_lossy(&p.to_bytes()).into_owned();
            assert_eq!(r.attachments.len(), 1, "{name}");
            assert!(!out.contains(body), "{name}: relayed untouched");
            if name.contains(".js") {
                assert!(
                    js(&r.attachments[0].filename),
                    "{:?}",
                    r.attachments[0].filename
                );
            }
        }
        // A structurally valid JPEG with a script after EOI (allowed
        // trailer) is still extracted when a name hides ".js".
        let mut jpg = vec![
            0xFF, 0xD8, 0xFF, 0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0, 0xFF, 0xDA, 0, 8, 1, 1, 0,
            0, 63, 0, 0x12, 0x34, 0xFF, 0xD9,
        ];
        jpg.extend_from_slice(b"\n;new ActiveXObject('WScript.Shell').Run('calc');");
        assert!(raster_image_ok("image/jpeg", &jpg));
        let jb = base64::engine::general_purpose::STANDARD.encode(&jpg);
        for name in ["logo.jpg;.js", "logo.jpg\\\";.js"] {
            let raw = mk(name, &jb).replace("image/gif", "image/jpeg");
            let mut p = parse(raw.as_bytes());
            let r = extract_with(&mut p, &keep, &js).unwrap();
            assert_eq!(r.attachments.len(), 1, "{name}");
            assert!(js(&r.attachments[0].filename), "{name}");
        }
        let raw = mk("logo.jpg", &jb).replace("image/gif", "image/jpeg");
        let mut p = parse(raw.as_bytes());
        assert!(extract_with(&mut p, &keep, &js)
            .unwrap()
            .attachments
            .is_empty());
        // Ordinary inline logos stay inline.
        for (ct, name, body) in [
            ("image/gif", "logo.gif", GIF_1X1),
            ("image/png", "logo.png", PNG_1X1),
        ] {
            let raw = mk(name, body).replace("image/gif", ct);
            let mut p = parse(raw.as_bytes());
            let r = extract_with(&mut p, &keep, &js).unwrap();
            assert!(r.attachments.is_empty(), "{name}");
            assert!(String::from_utf8_lossy(&p.to_bytes()).contains(body));
        }
    }

    #[test]
    fn raster_images_must_decode_structurally() {
        use base64::Engine;
        let d = |b: &str| base64::engine::general_purpose::STANDARD.decode(b).unwrap();
        assert!(raster_image_ok("image/png", &d(PNG_1X1)));
        assert!(raster_image_ok("image/gif", &d(GIF_1X1)));
        assert!(!raster_image_ok("image/png", b"\x89PNG\r\n\x1a\n"));
        assert!(!raster_image_ok("image/gif", b"GIF89a=1;alert(1);//"));
        let mut gif = d(GIF_1X1);
        gif.pop(); // no trailer
        assert!(!raster_image_ok("image/gif", &gif));
        // JPEG: SOI, APP0, SOF0 (1x1), EOI.
        let jpg = [
            0xFF, 0xD8, 0xFF, 0xE0, 0, 4, 0, 0, 0xFF, 0xC0, 0, 11, 8, 0, 1, 0, 1, 1, 1, 0x11, 0,
            0xFF, 0xD9,
        ];
        assert!(raster_image_ok("image/jpeg", &jpg));
        assert!(!raster_image_ok("image/jpeg", b"\xFF\xD8\xFF\xE0;alert(1)"));
        // A full baseline JPEG: SOI, APP0, DQT, SOF0, DHT, SOS, entropy
        // data (with a stuffed 0xFF00 and a restart marker), EOI.
        let mut full = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 16];
        full.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        full.extend_from_slice(&[0xFF, 0xDB, 0, 67, 0]);
        full.extend_from_slice(&[1; 64]);
        full.extend_from_slice(&[0xFF, 0xC0, 0, 11, 8, 0, 16, 0, 16, 1, 1, 0x11, 0]);
        full.extend_from_slice(&[0xFF, 0xC4, 0, 20, 0, 1]);
        full.extend_from_slice(&[0; 16]);
        full.extend_from_slice(&[0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 63, 0]);
        full.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0x78]);
        full.extend_from_slice(&[0xFF, 0xD9]);
        assert!(raster_image_ok("image/jpeg", &full));
        // Trailing data after EOI (Samsung SEFT / Motion Photo): accepted.
        let mut trailer = full.clone();
        trailer.extend_from_slice(&[0x5A; 3000]);
        trailer.extend_from_slice(b"SEFHSEFT");
        assert!(raster_image_ok("image/jpeg", &trailer));
        let mut motion = full.clone();
        motion.extend_from_slice(b"\0\0\0\x18ftypmp42");
        motion.extend_from_slice(&[0; 100_000]);
        assert!(raster_image_ok("image/jpeg", &motion));
        // Broken structure before EOI: rejected (truncated, no frame
        // before the scan, a segment running past the end, no EOI).
        assert!(!raster_image_ok("image/jpeg", &full[..full.len() - 2]));
        let no_frame: Vec<u8> = [&full[..89], &full[89 + 13..]].concat();
        assert!(!raster_image_ok("image/jpeg", &no_frame));
        let mut long_seg = full[..20].to_vec();
        long_seg.extend_from_slice(&[0xFF, 0xE1, 0xFF, 0xFF, 0, 0]);
        long_seg.extend_from_slice(&[0xFF, 0xD9]);
        assert!(!raster_image_ok("image/jpeg", &long_seg));
        // A large header-only check stays cheap (no pixel decoding): a
        // 6400x6400 16-bit PNG and a 60000x60000 JPEG frame.
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend_from_slice(&6400u32.to_be_bytes());
        png.extend_from_slice(&6400u32.to_be_bytes());
        png.extend_from_slice(&[16, 6, 0, 0, 0, 0, 0, 0, 0]);
        png.extend_from_slice(b"\0\0\0\x04IDAT\x78\x9c\x03\0\0\0\0\0");
        png.extend_from_slice(b"\0\0\0\0IEND\xaeB`\x82");
        let t = crate::cputime::Cpu::now();
        assert!(raster_image_ok("image/png", &png));
        let mut big = full.clone();
        big[89 + 5..89 + 9].copy_from_slice(&[0xEA, 0x60, 0xEA, 0x60]);
        assert!(raster_image_ok("image/jpeg", &big));
        assert!(t.elapsed() < std::time::Duration::from_millis(50));
        let mut bmp = b"BM".to_vec();
        bmp.extend_from_slice(&[0; 12]);
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&1i32.to_le_bytes());
        bmp.extend_from_slice(&1i32.to_le_bytes());
        bmp.extend_from_slice(&[0; 30]);
        assert!(raster_image_ok("image/bmp", &bmp));
        assert!(!raster_image_ok(
            "image/bmp",
            b"BM;alert(1);/*......................*/"
        ));
    }

    #[test]
    fn encrypted_passthrough_validates_structure_strictly() {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        // S/MIME: the OID must directly follow the outer SEQUENCE.
        let env = [
            0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03, 0xa0,
        ];
        assert!(is_cms_enveloped(&env));
        let mut long = vec![0x30, 0x82, 0x01, 0x00];
        long.extend_from_slice(OID_AUTH_ENVELOPED_DATA);
        assert!(is_cms_enveloped(&long));
        // The OID somewhere later (e.g. inside a signed-data) does not count.
        let mut buried = vec![0x30, 0x80, 0x02, 0x01, 0x00];
        buried.extend_from_slice(OID_ENVELOPED_DATA);
        assert!(!is_cms_enveloped(&buried));
        assert!(!is_cms_enveloped(&[0x30, 0x03, 0x02, 0x01, 0x00]));
        let smime = |body: &[u8]| {
            format!("From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n", b64(body))
        };
        assert!(is_opaque_encrypted(&parse(smime(&env).as_bytes())));
        assert!(!is_opaque_encrypted(&parse(smime(&buried).as_bytes())));

        // PGP: PKESK/SKESK then SEIPD/AEAD/SED; nothing else.
        let pkesk_seipd = [0xc1, 0x03, 0x03, 0x00, 0x00, 0xd2, 0x02, 0x01, 0x00];
        let skesk_aead = [0xc3, 0x02, 0x04, 0x09, 0xd4, 0x01, 0x01];
        let old_pkesk_sed = [0x84, 0x02, 0x03, 0x00, 0xa4, 0x01, 0x00];
        let literal = [0xcb, 0x05, 0x62, 0x00, 0x00, 0x00, 0x00];
        let compressed = [0xc8, 0x02, 0x01, 0x00];
        let esk_then_literal = [0xc1, 0x03, 0x03, 0x00, 0x00, 0xcb, 0x01, 0x62];
        let data_only = [0xd2, 0x02, 0x01, 0x00];
        for (good, pkts) in [
            (true, &pkesk_seipd[..]),
            (true, &skesk_aead[..]),
            (true, &old_pkesk_sed[..]),
            (false, &literal[..]),
            (false, &compressed[..]),
            (false, &esk_then_literal[..]),
            (false, &data_only[..]),
        ] {
            assert_eq!(is_pgp_encrypted_packets(pkts), good, "{pkts:02x?}");
            let raw = format!(
                "From: a@x\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nComment: x\r\n\r\n{}\r\n={}\r\n-----END PGP MESSAGE-----\r\n--E--\r\n",
                b64(pkts),
                b64(&crc24(pkts).to_be_bytes()[1..])
            );
            assert_eq!(
                is_opaque_encrypted(&parse(raw.as_bytes())),
                good,
                "{pkts:02x?}"
            );
        }
        // Armor that does not decode is not ciphertext.
        assert!(dearmor_pgp_message(
            b"-----BEGIN PGP MESSAGE-----\r\n\r\n!!!\r\n-----END PGP MESSAGE-----"
        )
        .is_none());
    }

    #[test]
    fn signed_passthrough_checks_names_inside_attached_messages() {
        let blocked = |n: &str| n.to_ascii_lowercase().ends_with(".exe");
        let raw = b"From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\nfwd\r\n--M\r\nContent-Type: message/rfc822\r\n\r\nFrom: b@y\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\nContent-Type: application/octet-stream; name=\"evil.exe\"\r\n\r\nMZ\r\n--I--\r\n--M--\r\n--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n";
        let opts = Options {
            signed_passthrough: true,
            ..Default::default()
        };
        let mut root = parse(raw);
        let res = extract_with(&mut root, &opts, &blocked).unwrap();
        assert_ne!(res.skipped, "signed", "blocked name inside message/rfc822");
        assert!(!res.attachments.is_empty());
        // Without a blocked name inside, the signed message passes through.
        let clean = String::from_utf8_lossy(raw).replace("evil.exe", "notes.txt");
        let mut root = parse(clean.as_bytes());
        let res = extract_with(&mut root, &opts, &blocked).unwrap();
        assert_eq!(res.skipped, "signed");
    }

    #[test]
    fn only_enveloped_pkcs7_is_opaque() {
        let raw = b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAG\r\n";
        let mut p = parse(raw);
        let r = extract(
            &mut p,
            &Options {
                encrypted_reject: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r.skipped, "");
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].filename, "smime.p7m");

        // A one-part "multipart/encrypted" is walked, not trusted.
        let raw2 = b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: multipart/encrypted; boundary=E\r\n\r\n--E\r\nContent-Type: application/x-msdownload; name=\"evil.exe\"\r\nContent-Disposition: attachment; filename=\"evil.exe\"\r\n\r\nMZ\r\n--E--\r\n--B--\r\n";
        let (n, out) = names(raw2, &Options::default());
        assert_eq!(n, vec!["evil.exe".to_string()]);
        assert!(!out.contains("evil.exe"));
    }

    const PGP_ENC: &str = "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nwQMDAADSAgEA\r\n-----END PGP MESSAGE-----\r\n--E--\r\n";

    #[test]
    fn nested_encrypted_container_is_extracted_or_rejected() {
        let raw = format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\n{PGP_ENC}--B--\r\n");
        let (n, out) = names(raw.as_bytes(), &Options::default());
        assert_eq!(n, vec!["attachment.eml".to_string()]);
        assert!(!out.contains("PGP MESSAGE"));
        let mut p = parse(raw.as_bytes());
        let reject = Options {
            encrypted_reject: true,
            ..Default::default()
        };
        assert_eq!(
            extract(&mut p, &reject).unwrap_err(),
            ExtractError::Encrypted
        );
        // A well-formed top-level PGP/MIME message is opaque: policy applies.
        let top = format!("From: a@x\r\n{PGP_ENC}");
        let mut p = parse(top.as_bytes());
        assert_eq!(
            extract(&mut p, &Options::default()).unwrap().skipped,
            "encrypted"
        );
        assert_eq!(p.to_bytes(), top.as_bytes());
    }

    /// Builds a message nested `n` multiparts deep.
    pub(crate) fn deep_message(n: usize) -> Vec<u8> {
        let mut raw = String::from("From: a@x\r\n");
        for i in 0..n {
            raw.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n"
            ));
        }
        raw.push_str("Content-Type: text/plain\r\n\r\nx\r\n");
        raw.into_bytes()
    }

    #[test]
    fn deep_nesting_does_not_overflow_the_stack() {
        let raw = deep_message(50_000);
        let h = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                let mut p = parse(&raw);
                let r = extract(&mut p, &Options::default()).unwrap();
                insert_banner(&mut p, &banner());
                let _ = p.to_bytes();
                r.attachments.len()
            })
            .unwrap();
        // The over-deep remainder is quarantined as one opaque attachment.
        assert_eq!(h.join().expect("no stack overflow"), 1);
    }

    #[test]
    fn untouched_messages_round_trip_byte_exact() {
        let cases: &[&[u8]] = &[
            MIXED.as_bytes(),
            b"Subject: a\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n",
            b"Subject: a\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B  \r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\t\r\nepilogue\r\n",
            b"Subject: a\r\nbogus line\r\nX: y\r\n\r\nbody\r\n",
            b"Subject: a\r\nX: y\r\n",
            b"Subject: a\r\nX: y",
            b"\r\nbody only\r\n",
            b"",
            b" leading continuation\r\nSubject: a\r\n\r\nb",
            b"Subject: a\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n--B\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--",
            b"Subject: a\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\npre\r\n--B\r\n\r\nno headers\r\n--B\r\nContent-Type: text/plain\r\n\r\nunterminated",
            b"Subject: a\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: multipart/alternative; boundary=C\r\n\r\n--C\r\n\r\nx\r\n--C--\r\n--B",
            b"Subject: a\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B--\r\n",
            b"Subject: a\r\nContent-Type: text/plain\r\n\r\n\xc7\xd1\xb1\xdb 8-bit\r\n\r\n",
        ];
        for (i, c) in cases.iter().enumerate() {
            let out = parse(c).to_bytes();
            assert_eq!(
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(c),
                "case {i}"
            );
            assert_eq!(out, *c, "case {i}");
        }
        let deep = deep_message(40);
        assert_eq!(parse(&deep).to_bytes(), deep);
    }
}

/// Round-2 review regressions (MIME bypasses, plain mail, DoS bounds).
#[cfg(test)]
mod r2_tests {
    use super::*;

    fn exe(n: &str) -> bool {
        n.to_ascii_lowercase().ends_with(".exe")
    }

    /// (attachment names, skipped, serialized output)
    fn run(raw: &[u8], o: &Options) -> (Vec<String>, String, String) {
        let mut root = parse(raw);
        let r = extract_with(&mut root, o, &exe).unwrap();
        (
            r.attachments.iter().map(|a| a.filename.clone()).collect(),
            r.skipped,
            String::from_utf8_lossy(&root.to_bytes()).into_owned(),
        )
    }

    #[test]
    fn bypasses_are_extracted() {
        let d = Options {
            keep_inline_images: true,
            ..Default::default()
        };
        let sp = Options {
            keep_inline_images: true,
            signed_passthrough: true,
            ..Default::default()
        };
        let cases: &[(&str, &[u8], &Options)] = &[
            ("pgp-encrypted-root", b"From: a@x\r\nContent-Type: multipart/encrypted; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/octet-stream; name=evil.exe\r\nContent-Disposition: attachment; filename=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("pgp-proto-but-named-exe", b"From: a@x\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=B\r\n\r\n--B\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--B\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nwQMDAADSAgEA\r\n-----END PGP MESSAGE-----\r\n--B--\r\n", &d),
            ("smime-env-root", b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=evil.exe\r\nContent-Disposition: attachment; filename=evil.exe\r\n\r\nMZ\r\n", &d),
            ("signed-sigpart", b"From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pkcs7-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/pkcs7-signature; name=evil.exe\r\nContent-Disposition: attachment; filename=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("signed-sigpart-nested", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=A\r\n\r\n--A\r\nContent-Type: multipart/signed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/pgp-signature; name=evil.exe\r\n\r\nMZ\r\n--B--\r\n--A--\r\n", &d),
            ("signed-passthrough-content", b"From: a@x\r\nContent-Type: multipart/signed; boundary=B\r\n\r\n--B\r\nContent-Type: multipart/mixed; boundary=C\r\n\r\n--C\r\nContent-Type: text/plain\r\n\r\nhi\r\n--C\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\nMZ\r\n--C--\r\n--B\r\nContent-Type: application/pgp-signature\r\n\r\nx\r\n--B--\r\n", &sp),
            ("dup-ct-first-text", b"From: a@x\r\nContent-Type: text/plain\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("dup-boundary-param", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=A; boundary=B\r\n\r\n--A\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\nMZ\r\n--A--\r\n", &d),
            ("ct-ws-case", b"From: a@x\r\nCONTENT-TYPE :  MultiPart/Mixed ;\r\n Boundary = \"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("cr-only", b"From: a@x\rContent-Type: multipart/mixed; boundary=B\r\r--B\rContent-Type: text/plain\r\rhi\r--B\rContent-Type: application/octet-stream; name=evil.exe\r\rMZ\r--B--\r", &d),
            ("inline-svg-name-png", b"From: a@x\r\nContent-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n<img src=cid:x>\r\n--B\r\nContent-Type: image/png; name=evil.png\r\nContent-ID: <x>\r\nContent-Disposition: inline; filename=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("inline-image-nameless-octet", b"From: a@x\r\nContent-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n<img src=cid:x>\r\n--B\r\nContent-Type: image/png\r\nContent-ID: <x>\r\nContent-Description: evil\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("disp-attachment-case", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/x-vbscript\r\nContent-Disposition: ATTACHMENT\r\n\r\nevil\r\n--B--\r\n", &d),
            ("filename-star", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain\r\nContent-Disposition: inline; filename*=UTF-8''evil.exe\r\n\r\nevil\r\n--B--\r\n", &d),
            ("filename-cont", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain\r\nContent-Disposition: inline; filename*0=\"ev\"; filename*1=\"il.exe\"\r\n\r\nevil\r\n--B--\r\n", &d),
            ("ct-name-star-only", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain; name*=UTF-8''evil.exe\r\n\r\nevil\r\n--B--\r\n", &d),
            ("message-news", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: message/news\r\n\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("dup-ct-conflict-leaf", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain\r\nContent-Type: application/x-msdownload; name=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("dup-cd-conflict-leaf", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain\r\nContent-Disposition: inline\r\nContent-Disposition: attachment; filename=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("ct-in-folded-name", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain\r\nContent-Disposition: inline; filename=\"=?utf-8?q?evil=2Eexe?=\"\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("bad-ct-syntax", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream name=evil.exe\r\n\r\nMZ\r\n--B--\r\n", &d),
            ("text-ct-garbage", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text\r\nContent-Disposition: inline\r\n\r\nMZ evil\r\n--B--\r\n", &d),
        ];
        for (label, raw, o) in cases {
            let (names, skipped, out) = run(raw, o);
            assert!(!names.is_empty(), "{label}: nothing extracted");
            assert_eq!(skipped, "", "{label}: passed through");
            assert!(
                !out.contains("evil") && !out.contains("MZ"),
                "{label}: payload left in the relayed message:\n{out}"
            );
        }
    }

    #[test]
    fn opaque_encryption_requires_real_ciphertext() {
        let d = Options::default();
        // Well-formed PGP/MIME and S/MIME enveloped-data pass through.
        let pgp = b"From: a@x\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream; name=encrypted.asc\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nwQMDAADSAgEA\r\n-----END PGP MESSAGE-----\r\n--E--\r\n";
        let (n, s, out) = run(pgp, &d);
        assert!(n.is_empty() && s == "encrypted");
        assert_eq!(out.as_bytes(), pgp);
        let smime = b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n";
        assert_eq!(run(smime, &d).1, "encrypted");
        // Not a DER SEQUENCE, or the wrong name: inspected normally.
        let fake = b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\r\nMZ\r\n";
        assert_eq!(run(fake, &d).0.len(), 1);
        let named = b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=report.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n";
        assert_eq!(run(named, &d).0, vec!["report.pdf".to_string()]);
        // PGP without the armored message or the control part.
        let pgp_bad = String::from_utf8_lossy(pgp).replace("-----BEGIN PGP MESSAGE-----", "MZ");
        assert_eq!(run(pgp_bad.as_bytes(), &d).1, "");
        let pgp_noproto =
            String::from_utf8_lossy(pgp).replace("protocol=\"application/pgp-encrypted\"; ", "");
        assert_eq!(run(pgp_noproto.as_bytes(), &d).1, "");
    }

    #[test]
    fn signature_part_kept_only_when_plausible() {
        let mk = |sig_ct: &str, body: &str| {
            format!("From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhi\r\n--S\r\nContent-Type: {sig_ct}\r\n\r\n{body}\r\n--S--\r\n")
        };
        let d = Options::default();
        let pgp_sig = "-----BEGIN PGP SIGNATURE-----\r\nSIG\r\n-----END PGP SIGNATURE-----";
        let der_sig = "MIHBBgkqhkiG9w0BBwKggbMwgbACAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBMYGOMIGLAgEBMCQwDDEKMAgGA1UEAwwBdAIUJXRRYmZ2l3XvN6JGk3pN9D95iWQwCwYJYIZIAWUDBAIBMAoGCCqGSM49BAMCBEcwRQIgGruv8SYCzmbjoD+S2hyaJXV8kHYkc6vVHs/WBa/MlIMCIQC0b8S7wvO/C9CdizOekAGsO333Aw8JV3+xGAxHypQBQA==";
        for (ok, body) in [
            ("application/pgp-signature", pgp_sig),
            ("application/pgp-signature; name=signature.asc", pgp_sig),
            (
                "application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64",
                der_sig,
            ),
            (
                "application/pkcs7-signature; name=\"mail.sig\"\r\nContent-Transfer-Encoding: base64",
                der_sig,
            ),
        ] {
            let raw = mk(ok, body);
            let (n, _, out) = run(raw.as_bytes(), &d);
            assert!(n.is_empty(), "{ok}");
            assert_eq!(out, raw, "{ok}: untouched");
        }
        // signedData that carries content (eContent, definite or
        // indefinite BER) is not a detached signature: extracted.
        for attached in ["MIHhBgkqhkiG9w0BBwKggdMwgdACAQExDTALBglghkgBZQMEAgEwLAYJKoZIhvcNAQcBoB8EHeyjvOuvvOuyiO2YuCA5MDAxMDEtMTIzNDU2Nw0KMYGNMIGKAgEBMCQwDDEKMAgGA1UEAwwBdAIUJXRRYmZ2l3XvN6JGk3pN9D95iWQwCwYJYIZIAWUDBAIBMAoGCCqGSM49BAMCBEYwRAIgZdFSm6r1Q6N+0q041cDrt/FiQAkzFKyuzYTHeIpjKDwCIEiblZx3RSt6YowJRRgEkfFDCZJQt71zIkAafu6+hBoA", "MIAGCSqGSIb3DQEHAqCAMIACAQExDTALBglghkgBZQMEAgEwgAYJKoZIhvcNAQcBoIAkgAQHaGVsbG8NCgAAAAAAADGBjTCBigIBATAkMAwxCjAIBgNVBAMMAXQCFCV0UWJmdpd17zeiRpN6TfQ/eYlkMAsGCWCGSAFlAwQCATAKBggqhkjOPQQDAgRGMEQCIGgkJjn7p4U1HwZIQdZYIqnH3wIEJioM7BRtEselyBxRAiAaXbojtWRwqFgf4uPFglb0rSYgmrpEJkDoxmEOLBgZfwAAAAAAAA=="] {
            let raw = mk(
                "application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64",
                attached,
            );
            assert_eq!(run(raw.as_bytes(), &d).0.len(), 1, "attached signedData");
        }
        for bad in [
            "application/pgp-signature; name=readme.txt",
            "application/pkcs7-signature; name=evil.exe",
            "application/octet-stream",
        ] {
            let (n, _, out) = run(mk(bad, "SIG").as_bytes(), &d);
            assert_eq!(n.len(), 1, "{bad}");
            assert!(
                !out.contains("SIG") && !out.contains("multipart/signed"),
                "{bad}"
            );
        }
        // Oversized signature.
        let big = "A".repeat(70 * 1024);
        assert_eq!(
            run(mk("application/pgp-signature", &big).as_bytes(), &d)
                .0
                .len(),
            1
        );
    }

    #[test]
    fn plain_messages_default_to_text_plain() {
        let plain = b"From: a@x\r\nSubject: s\r\n\r\nhello\r\n";
        let root = parse(plain);
        assert_eq!(root.media_type().0, "text/plain");
        assert_eq!(root.media_type().1["charset"], "us-ascii");
        let (n, _, out) = run(plain, &Options::default());
        assert!(n.is_empty());
        assert_eq!(out.as_bytes(), plain);
        // A child without Content-Type is text/plain too (body kept)...
        let mixed = b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nbody text\r\n--B--\r\n";
        let (n, _, out) = run(mixed, &Options::default());
        assert!(n.is_empty());
        assert_eq!(out.as_bytes(), mixed);
        // ...except in a multipart/digest, where it is message/rfc822.
        let digest = parse(b"Content-Type: multipart/digest; boundary=B\r\n\r\n--B\r\n\r\nSubject: x\r\n\r\ny\r\n--B--\r\n");
        assert_eq!(digest.children()[0].media_type().0, "message/rfc822");
        // uuencoded files in plain text become attachments.
        for raw in [
            &b"From: a@x\r\nSubject: s\r\n\r\nsee\r\n\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n"[..],
            b"From: a@x\r\nMIME-Version: 1.0\r\n\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n",
        ] {
            let mut root = parse(raw);
            let r = extract(&mut root, &Options::default()).unwrap();
            assert_eq!(r.attachments.len(), 1);
            assert_eq!(r.attachments[0].filename, "evil.exe");
            assert_eq!(r.attachments[0].data, b"MZ\n");
            let out = String::from_utf8_lossy(&root.to_bytes()).to_string();
            assert!(!out.contains("\r\nbegin 644") && out.contains("\r\n begin 644"), "{out}");
        }
    }

    #[test]
    fn part_and_field_caps() {
        let mut e = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n".to_vec();
        while e.len() < 2 << 20 {
            e.extend_from_slice(b"--B\r\n");
        }
        let p = parse(&e);
        assert!(p.children().len() <= MAX_PARTS + 1);
        assert_eq!(p.children().last().unwrap().opaque(), Some(Opaque::Parts));
        assert_eq!(p.to_bytes(), e, "byte-exact with the opaque remainder");
        let mut q = p.clone();
        let r = extract(&mut q, &Options::default()).unwrap();
        assert!(r
            .attachments
            .iter()
            .any(|a| a.filename == "uninspectable.eml"));
        // Nested: the budget is shared across the tree.
        let mut inner = b"Content-Type: multipart/mixed; boundary=C\r\n\r\n".to_vec();
        for _ in 0..1500 {
            inner.extend_from_slice(b"--C\r\n\r\nx\r\n");
        }
        inner.extend_from_slice(b"--C--");
        let mut outer = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n".to_vec();
        for _ in 0..3 {
            outer.extend_from_slice(b"--B\r\n");
            outer.extend_from_slice(&inner);
            outer.extend_from_slice(b"\r\n");
        }
        outer.extend_from_slice(b"--B--\r\n");
        let p = parse(&outer);
        fn count(p: &Part) -> usize {
            1 + p.children().iter().map(count).sum::<usize>()
        }
        assert!(count(&p) <= 2 * MAX_PARTS + 2);
        assert_eq!(p.to_bytes(), outer);
        // Content-* fields hidden beyond the header-field cap: opaque.
        let mut h = Vec::new();
        for _ in 0..MAX_FIELDS + 5 {
            h.extend_from_slice(b"X-A: b\r\n");
        }
        let mut hidden = h.clone();
        hidden.extend_from_slice(
            b"Content-Type: application/x-msdownload; name=evil.exe\r\n\r\nMZ\r\n",
        );
        let p = parse(&hidden);
        assert_eq!(p.opaque(), Some(Opaque::Headers));
        assert_eq!(p.to_bytes(), hidden);
        let (n, _, out) = run(&hidden, &Options::default());
        assert_eq!(n.len(), 1);
        assert!(!out.contains("evil"));
        let mut benign = h;
        benign.extend_from_slice(b"\r\nhello\r\n");
        assert_eq!(parse(&benign).opaque(), None);
        assert_eq!(parse(&benign).to_bytes(), benign);
    }

    #[test]
    fn message_subtypes() {
        let mk = |mt: &str| {
            format!("From: a@x\r\nContent-Type: multipart/report; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {mt}\r\n\r\nX: y\r\n--B--\r\n")
        };
        for keep in [
            "message/delivery-status",
            "message/disposition-notification",
            "message/rfc822-headers",
        ] {
            assert!(
                run(mk(keep).as_bytes(), &Options::default()).0.is_empty(),
                "{keep}"
            );
        }
        for ext in ["message/news", "message/global", "message/x-custom"] {
            assert_eq!(
                run(mk(ext).as_bytes(), &Options::default()).0.len(),
                1,
                "{ext}"
            );
        }
    }

    #[test]
    fn encoded_word_names_decode_in_linear_time() {
        for n in [35_000usize, 140_000] {
            let raw = format!(
                "Content-Type: application/x; name=\"{}.exe\"\r\n\r\nx",
                "=?utf-8?q?a?= ".repeat(n)
            );
            let p = parse(raw.as_bytes());
            let t = crate::cputime::Cpu::now();
            let f = p.filename();
            assert!(f.ends_with("a .exe") && f.len() < 9000, "{f}");
            let _ = p.filename(); // cached
            assert!(
                t.elapsed() < std::time::Duration::from_secs(2),
                "{:?}",
                t.elapsed()
            );
        }
    }

    const SEEDS: &[&[u8]] = &[
        b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\npre\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B \r\nContent-Type: multipart/alternative; boundary=\"C\"\r\n\r\n--C\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--C--\r\n--B\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0x\r\n--B--\r\nepi\r\n",
        b"From: a@x\r\nContent-Type: multipart/signed; boundary=S; protocol=x\r\n\r\n--S\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: text/plain\r\n\r\nt\r\n--M\r\nContent-Type: image/png\r\nContent-ID: <a>\r\n\r\nPNG\r\n--M--\r\n--S\r\nContent-Type: application/pkcs7-signature\r\n\r\nsig\r\n--S--\r\n",
        b"Subject: x\r\nContent-Type: message/rfc822\r\n\r\nContent-Type: multipart/mixed; boundary=Q\r\n\r\n--Q\r\n\r\nbody\r\n--Q\r\nContent-Disposition: attachment; filename*=UTF-8''%E2%80%AEexe.pdf\r\n\r\nx\r\n--Q",
        b"Content-Type: multipart/encrypted; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP\r\n--E--\r\n",
        b"From: a@x\r\nSubject: =?utf-8?b?7ZWc6riA?=\r\n\r\ntext\r\nbegin 644 a.exe\r\n#35H*\r\n`\r\nend\r\n",
        b"Content-Type: multipart/digest; boundary=D\r\n\r\n--D\r\n\r\nSubject: a\r\n\r\nb\r\n--D\r\nContent-Type: text/plain\r\nContent-Type: text/html\r\n\r\nc\r\n--D--\r\n",
    ];
    const TOKENS: &[&[u8]] = &[
        b"\r\n",
        b"\r",
        b"\n",
        b"--",
        b"--B",
        b"--B--",
        b"--C",
        b"--M--",
        b"--S",
        b"--Q",
        b"--D",
        b"\r\n\r\n",
        b":",
        b";",
        b"\"",
        b"=",
        b" ",
        b"\t",
        b"Content-Type: multipart/mixed; boundary=B\r\n",
        b"Content-Type: text/plain; charset=utf-16\r\n",
        b"Content-Transfer-Encoding: base64\r\n",
        b"Content-Transfer-Encoding: quoted-printable\r\n",
        b"Content-Transfer-Encoding: x-uuencode\r\n",
        b"=?utf-8?b?",
        b"=?euc-kr?q?",
        b"?=",
        b"=\r\n",
        b"\xff",
        b"\xe2\x80",
        b"filename*0*=",
        b"name=\"",
        b"Content-Disposition: attachment\r\n",
        b"multipart/",
        b"message/rfc822",
        b"</body>",
        b"&#",
        b"<",
        b"begin 644 x\r\n",
        b"end\r\n",
        b"<span hidden>",
    ];

    fn mutate(r: &mut rand::rngs::StdRng, v: &mut Vec<u8>) {
        use rand::Rng;
        for _ in 0..r.gen_range(1..8) {
            let pos = if v.is_empty() {
                0
            } else {
                r.gen_range(0..=v.len())
            };
            match r.gen_range(0..5) {
                0 if !v.is_empty() && pos < v.len() => {
                    v.remove(pos);
                }
                1 => {
                    let t = TOKENS[r.gen_range(0..TOKENS.len())];
                    v.splice(pos..pos, t.iter().copied());
                }
                2 if pos < v.len() => v[pos] = r.gen(),
                3 if !v.is_empty() => {
                    let a = r.gen_range(0..v.len());
                    let b = (a + r.gen_range(0..40)).min(v.len());
                    let s: Vec<u8> = v[a..b].to_vec();
                    v.splice(pos..pos, s);
                }
                _ => {
                    if pos < v.len() {
                        v.truncate(pos.max(1));
                    }
                }
            }
        }
    }

    /// Every line break is CRLF (no bare CR or LF).
    fn strict_crlf(v: &[u8]) -> bool {
        v.iter().enumerate().all(|(i, &b)| match b {
            b'\n' => i > 0 && v[i - 1] == b'\r',
            b'\r' => v.get(i + 1) == Some(&b'\n'),
            _ => true,
        })
    }

    /// The corpus of Go's FuzzParseMatchesMultipartReader (messages both the
    /// old parser and Go's mime/multipart read alike), with the leaves they
    /// have: "depth:body".
    const PARSE_CORPUS: &[(&str, &[&str])] = &[
        ("From: a@b\r\n\r\nbody", &["0:body"]),
        ("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x--\r\n", &["1:hi"]),
        ("Content-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: text/plain\n\nhi\n--x\n\nbare\n--x--\n", &["1:hi", "1:bare"]),
        ("Content-Type: multipart/mixed; boundary=x\r\n\r\npreamble\r\n--x \t\r\n\r\n\r\n--x\r\nA: b\r\n\r\n--x--", &["1:", "1:"]),
        ("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nbody --x inline\r\n--xy\r\n--x-\r\n--x--  \r\nepilogue", &["1:body --x inline\r\n--xy\r\n--x-"]),
        ("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\na\r\n--x--\r\n", &["1:a"]),
        ("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: multipart/alternative; boundary=y\r\n\r\n--y\r\n\r\nin\r\n--y--\r\n--x--\r\n", &["2:in"]),
        ("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\nA: b\n\nlf\r\n--x--\r\n", &["1:lf"]),
        // Not closed: the rest of the message.
        ("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nno close", &["1:no close"]),
    ];

    #[test]
    fn parse_corpus_reads_as_mime_multipart() {
        fn leaves(p: &Part, depth: usize, out: &mut Vec<String>) {
            if !p.is_multipart() {
                out.push(format!("{depth}:{}", String::from_utf8_lossy(p.raw_body())));
            }
            for c in p.children() {
                leaves(c, depth + 1, out);
            }
        }
        for (raw, want) in PARSE_CORPUS {
            let mut got = Vec::new();
            leaves(&parse(raw.as_bytes()), 0, &mut got);
            assert_eq!(got, *want, "{raw:?}");
        }
        // Go rejects (and quarantines whole) a repeated boundary parameter.
        for b in ["x", "z"] {
            let raw = format!("Content-Type: multipart/mixed; boundary=x; boundary=z\r\n\r\n--{b}\r\n\r\na\r\n--{b}--\r\n");
            assert!(parse(raw.as_bytes()).opaque().is_some());
        }
    }

    /// Random and mutated messages: no panics anywhere in parse / extract /
    /// banner / DLP, and CRLF input round-trips byte for byte.
    #[test]
    fn fuzz_no_panics_and_exact_round_trip() {
        use rand::{Rng, SeedableRng};
        let iters: usize = std::env::var("R2_ITERS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(3000);
        let mut r = rand::rngs::StdRng::seed_from_u64(42);
        let s = crate::dlp::Scanner::new(Default::default()).unwrap();
        // Go's FuzzParse seeds, and mail of the corpora.
        let mut seeds: Vec<Vec<u8>> = [
            "",
            "From: a@b\r\n\r\nbody",
            "Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n----\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n!!!!notbase64!!!!",
            "Subject: =?utf-8?B?bad==?=\r\n\r\n",
            &"A:".repeat(1000),
            "Content-Type: multipart/mixed; boundary=b\r\n\r\npre\r\n\r\n--b\r\n\r\nx\r\n--b--",
            "Content-Type: multipart/related; boundary=R\n\n\n--R\nContent-Type: multipart/alternative; boundary=R0\n\n--R0\n\np\n--R0--\n--R \n\nz\n--R--\nepi",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        seeds.extend(PARSE_CORPUS.iter().map(|(m, _)| m.as_bytes().to_vec()));
        for d in ["roundtrip", "readings/attack", "readings/signed"] {
            let d = format!("{}/testdata/mime/{d}", env!("CARGO_MANIFEST_DIR"));
            let mut files: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .map(|f| f.unwrap().path())
                .collect();
            files.sort();
            seeds.extend(files.iter().map(|f| std::fs::read(f).unwrap()));
        }
        assert!(seeds.len() > 80);
        for i in 0..iters {
            let mut v: Vec<u8> = if i % 10 == 0 {
                (0..r.gen_range(0..200)).map(|_| r.gen()).collect()
            } else if i % 2 == 0 {
                seeds[i / 2 % seeds.len()].clone()
            } else {
                SEEDS[r.gen_range(0..SEEDS.len())].to_vec()
            };
            mutate(&mut r, &mut v);
            let p = parse(&v);
            if strict_crlf(&v) {
                assert_eq!(
                    p.to_bytes(),
                    v,
                    "round trip of {:?}",
                    String::from_utf8_lossy(&v)
                );
            }
            for o in [
                Options::default(),
                Options {
                    keep_inline_images: true,
                    signed_passthrough: true,
                    ..Default::default()
                },
            ] {
                let mut q = p.clone();
                let _ = extract_with(&mut q, &o, &exe);
                insert_banner(
                    &mut q,
                    &Banner {
                        text: "t".into(),
                        html: "<b>h</b>".into(),
                    },
                );
                let out = q.to_bytes();
                if strict_crlf(&v) {
                    assert_eq!(parse(&out).to_bytes(), out, "re-parse of rewritten output");
                }
            }
            let _ = crate::mimeproc::parse(&v);
            let _ = s.scan_message(&v);
        }
    }

    fn timed(label: &str, raw: &[u8]) {
        let st = crate::cputime::Cpu::now();
        let mut p = parse(raw);
        let _ = extract_with(
            &mut p,
            &Options {
                keep_inline_images: true,
                ..Default::default()
            },
            &|_| false,
        );
        insert_banner(
            &mut p,
            &Banner {
                text: "t".into(),
                html: "h".into(),
            },
        );
        let _ = p.to_bytes();
        let mime = st.elapsed();
        let s = crate::dlp::Scanner::new(Default::default()).unwrap();
        let st = crate::cputime::Cpu::now();
        let _ = s.scan_message(raw);
        let dlp = st.elapsed();
        eprintln!(
            "R2PERF {label} ({} KB): mime {mime:?} dlp {dlp:?}",
            raw.len() / 1024
        );
        let lim = std::time::Duration::from_secs(4);
        assert!(
            mime < lim && dlp < lim,
            "{label}: mime {mime:?} dlp {dlp:?}"
        );
    }

    /// DoS bounds (release builds only: debug timings are meaningless).
    #[test]
    #[cfg_attr(debug_assertions, ignore = "timing test: run with --release")]
    fn dos_inputs_are_bounded() {
        let mut e = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n".to_vec();
        while e.len() < 20 << 20 {
            e.extend_from_slice(b"--B\r\n");
        }
        timed("20MB of delimiters", &e);
        let mut b4b = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n".to_vec();
        for _ in 0..100_000 {
            b4b.extend_from_slice(b"--B\r\n\r\nx\r\n");
        }
        timed("100k text parts", &b4b);
        let mut b9 = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Disposition: attachment; filename=\"".to_vec();
        b9.extend(b"=?utf-8?q?a?= ".repeat(150_000));
        b9.extend_from_slice(b".exe\"\r\n\r\nx\r\n--B--\r\n");
        timed("2MB encoded-words filename", &b9);
        let mut subj = b"Subject: ".to_vec();
        for _ in 0..150_000 {
            subj.extend_from_slice(b"=?utf-8?q?a?=\r\n ");
        }
        subj.extend_from_slice(b"x\r\nContent-Type: text/plain\r\n\r\nhi\r\n");
        timed("2MB folded encoded-word subject", &subj);
        let mut b6 = b"Content-Type: multipart/mixed; boundary=B".to_vec();
        for i in 0..50_000 {
            b6.extend_from_slice(format!("; p{i}=v").as_bytes());
        }
        b6.extend_from_slice(b"\r\n\r\n--B\r\n\r\nx\r\n--B--\r\n");
        timed("CT 50k params", &b6);
        let mut b7 = Vec::new();
        for _ in 0..100_000 {
            b7.extend_from_slice(b"X-A: b\r\n");
        }
        b7.extend_from_slice(b"Content-Type: text/plain\r\n\r\nx\r\n");
        timed("100k headers", &b7);
        let mut b8 = b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Disposition: attachment; filename=\"".to_vec();
        b8.extend(std::iter::repeat_n(b'a', 1 << 20));
        b8.extend_from_slice(b".exe\"\r\n\r\nx\r\n--B--\r\n");
        timed("1MB filename", &b8);
        let mut d = Vec::new();
        for i in 0..31 {
            d.extend_from_slice(
                format!("Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n")
                    .as_bytes(),
            );
        }
        d.extend_from_slice(b"Content-Type: text/plain\r\n\r\n");
        while d.len() < 20 << 20 {
            d.extend_from_slice(b"\r\n");
        }
        timed("31 levels 20MB of CRLF", &d);
        let mut f = b"Content-Type: text/plain\r\n\r\n".to_vec();
        while f.len() < 10 << 20 {
            f.extend_from_slice(b"1 ");
        }
        timed("10MB '1 ' digits", &f);
        let mut g = b"Content-Type: text/plain\r\n\r\n".to_vec();
        let line = b"lorem ipsum 010-1234-5678 dolor 1234567890123 sit\r\n";
        while g.len() < 10 << 20 {
            g.extend_from_slice(line);
        }
        timed("10MB text", &g);
        while g.len() < 20 << 20 {
            g.extend_from_slice(line);
        }
        timed("20MB text", &g);
        let mut h = b"Content-Type: text/html\r\n\r\n".to_vec();
        while h.len() < 10 << 20 {
            h.extend_from_slice(b"<span hidden><a href=\"x\">1234567890-</a>&#49;");
        }
        timed("10MB nested hidden html", &h);
    }
}

/// Round-3 review regressions.
#[cfg(test)]
mod r3_tests {
    use super::*;

    fn exe(n: &str) -> bool {
        let n = n.to_ascii_lowercase();
        n.ends_with(".exe") || n.ends_with(".bat")
    }

    fn run(raw: &[u8], o: &Options) -> (Vec<String>, String, String) {
        let mut root = parse(raw);
        let r = extract_with(&mut root, o, &exe).unwrap();
        (
            r.attachments.iter().map(|a| a.filename.clone()).collect(),
            r.skipped,
            String::from_utf8_lossy(&root.to_bytes()).into_owned(),
        )
    }

    #[test]
    fn escapes_are_extracted() {
        let o = Options {
            keep_inline_images: true,
            ..Default::default()
        };
        let sp = Options {
            keep_inline_images: true,
            signed_passthrough: true,
            ..Default::default()
        };
        let cases: &[(&str, &[u8], &Options)] = &[
            ("boundary-case", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=ab\r\nContent-Type: multipart/mixed; boundary=AB\r\n\r\n--ab\r\nContent-Type: text/plain\r\n\r\nhi\r\n--AB\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\nMZ\r\n--AB--\r\n--ab--\r\n", &o),
            ("boundary-ws", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=\"a b\"\r\nContent-Type: multipart/mixed; boundary=ab\r\n\r\n--a b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--ab\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\nMZ\r\n--ab--\r\n--a b--\r\n", &o),
            ("sig-ct-name-mismatch", b"From: a@x\r\nContent-Type: multipart/mixed; boundary=A\r\n\r\n--A\r\nContent-Type: multipart/signed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/pgp-signature; name=evil.exe\r\nContent-Disposition: attachment; filename=signature.asc\r\n\r\nMZ\r\n--B--\r\n--A--\r\n", &o),
            ("sig-ct-name-mismatch-armored", b"From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/pgp-signature; name=evil.exe\r\nContent-Disposition: attachment; filename=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\nMZ\r\n--B--\r\n", &sp),
            ("pgp-ct-name-mismatch", b"From: a@x\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=B\r\n\r\n--B\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--B\r\nContent-Type: application/octet-stream; name=evil.bat\r\nContent-Disposition: attachment; filename=msg.asc\r\n\r\n-----BEGIN PGP MESSAGE-----\r\ncalc.exe\r\n--B--\r\n", &o),
            ("smime-ct-name-mismatch", b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=evil.exe\r\nContent-Disposition: attachment; filename=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\nME1a\r\n", &o),
            ("inline-image-ct-name", b"From: a@x\r\nContent-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n<img src=cid:x>\r\n--B\r\nContent-Type: image/png; name=evil.exe\r\nContent-ID: <x>\r\nContent-Disposition: inline; filename=logo.png\r\n\r\n\x89PNG MZ\r\n--B--\r\n", &o),
            ("utf7-name", b"From: a@x\r\nContent-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n<img src=cid:x>\r\n--B\r\nContent-Type: image/png; name=\"=?utf-7?Q?a+AC4-exe?=\"\r\nContent-ID: <x>\r\n\r\n\x89PNG MZ\r\n--B--\r\n", &o),
            ("report-headers-with-body", b"From: a@x\r\nContent-Type: multipart/report; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nbounce\r\n--B\r\nContent-Type: message/rfc822-headers\r\n\r\nContent-Type: multipart/mixed; boundary=C\r\n\r\n--C\r\nContent-Type: application/octet-stream; name=evil.exe\r\nContent-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--C--\r\n--B--\r\n", &o),
        ];
        for (label, raw, o) in cases {
            let (names, skipped, out) = run(raw, o);
            assert!(!names.is_empty(), "{label}: nothing extracted");
            assert_eq!(skipped, "", "{label}: passed through");
            for leak in ["evil", "MZ", "TVo=", "#35H*"] {
                assert!(!out.contains(leak), "{label}: {leak} left in:\n{out}");
            }
        }
    }

    #[test]
    fn utf7_encoded_words_decode() {
        assert_eq!(
            crate::mimeproc::decode_header("=?utf-7?Q?a+AC4-exe?="),
            "a.exe"
        );
        assert_eq!(
            crate::mimeproc::decode_utf7(b"Hi Mom -+Jjo--!"),
            "Hi Mom -\u{263A}-!"
        );
        assert_eq!(crate::mimeproc::decode_utf7(b"1 +- 1"), "1 + 1");
        assert_eq!(
            crate::mimeproc::decode_utf7(b"+1VyuAA-"),
            "\u{D55C}\u{AE00}"
        );
        // Malformed runs never panic.
        let _ = crate::mimeproc::decode_utf7(b"+////////+\xff+2D3cAA");
    }

    #[test]
    fn short_mode_is_not_uuencode() {
        // Thunderbird wants three or four mode digits.
        let raw = b"From: a@b.c\r\nContent-Type: text/plain\r\n\r\nhi\r\nbegin 7 evil.exe\r\nM3$%&\r\n`\r\nend\r\n";
        let mut p = parse(raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(r.attachments.is_empty());
    }

    #[test]
    fn short_mode_begin_flood_is_linear() {
        let mut body = String::new();
        for _ in 0..200_000 {
            body.push_str("begin 1 a\r\n#35H*\r\nbegin 0600 Monday.\r\n\r\n\r\n");
        }
        let raw = format!("From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{body}");
        let t = crate::cputime::Cpu::now();
        let mut p = parse(raw.as_bytes());
        let _ = extract(&mut p, &Options::default()).unwrap();
        assert!(
            t.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            t.elapsed()
        );
    }

    #[test]
    fn begin_list_in_prose_is_not_uuencode() {
        let raw = b"From: a@b.c\r\nContent-Type: text/plain\r\n\r\nbegin 3 tasks:\r\n1. DRAFT\r\n- ITEM A\r\nthanks\r\n";
        let mut p = parse(raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(r.attachments.is_empty());
    }

    #[test]
    fn trailing_html_part_in_mixed_is_extracted() {
        let raw = b"From: a@b.c\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script>\r\n--B--\r\n";
        let mut p = parse(raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert_eq!(r.attachments.len(), 1);
        assert!(r.attachments[0].filename.ends_with(".html"));
        assert!(!String::from_utf8_lossy(&p.to_bytes()).contains("<script>"));
        // The HTML body of an alternative stays.
        let alt = b"From: a@b.c\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n--B--\r\n";
        let mut p = parse(alt);
        assert!(extract(&mut p, &Options::default())
            .unwrap()
            .attachments
            .is_empty());
    }

    /// `filename=""` in Content-Disposition does not hide the Content-Type
    /// name: the part is an attachment, stored under the (blocked) name.
    #[test]
    fn empty_disposition_filename_falls_back_to_type_name() {
        let blocked = |n: &str| n.to_ascii_lowercase().ends_with(".hta");
        for (cd, ct) in [
            ("inline; filename=\"\"", "text/plain; name=\"evil.hta\""),
            ("inline; filename=", "text/html; name=evil.hta"),
            (
                "inline; filename=\"  \"",
                "text/plain; name*=UTF-8''evil.hta",
            ),
            // A harmless CD filename and a blocked CT name: stored under the
            // blocked one, so the extension gate sees it.
            (
                "inline; filename=\"ok.txt\"",
                "text/plain; name=\"evil.hta\"",
            ),
        ] {
            let raw = format!("From: a@b.c\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: {ct}\r\nContent-Disposition: {cd}\r\n\r\n<script>x</script>\r\n--B--\r\n");
            let mut p = parse(raw.as_bytes());
            let r = extract_with(&mut p, &Options::default(), &blocked).unwrap();
            assert_eq!(r.attachments.len(), 1, "{cd} / {ct}");
            assert_eq!(r.attachments[0].filename, "evil.hta", "{cd} / {ct}");
            assert!(!String::from_utf8_lossy(&p.to_bytes()).contains("<script>"));
        }
        // A single text part (the message itself) the same way.
        let raw = b"From: a@b.c\r\nContent-Type: text/plain; name=\"evil.hta\"\r\nContent-Disposition: inline; filename=\"\"\r\n\r\nx\r\n";
        let mut p = parse(raw);
        let r = extract_with(&mut p, &Options::default(), &blocked).unwrap();
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].filename, "evil.hta");
    }

    #[test]
    fn begin_in_prose_is_not_uuencode() {
        let raw = b"From: a@b.c\r\nContent-Type: text/plain\r\n\r\nbegin 1 month later we ship.\r\nThanks, Kim\r\n";
        let mut p = parse(raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(r.attachments.is_empty());
        assert_eq!(p.to_bytes(), raw);
    }

    #[test]
    fn rfc2231_plain_and_starred_param_is_ambiguous() {
        let img = b"Content-Type: image/png; name=logo.png; name*=utf-8''evil.exe\r\nContent-ID: <x>\r\n\r\niVBORw0K\r\n";
        assert_eq!(parse(img).opaque(), Some(Opaque::Ambiguous));
        let cd = b"Content-Type: application/pgp-signature\r\nContent-Disposition: inline; filename=s.asc; filename*0*=utf-8''run.bat\r\n\r\nx\r\n";
        assert_eq!(parse(cd).opaque(), Some(Opaque::Ambiguous));
        // The same name in both forms (non-ASCII names) is fine.
        let same = b"Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"=?UTF-8?B?67O06rOg7IScLnBkZg==?=\"; filename*=UTF-8''%EB%B3%B4%EA%B3%A0%EC%84%9C.pdf\r\n\r\nx\r\n";
        assert_eq!(parse(same).opaque(), None);
        // Continuations alone are fine.
        let ok = b"Content-Type: application/pdf; name*0=a; name*1=b.pdf\r\n\r\nx\r\n";
        assert_eq!(parse(ok).opaque(), None);
    }

    #[test]
    fn duplicate_content_headers_compare_raw_values() {
        // Identical duplicates (modulo surrounding whitespace) stay parsed.
        let same = b"From: a@x\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Type:  text/plain; charset=utf-8 \r\n\r\nhi\r\n";
        assert!(parse(same).opaque().is_none());
        for v in ["text/plain; charset=\"utf-8\"", "text/plain;charset=utf-8"] {
            let raw = format!("From: a@x\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Type: {v}\r\n\r\nhi\r\n");
            assert_eq!(
                parse(raw.as_bytes()).opaque(),
                Some(Opaque::Ambiguous),
                "{v}"
            );
        }
        let cd = b"From: a@x\r\nContent-Disposition: attachment; filename=a.txt\r\nContent-Disposition: attachment; filename=A.txt\r\n\r\nhi\r\n";
        assert_eq!(parse(cd).opaque(), Some(Opaque::Ambiguous));
        // Duplicate parameter names are still caught case-insensitively.
        let dp =
            b"From: a@x\r\nContent-Type: multipart/mixed; boundary=A; BOUNDARY=B\r\n\r\n--A--\r\n";
        assert_eq!(parse(dp).opaque(), Some(Opaque::Ambiguous));
    }

    #[test]
    fn plausible_signed_and_encrypted_still_pass() {
        let sp = Options {
            signed_passthrough: true,
            ..Default::default()
        };
        let pgp = b"From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/pgp-signature; name=signature.asc\r\nContent-Disposition: attachment; filename=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--B--\r\n";
        let (n, s, out) = run(pgp, &sp);
        assert!(n.is_empty() && s == "signed");
        assert_eq!(out.as_bytes(), pgp);
        let smime = b"From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pkcs7-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--B\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Disposition: attachment; filename=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\nMIHBBgkqhkiG9w0BBwKggbMwgbACAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBMYGOMIGLAgEBMCQwDDEKMAgGA1UEAwwBdAIUJXRRYmZ2l3XvN6JGk3pN9D95iWQwCwYJYIZIAWUDBAIBMAoGCCqGSM49BAMCBEcwRQIgGruv8SYCzmbjoD+S2hyaJXV8kHYkc6vVHs/WBa/MlIMCIQC0b8S7wvO/C9CdizOekAGsO333Aw8JV3+xGAxHypQBQA==\r\n--B--\r\n";
        assert_eq!(run(smime, &sp).1, "signed");
        // A text body with a begin line (even of a harmless file) does
        // not: the line must be defanged.
        let ok_uu = String::from_utf8_lossy(pgp).replace(
            "hello\r\n",
            "see\r\nbegin 644 notes.txt\r\n#35H*\r\n`\r\nend\r\n",
        );
        assert_eq!(run(ok_uu.as_bytes(), &sp).1, "");
        // A non-armored signature body is not kept.
        let fake = String::from_utf8_lossy(pgp).replace("-----BEGIN PGP SIGNATURE-----", "MZ");
        let (n, s, _) = run(fake.as_bytes(), &sp);
        assert_eq!((n.len(), s.as_str()), (1, ""));
        // S/MIME enveloped-data with both names smime.p7m stays encrypted.
        let env = b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\r\nContent-Disposition: attachment; filename=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n";
        assert_eq!(run(env, &Options::default()).1, "encrypted");
    }
}

/// Header charsets and leading BOM bytes in names; uuencode transfer
/// encodings naming their file.
#[cfg(test)]
mod r4_tests {
    use super::*;

    fn exe(n: &str) -> bool {
        n.to_ascii_lowercase().ends_with(".exe")
    }

    fn run(raw: &[u8], o: &Options) -> (Vec<String>, String) {
        let mut root = parse(raw);
        let r = extract_with(&mut root, o, &exe).unwrap();
        (
            r.attachments.iter().map(|a| a.filename.clone()).collect(),
            r.skipped,
        )
    }

    const BOM_NAMES: &[&str] = &[
        "filename=\"=?iso-8859-1?Q?=FF=FEinvoice.exe?=\"",
        "filename*=iso-8859-1''%FF%FEinvoice.exe",
        "filename*=utf-8''%FF%FEinvoice.exe",
        "filename*=x-unknown''%FF%FEinvoice.exe",
        "filename*=iso-2022-kr''%FF%FEinvoice.exe",
        "filename=\"=?utf-16le?Q?=FF=FEinvoice.exe?=\"",
        "filename*0*=iso-8859-1''%FF%FEinv; filename*1=oice.exe",
    ];

    #[test]
    fn bom_bytes_in_names_do_not_hide_the_extension() {
        assert_eq!(
            crate::mimeproc::decode_header("=?iso-8859-1?Q?=FF=FEinvoice.exe?="),
            "ÿþinvoice.exe"
        );
        for n in BOM_NAMES {
            let raw = format!(
                "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; {n}\r\n\r\nMZ\r\n"
            );
            let p = parse(raw.as_bytes());
            assert!(
                p.safe_names().iter().any(|s| exe(s)),
                "{n}: {:?}",
                p.names()
            );
            // Also as the Content-Type name.
            let raw = format!(
                "Content-Type: application/octet-stream; {}\r\n\r\nMZ\r\n",
                n.replace("filename", "name")
            );
            let p = parse(raw.as_bytes());
            assert!(
                p.safe_names().iter().any(|s| exe(s)),
                "ct {n}: {:?}",
                p.names()
            );
        }
    }

    #[test]
    fn signed_passthrough_with_bom_named_exe_is_extracted() {
        let sp = Options {
            signed_passthrough: true,
            ..Default::default()
        };
        for n in BOM_NAMES {
            let raw = format!(
                "From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n\
--B\r\nContent-Type: multipart/mixed; boundary=C\r\n\r\n--C\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--C\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; {n}\r\n\r\nMZ\r\n--C--\r\n\
--B\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--B--\r\n"
            );
            let (names, skipped) = run(raw.as_bytes(), &sp);
            assert_ne!(skipped, "signed", "{n}");
            assert!(names.iter().any(|s| exe(s)), "{n}: {names:?}");
        }
    }

    #[test]
    fn uuencode_transfer_encoding_names_the_file() {
        let sp = Options {
            signed_passthrough: true,
            ..Default::default()
        };
        let part = "Content-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n\
begin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n";
        let p = parse(part.as_bytes());
        assert_eq!(p.uu_names(), vec!["evil.exe".to_string()]);
        let (names, _) = run(
            format!("From: a@x\r\n{part}").as_bytes(),
            &Options::default(),
        );
        assert_eq!(names, vec!["evil.exe".to_string()]);
        let signed = format!(
            "From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n\
--B\r\n{part}--B\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--B--\r\n"
        );
        let (names, skipped) = run(signed.as_bytes(), &sp);
        assert_ne!(skipped, "signed");
        assert!(names.iter().any(|s| exe(s)), "{names:?}");
    }
}

/// uuencode / yEnc / BinHex begin lines in kept text parts are defanged
/// (indented), the body otherwise left as it is, and decoded copies
/// extracted.
#[cfg(test)]
mod defang_tests {
    use super::tests::PNG_1X1;
    use super::*;

    const EXE: &[u8] =
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8 payload payload payload";

    /// `data` uuencoded as "begin 644 `name`" (LF line endings).
    fn uuencode(name: &str, data: &[u8]) -> String {
        let enc = |v: u8| if v == 0 { '`' } else { (v + b' ') as char };
        let mut s = format!("begin 644 {name}\n");
        for chunk in data.chunks(45) {
            s.push(enc(chunk.len() as u8));
            let mut c = chunk.to_vec();
            while c.len() % 3 != 0 {
                c.push(0);
            }
            for t in c.chunks(3) {
                s.push(enc(t[0] >> 2));
                s.push(enc(((t[0] << 4) | (t[1] >> 4)) & 63));
                s.push(enc(((t[1] << 2) | (t[2] >> 6)) & 63));
                s.push(enc(t[2] & 63));
            }
            s.push('\n');
        }
        s.push_str("`\nend\n");
        s
    }

    /// Every uuencoded character in ' '..'?' moved up by 64, to lowercase:
    /// Thunderbird's DEC(c) = (c - ' ') & 077 decodes it the same.
    fn lower_shift(block: &str) -> String {
        block
            .split_inclusive('\n')
            .enumerate()
            .map(|(i, l)| {
                if i == 0 || l.starts_with("end") {
                    return l.to_string();
                }
                l.chars()
                    .map(|c| {
                        if c > ' ' && c < '@' {
                            ((c as u8) + 64) as char
                        } else {
                            c
                        }
                    })
                    .collect()
            })
            .collect()
    }

    /// Variants Thunderbird still decodes.
    fn variants(name: &str) -> Vec<(&'static str, String)> {
        let b = uuencode(name, EXE);
        let (first, rest) = b.split_once('\n').unwrap();
        let (data1, rest2) = rest.split_once('\n').unwrap();
        vec![
            ("plain", b.clone()),
            ("blank line", format!("{first}\n\n{rest}")),
            ("zero-length", format!("{first}\n`\n{rest}")),
            ("junk line", format!("{first}\n\n`\n\n{rest}")),
            ("trailing", format!("{first}\n{data1} x\n{rest2}")),
            ("no end", b.trim_end_matches("`\nend\n").to_string()),
            ("lowercase", lower_shift(&b)),
        ]
    }

    fn crlf(s: &str) -> String {
        s.replace('\n', "\r\n")
    }

    /// `text` with " " in front of each line starting with one of `begins`.
    fn defanged(text: &str, begins: &[&str]) -> String {
        let mut t = format!("\n{text}");
        for b in begins {
            t = t.replace(&format!("\n{b}"), &format!("\n {b}"));
        }
        t[1..].to_string()
    }

    /// Runs extract on `raw`: the result, the relayed message and the
    /// decoded body of its first text/plain leaf.
    fn run(raw: &str, o: &Options) -> (ExtractResult, String, String) {
        let mut p = parse(raw.as_bytes());
        let r = extract(&mut p, o).unwrap();
        let out = String::from_utf8_lossy(&p.to_bytes()).to_string();
        fn body(p: &Part) -> Option<String> {
            if p.is_multipart() {
                return p.children.iter().find_map(body);
            }
            (p.media_type().0 == "text/plain")
                .then(|| String::from_utf8_lossy(&p.decode_body()).to_string())
        }
        let b = body(&p).unwrap_or_default();
        (r, out, b)
    }

    #[test]
    fn defang_lines() {
        for (input, want) in [
            (
                "hi\nbegin 644 a.exe\n#35H*\nend\n",
                "hi\n begin 644 a.exe\n#35H*\nend\n",
            ),
            (
                "begin 0600 Monday.\r\nok\r\n",
                " begin 0600 Monday.\r\nok\r\n",
            ),
            ("begin\t644\tx\n", " begin\t644\tx\n"),
            ("begin  0755 \n", " begin  0755 \n"),
            ("a\rbegin 644 x\r\n", "a\r begin 644 x\r\n"),
            (
                "=ybegin line=128 size=2 name=a\nxx\n",
                " =ybegin line=128 size=2 name=a\nxx\n",
            ),
            ("=ybegin of the story\n", " =ybegin of the story\n"),
            (
                "x\n(This file must be converted with BinHex 5.0)\n:a:\n",
                "x\n (This file must be converted with BinHex 5.0)\n:a:\n",
            ),
            ("We begin 644 tests.\n", "We begin 644 tests.\n"),
            (" begin 644 x\n", " begin 644 x\n"),
            (
                "begin 64 x\nbegin 77777 x\nbegin 644\nbeginning 644 x\nbegin 6448x\n",
                "begin 64 x\nbegin 77777 x\nbegin 644\nbeginning 644 x\nbegin 6448x\n",
            ),
            ("=ybegin\n", "=ybegin\n"),
            (
                "see (This file must be converted with BinHex 4.0)\n",
                "see (This file must be converted with BinHex 4.0)\n",
            ),
        ] {
            let got = defang_encoded_lines(input.as_bytes(), DEFANG_PREFIX);
            let got_s = got
                .as_ref()
                .map(|(t, _)| String::from_utf8_lossy(t).to_string())
                .unwrap_or_else(|| input.to_string());
            assert_eq!(got_s, want, "{input:?}");
            assert_eq!(
                has_encoded_line(input.as_bytes()),
                input != want,
                "{input:?}"
            );
            assert!(!has_encoded_line(got_s.as_bytes()), "{input:?}");
        }
    }

    #[test]
    fn defanged_body_is_otherwise_identical_and_reencoded() {
        use base64::Engine;
        let text = format!(
            "Hello,\n\nsee below.\n\n{}bye\n",
            uuencode("invoice.exe", EXE)
        );
        let want = crlf(&defanged(&text, &["begin 644 invoice.exe"]));
        for cte in ["", "7bit", "8bit", "quoted-printable", "base64"] {
            let body = match cte {
                "quoted-printable" => String::from_utf8(encode_qp(crlf(&text).as_bytes())).unwrap(),
                "base64" => format!(
                    "{}\r\n",
                    base64::engine::general_purpose::STANDARD.encode(crlf(&text))
                ),
                _ => crlf(&text),
            };
            let mut hdr =
                "From: a@b.c\r\nContent-Type: text/plain; charset=iso-8859-1\r\n".to_string();
            if !cte.is_empty() {
                hdr.push_str(&format!("Content-Transfer-Encoding: {cte}\r\n"));
            }
            let (r, out, got) = run(&format!("{hdr}\r\n{body}"), &Options::default());
            assert_eq!(got, want, "{cte}");
            if matches!(cte, "" | "7bit" | "8bit") {
                assert!(out.ends_with(&format!("\r\n\r\n{want}")), "{cte}: {out}");
            }
            assert!(out.contains("charset=iso-8859-1"), "{cte}: {out}");
            if !cte.is_empty() {
                assert!(
                    out.contains(&format!("Content-Transfer-Encoding: {cte}")),
                    "{cte}: {out}"
                );
            }
            assert_eq!(r.defanged, 1, "{cte}");
            assert_eq!(r.attachments.len(), 1, "{cte}");
            assert_eq!(r.attachments[0].filename, "invoice.exe");
            assert_eq!(r.attachments[0].data, EXE);
        }
        // yEnc and BinHex.
        // ASCII after encoding, so the test text stays a str.
        const YDATA: &[u8] = b"0123456789:;<=>?@ABCDEF";
        let mut y = String::from("=ybegin line=128 size=23 name=evil.exe\n");
        for &c in YDATA {
            let mut e = c.wrapping_add(42);
            if matches!(e, 0 | b'\n' | b'\r' | b'=') {
                y.push('=');
                e = e.wrapping_add(64);
            }
            y.push(e as char);
        }
        y.push_str("\n=yend size=26\n");
        for (block, begin, name) in [
            (y.as_str(), "=ybegin ", "evil.exe"),
            (
                "(This file must be converted with BinHex 4.0)\n\n:$f*TEQKPH#jdCA0d,R0TG!:\n",
                "(This file",
                "attachment.hqx",
            ),
        ] {
            let text = format!("see below\n{block}thanks\n");
            let raw = format!(
                "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{}",
                crlf(&text)
            );
            let (r, _, got) = run(&raw, &Options::default());
            assert_eq!(got, crlf(&defanged(&text, &[begin])), "{block:?}");
            assert_eq!(r.attachments.len(), 1, "{block:?}");
            assert_eq!(r.attachments[0].filename, name);
        }
        let (r, _, _) = run(
            &format!(
                "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{}",
                crlf(&y)
            ),
            &Options::default(),
        );
        assert_eq!(r.attachments[0].data.as_slice(), YDATA);
        // No Content-Type: text/plain. HTML: left alone.
        let (r, _, got) = run(
            "From: a@b.c\r\n\r\nsee\r\nbegin 644 evil.exe\r\n#35H*\r\nend\r\n",
            &Options::default(),
        );
        assert_eq!(got, "see\r\n begin 644 evil.exe\r\n#35H*\r\nend\r\n");
        assert_eq!(r.attachments.len(), 1);
        let html = "From: a@b.c\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\nbegin 644 invoice.exe\r\n#35H*\r\nend\r\n";
        let (r, out, _) = run(html, &Options::default());
        assert_eq!(
            (r.defanged, r.attachments.len(), out.as_str()),
            (0, 0, html)
        );
        // format=flowed: two spaces, one of them space-stuffing.
        let (_, _, got) = run(
            "From: a@b.c\r\nContent-Type: text/plain; format=flowed\r\n\r\nbegin 644 a.exe\r\n#35H*\r\nend\r\n",
            &Options::default(),
        );
        assert_eq!(got, "  begin 644 a.exe\r\n#35H*\r\nend\r\n");
        // A re-encoded QP line never looks like a boundary.
        let raw = "From: a@b.c\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nbegin 644 a.exe\r\n=2D-B--\r\n--B--\r\n";
        let (_, out, got) = run(raw, &Options::default());
        assert!(got.contains("\r\n--B--"), "{got:?}");
        assert_eq!(parse(out.as_bytes()).children().len(), 1, "{out}");
    }

    #[test]
    fn thunderbird_bypasses_are_defanged_and_extracted() {
        for (raw_name, want) in [
            ("invoice.exe .", "invoice.exe"),
            ("invoice.exe. .", "invoice.exe"),
            ("evil.exe .", "evil.exe"),
            ("evil.html .", "evil.html"),
            ("evil.exe . ", "evil.exe"),
            ("x.library-ms", "x.library-ms"),
            ("a.settingcontent-ms", "a.settingcontent-ms"),
            ("Q4 report.url", "Q4 report.url"),
            ("my file.xll", "my file.xll"),
            ("my page.mht", "my page.mht"),
        ] {
            for (v, block) in variants(raw_name) {
                let text = format!("Hello,\n\n{block}\nbye\n");
                let raw = format!(
                    "From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{}",
                    crlf(&text)
                );
                let (r, _, got) = run(&raw, &Options::default());
                assert_eq!(
                    got,
                    crlf(&defanged(&text, &["begin 644 "])),
                    "{raw_name:?} {v}"
                );
                assert_eq!(r.attachments.len(), 1, "{raw_name:?} {v}");
                assert_eq!(r.attachments[0].filename, want, "{raw_name:?} {v}");
                assert!(r.attachments[0].data.starts_with(EXE), "{raw_name:?} {v}");
            }
        }
        // A NUL in the name (quoted-printable "=00") is dropped.
        let qp = "From: a@b.c\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nsee\r\nbegin=20644 evil.exe=00\r\n#35H*\r\nend\r\n";
        let (r, _, got) = run(qp, &Options::default());
        assert!(got.contains("\r\n begin 644 evil.exe\0\r\n"), "{got:?}");
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].filename, "evil.exe");
    }

    /// The copies get the configured blocked-extension verdict by their
    /// cleaned names (the service applies it to the extracted filename).
    #[test]
    fn copies_carry_names_for_the_blocked_extension_gate() {
        let set: std::collections::HashSet<String> = [
            "exe",
            "library-ms",
            "xll",
            "mht",
            "settingcontent-ms",
            "html",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for (name, blocked) in [
            ("evil.exe", true),
            ("invoice.exe .", true),
            ("evil.exe . ", true),
            ("evil.html .", true),
            ("x.library-ms", true),
            ("my file.xll", true),
            ("my page.mht", true),
            ("a.settingcontent-ms", true),
            ("Q4 report.url", false),
            ("notes.txt", false),
        ] {
            let raw =
                format!("From: a@b.c\r\n\r\nsee\r\nbegin 644 {name}\r\n#35H*\r\n`\r\nend\r\n");
            let (r, _, _) = run(&raw, &Options::default());
            assert_eq!(r.attachments.len(), 1, "{name}");
            assert_eq!(
                crate::service::is_blocked_for_test(&set, &r.attachments[0].filename),
                blocked,
                "{name}"
            );
        }
    }

    #[test]
    fn prose_begin_lines_only_indented() {
        for (text, begin) in [
            (
                "Hi team,\n\nThe meeting will\nbegin 1400 sharp.\n------\nAgenda:\n1. Budget\n2. Hiring\n\n-- \nKim Minsu\n",
                "begin 1400 sharp.",
            ),
            ("We will\nbegin 2026 strong.\nPlease review the plan.\n", "begin 2026 strong."),
            ("Classes\nbegin 0600 Monday.\n", "begin 0600 Monday."),
            ("Attached:\nbegin 2026 report.pdf\nThanks\n", "begin 2026 report.pdf"),
        ] {
            let raw = format!("From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{}", crlf(text));
            let (r, _, got) = run(&raw, &Options::default());
            assert_eq!(got, crlf(&defanged(text, &[begin])), "{begin}");
            assert_eq!(r.defanged, 1);
            assert!(r.attachments.iter().all(|a| !a.data.is_empty()
                && a.filename != OVERFLOW_NAME
                && a.content_type == "application/octet-stream"));
        }
        for text in [
            "We begin 644 tests tomorrow.\r\nThe end\r\n",
            "  begin 644 x\r\n",
            "begin 12 things\r\n",
        ] {
            let raw = format!("From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{text}");
            let (r, out, _) = run(&raw, &Options::default());
            assert_eq!((r.defanged, r.attachments.len()), (0, 0));
            assert_eq!(out, raw);
        }
    }

    #[test]
    fn signed_passthrough_refused_for_encoded_lines() {
        let sp = Options {
            signed_passthrough: true,
            ..Default::default()
        };
        let signed = |body: &str| {
            format!("From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n{body}--B\r\nContent-Type: application/pgp-signature; name=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--B--\r\n")
        };
        assert_eq!(
            run(&signed("hello\r\nWe begin 644 tests.\r\n"), &sp)
                .0
                .skipped,
            "signed"
        );
        for line in [
            "begin 644 evil.exe\r\n#35H*\r\nend",
            "begin 0600 Monday.",
            "=ybegin line=128 size=2 name=a.txt\r\nxx\r\n=yend",
            "(This file must be converted with BinHex 4.0)\r\n:abc:",
        ] {
            let (r, out, got) = run(&signed(&format!("see\r\n{line}\r\n")), &sp);
            assert_eq!(r.skipped, "", "{line}");
            assert!(r.signature_removed && r.defanged == 1, "{line}");
            let first = line.split("\r\n").next().unwrap();
            assert!(got.contains(&format!("see\r\n {first}")), "{line}: {got:?}");
            assert!(!out.contains("multipart/signed"), "{line}: {out}");
        }
    }

    #[test]
    fn copies_are_bounded() {
        let mut body = String::new();
        for _ in 0..MAX_ATTACHMENTS + 10 {
            body.push_str("begin 644 a.exe\r\n#35H*\r\nend\r\n");
        }
        let raw = format!("From: a@x\r\nContent-Type: text/plain\r\n\r\n{body}");
        let (r, _, got) = run(&raw, &Options::default());
        assert_eq!(r.defanged, MAX_ATTACHMENTS + 10);
        assert!(!got.contains("\r\nbegin"));
        assert_eq!(r.attachments.len(), MAX_ATTACHMENTS);
        assert_eq!(r.attachments.last().unwrap().filename, OVERFLOW_NAME);
        // Shared with MIME entities.
        let mut mp = String::from("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n");
        for _ in 0..MAX_PARTS {
            mp.push_str(&format!(
                "--B\r\nContent-Type: text/plain\r\n\r\n{}\r\n",
                "begin 644 a.exe\r\n#35H*\r\nend"
            ));
        }
        mp.push_str("--B--\r\n");
        let (r, _, _) = run(&mp, &Options::default());
        assert!(r.attachments.len() <= MAX_ATTACHMENTS);
    }

    #[test]
    fn decoding_is_thunderbird_lenient() {
        let (b, _) = encoded_blocks(lower_shift(&uuencode("a.exe", EXE)).as_bytes(), 10);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].data, EXE);
        let (b, _) = encoded_blocks(
            b"begin 644 a.exe\n#35H*\nend\ntext\nbegin 644 b.exe\n\ncsuHj\nend\n",
            10,
        );
        assert_eq!(b.len(), 2);
        assert_eq!(
            (b[1].name.as_str(), b[1].data.as_slice()),
            ("b.exe", &b"MZ\n"[..])
        );
        for begin in [
            "=ybegin line=128 size=2 name=a",
            "=ybegin size=2 name=a",
            "=ybegin part=1 name=a",
            "=ybegin line=128",
        ] {
            let (b, _) = encoded_blocks(format!("{begin}\nwx\n=yend\n").as_bytes(), 10);
            assert_eq!(b.len(), 1, "{begin}");
            assert_eq!(b[0].data, b"MN", "{begin}");
        }
    }

    fn b64(d: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(d)
    }

    const UU_BODY: &[u8] = b"hi!\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n";

    fn signed(part: &str) -> String {
        format!("From: a@x\r\nContent-Type: multipart/signed; boundary=S; protocol=\"application/pgp-signature\"\r\n\r\n--S\r\n{part}\r\n--S\r\nContent-Type: application/pgp-signature; name=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n")
    }

    fn sp() -> Options {
        Options {
            signed_passthrough: true,
            ..Default::default()
        }
    }

    #[test]
    fn lenient_decoders() {
        let enc = b64(UU_BODY);
        assert!(enc.ends_with("=="));
        let mut mid = enc.trim_end_matches('=').to_string();
        assert_eq!(decode_base64_lenient(mid.as_bytes()), UU_BODY);
        mid.insert(10, '!');
        mid.insert(21, '.');
        mid.insert(30, '\n');
        assert_eq!(decode_base64_lenient(mid.as_bytes()), UU_BODY);
        // Padding mid-stream ends a quantum; decoding goes on.
        let two = format!("{}{}", b64(b"ab"), b64(b"cd"));
        assert_eq!(decode_base64_lenient(two.as_bytes()), b"abcd");
        assert_eq!(decode_base64_lenient(b"YW"), b"a");
        assert_eq!(decode_base64_lenient(b"Y"), b"");
        assert_eq!(
            decode_qp_lenient(b"a=3Db=3d=ZZ=\r\nc= \r\nd=\ne =4\r\nf=\r=0"),
            b"a=b==ZZcde =4\r\nf=0"
        );
        assert_eq!(cte_token(" Base64; x"), "base64");
        assert_eq!(cte_token("base64 (c)"), "base64");
        assert_eq!(cte_token("base64,"), "base64");
        assert_eq!(cte_token("quoted-printable(x)"), "quoted-printable");
        assert_eq!(cte_token(" (c) Base64"), "base64");
        assert_eq!(cte_token("(a (b) \\) c)(d)base64; x"), "base64");
        assert_eq!(cte_token(""), "");
        assert_eq!(cte_token("  "), "");
        // No token: unknown (fails closed), never the identity encoding.
        for v in ["(c)", "(unclosed base64", ";base64", ", 7bit", "(c) ;"] {
            let t = cte_token(v);
            assert!(!t.is_empty(), "{v:?}");
            assert!(!matches!(t.as_str(), "7bit" | "8bit" | "binary" | "base64"));
        }
        let mut p =
            parse(b"Content-Type: text/plain\r\nContent-Transfer-Encoding: (c)\r\n\r\nx\r\n");
        assert!(!p.is_decodable_cte());
        p.set_header("Content-Transfer-Encoding", "(c) base64");
        assert!(p.is_decodable_cte());
    }

    /// Strict decoding (mailparse) gave up on these and the begin line was
    /// relayed as it was.
    #[test]
    fn malformed_transfer_encodings_are_still_defanged() {
        let enc = b64(UU_BODY);
        let nopad = enc.trim_end_matches('=').to_string();
        let mut bang = enc.clone();
        bang.insert(12, '!');
        let mut dot = enc.clone();
        dot.insert(20, '.');
        let qp = "hi!=ZZ\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n=\r\n";
        let mut cases: Vec<(String, String)> = vec![
            ("base64".into(), nopad),
            ("base64".into(), bang),
            ("base64".into(), dot),
            ("quoted-printable".into(), qp.into()),
        ];
        for cte in ["base64; x", "base64 (c)", "base64,", "BASE64 ;"] {
            cases.push((cte.into(), enc.clone()));
        }
        for cte in [
            "quoted-printable; x",
            "quoted-printable (c)",
            "quoted-printable,",
        ] {
            cases.push((cte.into(), qp.into()));
        }
        for (cte, body) in cases {
            let part = format!(
                "Content-Type: text/plain\r\nContent-Transfer-Encoding: {cte}\r\n\r\n{body}"
            );
            let (r, out, got) = run(&format!("From: a@x\r\n{part}"), &Options::default());
            assert_eq!(r.defanged, 1, "{cte} {body:?}: {out}");
            assert!(
                got.contains("\r\n begin 644 evil.exe\r\n"),
                "{cte}: {got:?}"
            );
            assert_eq!(r.attachments.len(), 1, "{cte}");
            assert_eq!(r.attachments[0].filename, "evil.exe");
            let p = parse(out.as_bytes());
            for v in text_views(&p) {
                assert!(!has_encoded_line(&v), "{cte}: {out}");
            }
            let (r, out, _) = run(&signed(&part), &sp());
            assert_ne!(r.skipped, "signed", "{cte}");
            assert!(!out.contains("multipart/signed"), "{cte}");
        }
        // A transfer encoding that is not decoded: the text fails closed.
        let part = "Content-Type: text/plain\r\nContent-Transfer-Encoding: x-foo\r\n\r\nbegin 644 evil.exe\r\n#35H*\r\nend\r\n";
        let (r, out, _) = run(&format!("From: a@x\r\n{part}"), &Options::default());
        assert_eq!(r.attachments.len(), 1, "{out}");
        assert!(!out.contains("\r\nbegin 644"), "{out}");
        assert_ne!(run(&signed(part), &sp()).0.skipped, "signed");
    }

    fn banner_run(raw: &str) -> (ExtractResult, String) {
        let mut p = parse(raw.as_bytes());
        let r = extract(&mut p, &Options::default()).unwrap();
        insert_banner(
            &mut p,
            &Banner {
                text: "download: https://x/dl/1".into(),
                html: "<p>download</p>".into(),
            },
        );
        (r, String::from_utf8_lossy(&p.to_bytes()).to_string())
    }

    fn leaves(p: &Part, out: &mut Vec<Part>) {
        if p.is_multipart() {
            p.children.iter().for_each(|c| leaves(c, out));
        } else {
            out.push(p.clone());
        }
    }

    /// UTF-7 "+AC0ALQ-B" is "--B": the banner rewrite (UTF-8,
    /// quoted-printable) must not turn it into a delimiter.
    #[test]
    fn charset_conversion_cannot_forge_a_boundary() {
        let raw = "From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
Content-Type: text/plain; charset=utf-7\r\n\r\nhello\r\n+AC0ALQ-B\r\n\
Content-Type: application/octet-stream; name=x.exe\r\n\r\nMZ+AAA-\r\n+AC0ALQ-B+AC0ALQ-\r\n\
--B\r\nContent-Type: application/pdf; name=a.pdf\r\n\r\n%PDF\r\n--B--\r\n";
        let (r, out) = banner_run(raw);
        assert_eq!(r.attachments.len(), 1);
        let p = parse(out.as_bytes());
        let mut ls = Vec::new();
        leaves(&p, &mut ls);
        assert!(
            ls.iter()
                .all(|l| !l.names().iter().any(|n| n.contains("x.exe"))),
            "{out}"
        );
        let text: Vec<String> = ls.iter().filter_map(|l| l.text()).collect();
        assert!(
            text.iter()
                .any(|t| t.contains("\r\n--B\r\nContent-Type: application/octet-stream")),
            "{out}"
        );
        // UTF-7 is not rewritten (the banner has a part of its own): the
        // raw lines are the original ones, none starting with '-' (the
        // boundary is not even regenerated).
        assert_eq!(ls.len(), 3, "{out}");
        assert_eq!(p.boundary.as_deref(), Some("B"), "{out}");
        for l in &ls {
            assert!(
                l.raw_body()
                    .split(|&c| c == b'\n')
                    .all(|l| !l.starts_with(b"-")),
                "{out}"
            );
        }
    }

    /// A line that starts with "--" and the boundary is a delimiter to
    /// parsers that compare only the start of the line (Dovecot; RFC 2046
    /// §5.1.1), whatever follows and wherever it is, so the multipart gets a
    /// new boundary, also when nothing else changed. The delimiters of a
    /// longer boundary nested in it are the exception.
    #[test]
    fn boundary_prefix_collides() {
        let long = "L".repeat(80);
        let mixed = |b: &str, pre: &str, body: &str, epi: &str| {
            format!(
                "From: a@x\r\nContent-Type: multipart/mixed; boundary=\"{b}\"\r\n\r\n{pre}--{b}\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n{body}\r\n--{b}--\r\n{epi}"
            )
        };
        let nested = |o: &str, i: &str, inside: &str, after: &str| {
            format!(
                "From: a@x\r\nContent-Type: multipart/mixed; boundary=\"{o}\"\r\n\r\n--{o}\r\n\
Content-Type: multipart/alternative; boundary=\"{i}\"\r\n\r\n--{i}\r\nContent-Type: text/plain\r\n\r\nx{inside}\r\n\
--{i}--\r\n{after}\r\n--{o}--\r\n"
            )
        };
        let l5 = format!("{long}12345");
        for (name, raw, hit) in [
            (
                "plain",
                mixed(
                    "B2",
                    "pre --B2\r\n",
                    "-B2\r\n --B2\r\nx--B2\r\n--B",
                    "-- \r\nfooter\r\n",
                ),
                false,
            ),
            ("longer", mixed("B2", "", "--B20\r\nX: y", ""), true),
            ("space", mixed("B2", "", "--B2 x", ""), true),
            ("colon", mixed("B2", "", "--B2:", ""), true),
            ("NUL", mixed("B2", "", "--B2\0", ""), true),
            (
                "preamble",
                mixed("B2", "--B2 is mentioned\r\n", "", ""),
                true,
            ),
            ("epilogue", mixed("B2", "", "", "--B2\r\nX: y\r\n"), true),
            (
                "epilogue, no line break",
                mixed("B2", "", "", "x\r\n--B2x"),
                true,
            ),
            (
                "part header",
                mixed("B2", "", "", "")
                    .replace("Content-Type: text", "--B2: x\r\nContent-Type: text"),
                true,
            ),
            ("nested longer", nested("B2", "B20", "", ""), false),
            ("nested shorter", nested("B20", "B2", "", ""), false),
            (
                "nested, stray inner",
                nested("B2", "B20", "\r\n--B200", ""),
                true,
            ),
            (
                "nested, stray outer",
                nested("B2", "B20", "\r\n--B2x", ""),
                true,
            ),
            (
                "nested, after close",
                nested("B2", "B20", "", "--B20\r\nX: y"),
                true,
            ),
            (
                "70 characters",
                mixed(&l5, "", &format!("--{}", &long[..69]), ""),
                false,
            ),
            (
                "70 characters match",
                mixed(&l5, "", &format!("--{}9\r\nX: y", &long[..70]), ""),
                true,
            ),
            (
                "80 characters match",
                mixed(&l5, "", &format!("--{long}9\r\nX: y"), ""),
                true,
            ),
            (
                "nested, same 80",
                nested(&format!("{long}1"), &format!("{long}2"), "", ""),
                true,
            ),
        ] {
            let mut p = parse(raw.as_bytes());
            let r = extract(&mut p, &Options::default()).unwrap();
            assert!(r.attachments.is_empty() && !r.signature_removed, "{name}");
            assert_eq!(r.boundary_changed, hit, "{name}");
            let out = p.to_bytes();
            assert_eq!(out != raw.as_bytes(), hit, "{name}: {out:?}");
            let mut again = parse(&out);
            let r = extract(&mut again, &Options::default()).unwrap();
            assert!(!r.boundary_changed, "{name}: still collides");
        }
    }

    fn blocked_default(n: &str) -> bool {
        let e = name_ext(n);
        [
            "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "wsf", "hta",
        ]
        .contains(&e.as_str())
    }

    /// Mail as ordinary software writes it (testdata/ordinary, see its
    /// gen/generate.py; the same as the Go `TestOrdinaryMail`): without an
    /// attachment it is relayed byte for byte, and with one exactly that is
    /// extracted, while the body and the inline images stay.
    #[test]
    fn ordinary_mail_survives() {
        let dir = format!("{}/testdata/mime/ordinary", env!("CARGO_MANIFEST_DIR"));
        let expect = std::fs::read(format!("{dir}/expect.json")).unwrap();
        let expect: BTreeMap<String, serde_json::Value> = serde_json::from_slice(&expect).unwrap();
        assert!(expect.len() >= 90);
        let mut failed = Vec::new();
        for (name, e) in &expect {
            let raw = std::fs::read(format!("{dir}/{name}.mime")).unwrap();
            let list = |k: &str| -> Vec<String> { serde_json::from_value(e[k].clone()).unwrap() };
            let signed = e["signed"].as_bool().unwrap();
            for pass in [false, true] {
                let mut fail = |what: String| failed.push(format!("{name} ({pass}): {what}"));
                let o = Options {
                    keep_inline_images: true,
                    signed_passthrough: pass,
                    ..Default::default()
                };
                let mut p = parse(&raw);
                let r = extract_with(&mut p, &o, &blocked_default).unwrap();
                let through = pass && signed;
                if (r.skipped == "signed") != through {
                    fail(format!("skipped {:?}", r.skipped));
                }
                let want = if through { vec![] } else { list("attachments") };
                let got: Vec<&str> = r.attachments.iter().map(|a| a.filename.as_str()).collect();
                if got != want {
                    fail(format!("extracted {got:?}, want {want:?}"));
                    continue;
                }
                if r.signature_removed != (signed && !want.is_empty()) || r.defanged > 0 {
                    fail(format!("signature removed {}", r.signature_removed));
                }
                if want.is_empty() {
                    if r.boundary_changed || p.to_bytes() != raw {
                        fail("changed".into());
                    }
                    continue;
                }
                insert_banner(&mut p, &banner_for_test());
                let (before, out) = (parse(&raw), parse(&p.to_bytes()));
                let (mut was, mut now) = (Vec::new(), Vec::new());
                leaves(&before, &mut was);
                leaves(&out, &mut now);
                for s in list("body") {
                    if !now.iter().any(|l| l.text().is_some_and(|t| t.contains(&s))) {
                        fail(format!("body lost: {s}"));
                    }
                }
                for cid in list("inline") {
                    let image = |ls: &[Part]| {
                        let id = format!("<{cid}>");
                        let is = |l: &&Part| l.header("content-id").as_deref() == Some(&id);
                        ls.iter().find(is).map(|l| l.raw_body().to_vec())
                    };
                    if image(&now).is_none() || image(&now) != image(&was) {
                        fail(format!("inline image lost: {cid}"));
                    }
                }
            }
        }
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    /// The sections of a cut name are read by themselves only to find a
    /// program's extension; parameters that merely end in "name" are none.
    /// The same table as in the Go `TestCutNames`.
    #[test]
    fn cut_names() {
        let many = format!("x{}", "; filename*9=\"a.png\"".repeat(70));
        let long = format!(
            "filename*0=\"{}.exe\"; filename*1=\"_logo.png\"",
            "x".repeat(40)
        );
        for (cd, want) in [
            (r#"filename*0="a.v1"; filename*1=".2.png""#, None),
            (r#"filename*00="lo"; filename*01="go.png""#, None),
            (r#"filename*x="logo.png""#, None),
            (
                r#"filename="logo.png"; x-name=foo; X-FileName="a.dat""#,
                None,
            ),
            (r#"filename*1="go.png"; filename*0="lo""#, Some("logo.png")),
            (
                r#"filename*0="evil.exe"; filename*1=".png""#,
                Some("evil.exe.png"),
            ),
            (
                r#"filename*0*=utf-8''evil%2Eexe; filename*1=".png""#,
                Some("evil.exe.png"),
            ),
            (
                r#"filename*0="evil.odd"; filename*1=".png""#,
                Some("evil.odd"),
            ),
            (
                r#"filename*0="logo.png"; filename*1=".odt""#,
                Some("logo.png.odt"),
            ),
            (
                r#"filename*0="logo.odt"; filename*2=".png""#,
                Some("logo.odt.png"),
            ),
            (
                r#"filename*0="logo.odt"; filename*0*=".png""#,
                Some("logo.odt"),
            ),
            (
                r#"filename*00="logo"; filename*01=".odt""#,
                Some("logo.odt"),
            ),
            (r#"filename*x="logo.odt""#, Some("logo.odt")),
            (r#"(c)filename="logo.odt""#, Some("logo.odt")),
            (r#"x="; filename=logo.odt""#, Some("logo.odt")),
            (
                r#"filename="logo.png" name=logo.odt"#,
                Some("logo.png name=logo.odt"),
            ),
            (&many, Some("a.png")),
            (&long, Some("")),
        ] {
            let raw = format!(
                "Content-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\nhi\r\n--B\r\n\
Content-Type: image/png\r\nContent-ID: <x>\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: inline; {cd}\r\n\r\n{PNG_1X1}\r\n--B--\r\n"
            );
            let keep = Options {
                keep_inline_images: true,
                ..Default::default()
            };
            let mut p = parse(raw.as_bytes());
            let r = extract_with(&mut p, &keep, &|n: &str| n.ends_with(".odd")).unwrap();
            let got = r.attachments.first().map(|a| a.filename.as_str());
            assert_eq!(got.is_some(), want.is_some(), "{cd}: {got:?}");
            assert_eq!(p.to_bytes() == raw.as_bytes(), want.is_none(), "{cd}");
            if want != Some("") {
                assert_eq!(got, want, "{cd}");
            }
        }
    }

    /// Detached signatures under the names mail software gives them stay, in
    /// any case, unless the operator blocks the name; so do no other names,
    /// and no other content. The same table as in the Go `TestSignatureNames`.
    #[test]
    fn signature_names() {
        let sig = include_str!("../testdata/mime/pgp-detached.asc");
        let sig = sig.trim().replace('\n', "\r\n");
        let big = format!("{sig}{}", "\r\n".repeat(MAX_SIGNATURE));
        let asc = |n: &str| n.to_ascii_lowercase().ends_with(".asc");
        let none: &dyn Fn(&str) -> bool = &blocked_default;
        for pass in [false, true] {
            for (name, sig, blocked, keep) in [
                ("signature.asc", &sig[..], none, true),
                ("OpenPGP_signature.asc", &sig, none, true),
                ("OpenPGP_signature", &sig, none, true),
                ("openpgp-digital-signature.asc", &sig, none, true),
                ("OpenPGP-Digital-Signature.ASC", &sig, none, true),
                ("mail.sig", &sig, none, true),
                ("notes.asc", &sig, none, false),
                ("OpenPGP_signature.asc", &sig, &asc, false),
                ("OpenPGP_signature.asc", "hello", none, false),
                ("OpenPGP_signature.asc", &big, none, false),
            ] {
                let raw = format!(
                    "From: a@x.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n\
--S\r\nContent-Type: text/plain\r\n\r\nhello\r\n--S\r\nContent-Type: application/pgp-signature; name=\"{name}\"\r\n\
Content-Disposition: attachment; filename=\"{name}\"\r\n\r\n{sig}\r\n--S--\r\n"
                );
                let o = Options {
                    signed_passthrough: pass,
                    ..Default::default()
                };
                let mut p = parse(raw.as_bytes());
                let r = extract_with(&mut p, &o, blocked).unwrap();
                let kept = !r.signature_removed && p.to_bytes() == raw.as_bytes();
                assert_eq!(kept, keep, "{name} ({pass})");
                assert_eq!(r.skipped == "signed", keep && pass, "{name} ({pass})");
            }
        }
    }

    /// Something else than ";" after a text type: still a body, unless some
    /// software may read another type or a name.
    #[test]
    fn text_types_with_junk() {
        for (ct, keep) in [
            ("text/html, charset=utf-8", true),
            ("text/html,charset=utf-8", true),
            ("text/plain charset=utf-8", true),
            ("text/plain, charset=utf-8; format=flowed", true),
            ("text/html, application/x-msdownload", false),
            ("text/html, name=evil.hta", false),
            ("text/html, charset=utf-8; name=evil.hta", false),
            ("text, html", false),
            ("application/pdf, charset=utf-8", false),
        ] {
            let raw = format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: {ct}\r\n\r\nhi\r\n--B--\r\n");
            let mut p = parse(raw.as_bytes());
            if ct.starts_with("text/") && ct.contains("charset") {
                assert_eq!(p.children[0].media_type().1["charset"], "utf-8", "{ct}");
            }
            let r = extract(&mut p, &Options::default()).unwrap();
            assert_eq!(r.attachments.is_empty(), keep, "{ct}");
            assert_eq!(p.to_bytes() == raw.as_bytes(), keep, "{ct}");
        }
    }

    /// A multipart without its close delimiter ends with what is around it
    /// (RFC 2046 5.1.2): its parts are inspected like any others, it is
    /// relayed byte for byte when nothing is wrong, and it is closed when
    /// written anew. The same table as in the Go `TestUnclosedMultipart`.
    #[test]
    fn unclosed_multipart() {
        let alt = "Content-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\nContent-Type: text/plain\r\n\r\nhi\r\n--A\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n";
        let exe = "Content-Disposition: attachment; filename=evil.exe\r\n\r\nMZEVIL\r\n";
        for (raw, attachments, same) in [
            (alt.to_string(), 0, true),
            (format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n{alt}--B--\r\n"), 0, true),
            (format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n{alt}"), 0, true),
            (format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n{alt}--B\r\n{exe}--B--\r\n"), 1, false),
            (format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n{alt}--B\r\n{exe}"), 1, false),
            (format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n{alt}--A\r\n{exe}--B--\r\n"), 1, false),
            // Delimiters only some software sees.
            (format!("{alt}--A x\r\n{exe}"), 0, false),
            (format!("{alt}\n--A\n{}", exe.replace("\r\n", "\n")), 1, false),
        ] {
            let mut p = parse(raw.as_bytes());
            let r = extract(&mut p, &Options::default()).unwrap();
            assert_eq!(r.attachments.len(), attachments, "{raw}");
            if attachments > 0 {
                insert_banner(&mut p, &banner_for_test());
            }
            let out = String::from_utf8(p.to_bytes()).unwrap();
            assert_eq!(out == raw, same, "{raw}\n->\n{out}");
            if !same {
                assert!(!evil_visible(&out), "{out}");
                fn closed(p: &Part) -> bool {
                    !p.open_ended && p.children.iter().all(closed)
                }
                assert!(closed(&parse(out.as_bytes())), "{out}");
            }
        }
    }

    /// Many boundary parameters at every depth cost no more than none.
    #[test]
    fn delimiter_checks_are_linear() {
        let msg = |extra: usize, line: &str, n: usize| {
            let mut m = String::from("From: a@x\r\n");
            for d in 0..30 {
                let more: String = (0..extra)
                    .map(|i| format!("; x{i}-boundary=\"--------{d}q{i}\""))
                    .collect();
                m += &format!(
                    "Content-Type: multipart/mixed; boundary=\"L{d}q\"{more}\r\n\r\n--L{d}q\r\n"
                );
            }
            m += "Content-Type: text/plain\r\n\r\n";
            m += &line.repeat(n / line.len());
            m += "\r\n";
            for d in (0..30).rev() {
                m += &format!("--L{d}q--\r\n");
            }
            m
        };
        for (line, attach) in [
            ("-", false),
            ("--\r\n", false),
            ("--\r\n", true),
            ("--------1\r\n", false),
        ] {
            let mut took = Vec::new();
            for extra in [0, 15] {
                let mut raw = msg(extra, line, 2_000_000);
                if attach {
                    let at = "Content-Disposition: attachment; filename=a.pdf\r\n\r\nx\r\n--L29q\r\nContent-Type: text/plain";
                    raw = raw.replace("Content-Type: text/plain", at);
                }
                let t = std::time::Instant::now();
                let mut p = parse(raw.as_bytes());
                extract(&mut p, &Options::default()).unwrap();
                p.to_bytes();
                took.push(t.elapsed().as_secs_f64());
            }
            assert!(took[1] < 5.0 * took[0] + 0.5, "{line:?} {attach}: {took:?}");
        }
    }

    /// Only a repeat with another value (the boundary: any) is ambiguous.
    #[test]
    fn repeated_parameters() {
        for (ct, want) in [
            ("text/plain; charset=utf-8; charset=utf-8", None),
            ("text/plain; charset=utf-8; Charset=\"utf-8\"", None),
            (
                "text/plain; charset=utf-8; charset=euc-kr",
                Some(Opaque::Ambiguous),
            ),
            ("text/plain; x=a; (c)x=b", Some(Opaque::Ambiguous)),
            (
                "multipart/mixed; boundary=B; boundary=B",
                Some(Opaque::Ambiguous),
            ),
            ("multipart/mixed; boundary=B; charset=x; charset=x", None),
            // Repeated fields: the case of what has none does not matter.
            (
                "text/plain; charset=utf-8\r\nContent-Type: TEXT/plain; Charset=UTF-8",
                None,
            ),
            (
                "text/plain\r\nContent-Transfer-Encoding: 8bit\r\nContent-Transfer-Encoding: 8BIT",
                None,
            ),
            (
                "text/plain\r\nContent-Transfer-Encoding: 8bit\r\nContent-Transfer-Encoding: 7bit",
                Some(Opaque::Ambiguous),
            ),
            (
                "text/plain; name=a\r\nContent-Type: text/plain; name=A",
                Some(Opaque::Ambiguous),
            ),
            (
                "multipart/mixed; boundary=B\r\nContent-Type: multipart/mixed; boundary=b",
                Some(Opaque::Ambiguous),
            ),
        ] {
            let raw = format!("Content-Type: {ct}\r\n\r\n--B\r\n\r\nhi\r\n--B--\r\n");
            assert_eq!(parse(raw.as_bytes()).opaque(), want, "{ct}");
        }
    }

    fn readings_corpus(dir: &str) -> Vec<(String, Vec<u8>)> {
        let d = format!(
            "{}/testdata/mime/readings/{dir}",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(d)
            .unwrap()
            .map(|f| {
                let f = f.unwrap();
                (
                    f.file_name().into_string().unwrap(),
                    std::fs::read(f.path()).unwrap(),
                )
            })
            .collect();
        v.sort();
        assert!(v.len() >= 10, "{dir}");
        v
    }

    /// A header block with evil.exe that some reader of `msg` would find:
    /// after any line starting with "--" and any reading of any boundary
    /// parameter in it. Independent of the code under test; the corpus was
    /// checked against Dovecot, Python's email, MIME::Parser and Email::MIME.
    fn evil_visible(msg: &str) -> bool {
        let fold = regex::Regex::new(r"\r\n[ \t]+").unwrap();
        let param = regex::Regex::new(r"(?i)boundary[^=\r\n]*=[ \t]*([^\r\n]*)").unwrap();
        let mut bounds = Vec::new();
        for text in [fold.replace_all(msg, ""), fold.replace_all(msg, " ")] {
            for m in param.captures_iter(&text) {
                let v = &m[1];
                let v = match v.strip_prefix('"') {
                    Some(q) => q.split('"').next().unwrap(),
                    None => v
                        .split(|c| " \t()<>@,;:\\\"/[]?=".contains(c))
                        .next()
                        .unwrap(),
                };
                let v = v.trim();
                let bare = v.trim_matches(|c| "<>'".contains(c));
                let cut: String = v.chars().take(80).collect();
                bounds.extend([v, bare, &cut].map(|v| format!("--{v}")));
            }
        }
        let lines: Vec<&str> = msg.split("\r\n").collect();
        lines.iter().enumerate().any(|(i, l)| {
            bounds.iter().any(|b| l.starts_with(b))
                && lines[i + 1..]
                    .iter()
                    .take_while(|h| !h.is_empty())
                    .any(|h| h.to_lowercase().contains("evil.e"))
        })
    }

    /// Messages in which other mail software sees an attachment this parser
    /// does not (see `evil_visible`): none is relayed as it is, with or
    /// without signed passthrough.
    #[test]
    fn readings_corpus_is_not_relayed() {
        for dir in ["attack", "signed"] {
            for (name, raw) in readings_corpus(dir) {
                for pass in [dir == "signed", false] {
                    let o = Options {
                        keep_inline_images: true,
                        signed_passthrough: pass,
                        ..Default::default()
                    };
                    let mut p = parse(&raw);
                    let exe = |n: &str| n.to_lowercase().ends_with(".exe");
                    let r = extract_with(&mut p, &o, &exe).unwrap();
                    assert_eq!(r.skipped, "", "{dir}/{name}");
                    if !r.attachments.is_empty() {
                        insert_banner(&mut p, &banner_for_test());
                    }
                    let out = p.to_bytes();
                    let shown = String::from_utf8_lossy(&out);
                    assert!(
                        out != raw && !evil_visible(&shown),
                        "{dir}/{name}: evil.exe still visible:\n{shown}"
                    );
                    assert!(
                        find_collisions(&parse(&out)).is_empty(),
                        "{dir}/{name}: still collides:\n{shown}"
                    );
                }
            }
        }
    }

    /// Ordinary signed mail is still passed through, byte for byte.
    #[test]
    fn ordinary_signed_passes_through() {
        let mut n = 0;
        for (name, raw) in readings_corpus("../roundtrip") {
            let mut p = parse(&raw);
            if p.media_type().0 != "multipart/signed" {
                continue;
            }
            n += 1;
            let o = Options {
                signed_passthrough: true,
                ..Default::default()
            };
            let exe = |n: &str| n.to_lowercase().ends_with(".exe");
            let r = extract_with(&mut p, &o, &exe).unwrap();
            assert_eq!(r.skipped, "signed", "{name}");
            assert!(p.to_bytes() == raw, "{name}: changed");
        }
        assert!(n >= 2, "corpus: {n} signed messages");
    }

    /// An ambiguous boundary with a preamble or an epilogue gets a fresh one
    /// that every reader reads alike, whatever the other parameters.
    #[test]
    fn ambiguous_boundary_is_rewritten() {
        for ct in [
            "multipart/mixed; boundary=a b",
            "multipart/mixed; x=\"y boundary=q\"; boundary=\"a b\"",
            "multipart/mixed (c); boundary=\"a b\"; y",
        ] {
            for (pre, epi) in [("pre\r\n", ""), ("", "footer\r\n"), ("", "")] {
                let raw =
                    format!("Content-Type: {ct}\r\n\r\n{pre}--a b\r\n\r\nhi\r\n--a b--\r\n{epi}");
                let mut p = parse(raw.as_bytes());
                let r = extract(&mut p, &Options::default()).unwrap();
                let framed = !(pre.is_empty() && epi.is_empty());
                assert_eq!(r.boundary_changed, framed, "{ct} {pre:?} {epi:?}");
                let out = p.to_bytes();
                assert_eq!(out != raw.as_bytes(), framed, "{ct}");
                if framed {
                    let p = parse(&out);
                    let b = p.boundary.as_deref().unwrap();
                    assert!(b.starts_with("secmail-"));
                    assert!(!paramread::delimiters(p.raw_value("content-type"), b).ambiguous);
                }
            }
        }
    }

    /// Names are read in every way clients read them, and any disposition
    /// but inline is an attachment.
    #[test]
    fn name_readings_are_extracted() {
        let exe = |n: &str| n.ends_with(".exe");
        let run = |h: &str| {
            let raw = format!(
                "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n{h}\r\n\r\nx\r\n--B--\r\n"
            );
            let mut p = parse(raw.as_bytes());
            let r = extract_with(&mut p, &Options::default(), &exe).unwrap();
            (r.attachments, p.to_bytes() == raw.as_bytes())
        };
        for (h, want) in [
            (
                r#"Content-Disposition: attachment; filename="evil.e\xe""#,
                "evil.exe",
            ),
            (
                r#"Content-Disposition: (c) attachment; (c)filename="evil.exe""#,
                "evil.exe",
            ),
            (
                r#"Content-Disposition: inline; (c)filename="evil.exe""#,
                "evil.exe",
            ),
            (
                r#"Content-Type: text/plain; (c)name="evil.exe""#,
                "evil.exe",
            ),
            (
                r#"Content-Type: text/plain; name*00="evil"; name*01=".exe""#,
                "evil.exe",
            ),
            (r#"Content-Type: text/plain; name*x="evil.exe""#, "evil.exe"),
            (
                "Content-Disposition: attachment; filename=report(1).exe",
                "report(1).exe",
            ),
            ("Content-Disposition: (c) attachment", "attachment.bin"),
        ] {
            let (a, _) = run(h);
            assert_eq!(a.len(), 1, "{h}");
            assert_eq!(a[0].filename, want, "{h}");
        }
        for h in [
            "Content-Disposition: inline (c)",
            "Content-Disposition: ",
            "Content-Type: text/plain; name=\"\"",
        ] {
            let (a, same) = run(h);
            assert!(a.is_empty() && same, "{h}: {a:?}");
        }
    }

    /// Signed passthrough: a collision inside the signed content removes the
    /// signature, one in the wrapper only changes the wrapper's boundary.
    #[test]
    fn boundary_collision_in_signed_passthrough() {
        let msg = |inside: &str, epi: &str| {
            format!(
                "From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\n\
Content-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\nContent-Type: text/plain\r\n\r\nhi{inside}\r\n--A--\r\n\
--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n{epi}"
            )
        };
        let o = Options {
            signed_passthrough: true,
            ..Default::default()
        };
        for (raw, changed, removed) in [
            (msg("", ""), false, false),
            (msg("\r\n--A9", ""), true, true),
            (msg("", "--S9\r\n"), true, false),
        ] {
            let mut p = parse(raw.as_bytes());
            let r = extract(&mut p, &o).unwrap();
            assert_eq!(
                (r.boundary_changed, r.signature_removed),
                (changed, removed),
                "{raw}"
            );
            let out = String::from_utf8(p.to_bytes()).unwrap();
            assert_eq!(out.contains("multipart/signed"), !removed, "{out}");
            assert_eq!(out.contains("boundary=A\r\n"), !removed, "{out}");
        }
    }

    /// A NUL in a part's header makes it opaque (quarantined whole).
    #[test]
    fn nul_in_part_header_is_ambiguous() {
        for h in [
            "X: a\0b\r\n",
            "Content-Disposition\0: attachment; filename=evil.exe\r\n",
        ] {
            let raw = format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nhi\0\r\n--B\r\n{h}\r\nMZEVIL\r\n--B--\r\n");
            let mut p = parse(raw.as_bytes());
            assert_eq!(p.children[1].opaque(), Some(Opaque::Ambiguous));
            assert_eq!(p.children[0].opaque(), None);
            let r = extract(&mut p, &Options::default()).unwrap();
            assert_eq!(r.attachments.len(), 1, "{h:?}");
            assert!(!String::from_utf8_lossy(&p.to_bytes()).contains("MZEVIL"));
        }
    }

    /// Begin lines in a preamble or an epilogue are defanged and their file
    /// extracted, around encrypted content too.
    #[test]
    fn preamble_and_epilogue_are_defanged() {
        let uu = "begin 644 evil.exe\r\n#34I%\r\n`\r\nend\r\n";
        let msg = |pre: &str, epi: &str| {
            format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n{pre}--B\r\n\r\nhi\r\n--B--\r\n{epi}")
        };
        for raw in [msg(uu, ""), msg("", uu)] {
            let mut p = parse(raw.as_bytes());
            let r = extract(&mut p, &Options::default()).unwrap();
            assert_eq!(r.defanged, 1);
            assert_eq!(r.attachments.len(), 1);
            assert_eq!(r.attachments[0].filename, "evil.exe");
            assert!(!has_encoded_line(&p.to_bytes()));
            assert_eq!(
                p.to_bytes(),
                raw.replace("begin 644", " begin 644").as_bytes()
            );
        }
    }

    /// A kept leaf line that a lenient parser reads as an ancestor's
    /// delimiter gets the ancestor a fresh boundary.
    #[test]
    fn boundary_collisions_are_fixed() {
        let raw = "From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR\r\n--B x\r\n\
--B\r\nContent-Type: application/pdf; name=a.pdf\r\n\r\n%PDF\r\n--B--\r\n";
        let (_, out) = banner_run(raw);
        let p = parse(out.as_bytes());
        assert_ne!(p.boundary.as_deref(), Some("B"), "{out}");
        assert_eq!(p.children.len(), 2, "{out}");
        assert!(p.children[1].text().unwrap().contains("\r\n--B x"), "{out}");
    }

    /// UTF-7 "+AGI-egin" is "begin" once the charset is decoded (the banner
    /// rewrites the text so): defanged there, and its copy extracted.
    #[test]
    fn begin_lines_after_charset_conversion_are_defanged() {
        let body = "see\r\n+AGI-egin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n";
        let part = format!("Content-Type: text/plain; charset=utf-7\r\n\r\n{body}");
        let raw = format!("From: a@x\r\n{part}");
        let (r, out, _) = run(&raw, &Options::default());
        assert!(r.defanged >= 1, "{out}");
        assert_eq!(r.attachments.len(), 1, "{out}");
        assert_eq!(r.attachments[0].filename, "evil.exe");
        let t = parse(out.as_bytes()).text().unwrap();
        assert!(t.contains("\r\n begin 644 evil.exe\r\n"), "{t:?}");
        assert!(!has_encoded_line(t.as_bytes()));
        let (_, out) = banner_run(&raw);
        let p = parse(out.as_bytes());
        let mut ls = Vec::new();
        leaves(&p, &mut ls);
        for l in &ls {
            for v in text_views(l) {
                assert!(!has_encoded_line(&v), "{out}");
            }
        }
        assert_ne!(run(&signed(&part), &sp()).0.skipped, "signed");
        // UTF-7 is no charset the banner rewrite reads: the part stays as
        // it is (defanged by extract) and the banner goes into its own part.
        let mut p = parse(raw.as_bytes());
        insert_banner(&mut p, &banner_for_test());
        let mut ls = Vec::new();
        leaves(&parse(&p.to_bytes()), &mut ls);
        assert!(ls.iter().any(|l| l.raw_body() == body.as_bytes()));
        // The banner rewrite defangs on its own too (UTF-16: "begin" only
        // in the charset reading).
        let utf16: Vec<u8> = body
            .replace("+AGI-", "b")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let raw = format!(
            "From: a@x\r\nContent-Type: text/plain; charset=utf-16le\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            b64(&utf16)
        );
        let mut p = parse(raw.as_bytes());
        insert_banner(&mut p, &banner_for_test());
        let mut ls = Vec::new();
        leaves(&parse(&p.to_bytes()), &mut ls);
        assert_eq!(ls.len(), 1);
        let t = ls[0].text().unwrap();
        assert!(t.contains("\r\n begin 644 evil.exe\r\n"), "{t:?}");
        assert!(t.contains("download"), "{t:?}");
        for l in &ls {
            for v in text_views(l) {
                assert!(!has_encoded_line(&v), "{v:?}");
            }
        }
    }

    fn banner_for_test() -> Banner {
        Banner {
            text: "download".into(),
            html: "<p>download</p>".into(),
        }
    }

    /// No Content-Type: Thunderbird ignores the transfer encoding and scans
    /// the raw lines.
    #[test]
    fn untyped_parts_are_scanned_raw() {
        let mut exe = String::from("begin 644 \r\n");
        for l in uuencode("x", EXE).lines().skip(1) {
            exe.push_str(l);
            exe.push_str("\r\n");
        }
        let part = format!("Content-Transfer-Encoding: x-uuencode\r\n\r\n{exe}");
        let (r, out, _) = run(&format!("From: a@x\r\n{part}"), &Options::default());
        assert_eq!(r.attachments.len(), 1, "{out}");
        assert_eq!(r.attachments[0].data, EXE);
        assert!(!out.contains("\r\nbegin 644"), "{out}");
        assert_ne!(run(&signed(&part), &sp()).0.skipped, "signed");
        // base64 over a raw block.
        let raw_block = "begin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n";
        let part = format!("Content-Transfer-Encoding: base64\r\n\r\n{raw_block}");
        let (r, out, _) = run(&format!("From: a@x\r\n{part}"), &Options::default());
        assert!(r.defanged >= 1, "{out}");
        assert_eq!(r.attachments.len(), 1, "{out}");
        assert_eq!(r.attachments[0].filename, "evil.exe");
        assert!(!has_encoded_line(parse(out.as_bytes()).raw_body()), "{out}");
        assert_ne!(run(&signed(&part), &sp()).0.skipped, "signed");
    }

    /// A headerless child of multipart/digest is a message/rfc822.
    #[test]
    fn digest_children_are_messages() {
        let raw = "From: a@x\r\nContent-Type: multipart/digest; boundary=D\r\n\r\n--D\r\n\r\n\
From: b@y\r\nSubject: inner\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n--I\r\nContent-Type: application/octet-stream; name=evil.exe\r\n\r\nMZ\r\n--I--\r\n--D--\r\n";
        let p = parse(raw.as_bytes());
        assert_eq!(p.children[0].media_type().0, "message/rfc822");
        let (r, _, _) = run(raw, &Options::default());
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].content_type, "message/rfc822");
        let blocked = |n: &str| n.ends_with(".exe");
        assert!(any_blocked_name(&p, &blocked));
    }

    /// Blocks that decode to nothing do not use up the copy budget.
    #[test]
    fn empty_blocks_do_not_consume_the_budget() {
        let mut body = String::new();
        for _ in 0..MAX_ATTACHMENTS + 10 {
            body.push_str("begin 644 a.exe\r\nend\r\n");
        }
        body.push_str("begin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n");
        let (b, more) = encoded_blocks(body.as_bytes(), 1);
        assert_eq!((b.len(), more), (1, None));
        let raw = format!("From: a@x\r\nContent-Type: text/plain\r\n\r\n{body}");
        let (r, _, _) = run(&raw, &Options::default());
        assert_eq!(r.defanged, MAX_ATTACHMENTS + 11);
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].filename, "evil.exe");
    }

    #[test]
    fn safe_qp_lines_stay_short() {
        let mut text = String::new();
        for n in [0, 1, 74, 75, 76, 150, 300] {
            text.push_str(&"-".repeat(n));
            text.push_str("\r\n");
            text.push_str(&"x".repeat(n));
            text.push_str("-----\r\n");
        }
        let q = encode_qp_safe(text.as_bytes());
        for l in q.split(|&c| c == b'\n') {
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            assert!(l.len() <= 76, "{}", String::from_utf8_lossy(l));
            assert!(!l.starts_with(b"-"), "{}", String::from_utf8_lossy(l));
        }
        assert_eq!(decode_qp_lenient(&q), text.as_bytes());
    }

    /// Only well-formed blocks count as files in their format.
    #[test]
    fn block_format_is_reported() {
        let prose = "Hi team, the workshop will\r\nbegin 1400 sharp in room 3.\r\nPlease bring your laptop and the quarterly report printouts with you.\r\nThanks, Kim\r\n";
        let (b, _) = encoded_blocks(prose.as_bytes(), 10);
        assert!(b.iter().all(|b| !b.well_formed));
        let (b, _) = encoded_blocks(uuencode("a.exe", EXE).as_bytes(), 10);
        assert!(b[0].well_formed);
        let (b, _) = encoded_blocks(b"=ybegin line=128 size=2 name=a\nwx\n=yend\n", 10);
        assert!(b[0].well_formed);
        let (b, _) = encoded_blocks(b"=ybegin of the story\nwx\n", 10);
        assert!(!b[0].well_formed);
        let (b, _) = encoded_blocks(
            b"(This file must be converted with BinHex 4.0)\n:abc:\n",
            10,
        );
        assert!(b[0].well_formed);
        let (b, _) = encoded_blocks(b"(This file must be converted with BinHex, said Bob)\n", 10);
        assert!(!b[0].well_formed);
    }
}

#[cfg(test)]
mod banner_charset_tests {
    use super::*;

    const KO: &str = "안녕하세요";
    const DL: &str = "download: https://x/dl/1";

    fn ban() -> Banner {
        Banner {
            text: DL.into(),
            html: "<p>download</p>".into(),
        }
    }

    /// multipart/mixed with the text part `headers` + `body` and an a.exe
    /// attachment, through extract and insert_banner.
    fn run(headers: &str, body: &[u8]) -> (ExtractResult, Part) {
        let mut raw = format!(
            "From: a@x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n{headers}\r\n\r\n"
        )
        .into_bytes();
        raw.extend_from_slice(body);
        raw.extend_from_slice(b"\r\n--B\r\nContent-Type: application/octet-stream; name=a.exe\r\nContent-Disposition: attachment; filename=a.exe\r\nContent-Transfer-Encoding: base64\r\n\r\nTVqQAA==\r\n--B--\r\n");
        let mut p = parse(&raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(r.attachments.iter().any(|a| a.filename == "a.exe"));
        insert_banner(&mut p, &ban());
        (r, parse(&p.to_bytes()))
    }

    fn leaves(p: &Part, out: &mut Vec<Part>) {
        if p.is_multipart() {
            p.children.iter().for_each(|c| leaves(c, out));
        } else {
            out.push(p.clone());
        }
    }

    fn all_leaves(p: &Part) -> Vec<Part> {
        let mut ls = Vec::new();
        leaves(p, &mut ls);
        ls
    }

    /// The text part is left byte-identical (headers too) and the banner
    /// comes in a part of its own.
    fn assert_untouched(headers: &str, body: &[u8]) -> Part {
        let (_, out) = run(headers, body);
        let ls = all_leaves(&out);
        let orig: Vec<&Part> = ls.iter().filter(|l| l.raw_body() == body).collect();
        assert_eq!(
            orig.len(),
            1,
            "{}",
            String::from_utf8_lossy(&out.to_bytes())
        );
        let ct = headers
            .lines()
            .find_map(|l| l.strip_prefix("Content-Type: "))
            .unwrap();
        assert_eq!(orig[0].header("content-type").as_deref(), Some(ct));
        assert!(
            ls.iter().any(|l| l.text().is_some_and(|t| t.contains(DL))),
            "banner missing"
        );
        assert!(
            ls.iter()
                .any(|l| l.text().is_some_and(|t| t.contains("<p>download</p>"))),
            "html banner missing"
        );
        out
    }

    /// The text part was rewritten in UTF-8, its text intact, with the
    /// banner appended.
    fn assert_rewritten(headers: &str, body: &[u8], mt: &str, want: &str) {
        let (_, out) = run(headers, body);
        let ls = all_leaves(&out);
        let l = ls
            .iter()
            .find(|l| l.media_type().0 == mt)
            .expect("text part");
        assert_eq!(
            l.media_type().1.get("charset").map(String::as_str),
            Some("utf-8")
        );
        let t = String::from_utf8(l.decode_body()).unwrap();
        assert!(t.contains(want), "{t:?}");
        assert!(
            t.contains(if mt == "text/html" {
                "<p>download</p>"
            } else {
                DL
            }),
            "{t:?}"
        );
        assert!(!t.contains('\u{FFFD}'), "{t:?}");
    }

    /// [`naive_params`] reads parameters as `mailparse` does.
    #[test]
    fn naive_params_are_those_of_mailparse() {
        for v in [
            "a/b",
            "a/b; name=x.pdf",
            "a/b; Name = \"x y.pdf\" ; x; =y",
            "a/b; name=\"a;b.exe\"",
            "a/b; name=\"; name=\"x",
            "a/b; name*=utf-8''%EA%B0%80.pdf",
            "a/b; name*=utf-8''%EA%B0%80.pdf; name=x",
            "a/b; name*=utf-7''+rAA-.pdf",
            "a/b; name*=x-unknown''a.pdf",
            "a/b; name*=a.pdf",
            "a/b; name*0=a; name*1=\"b.pdf\"; name*3=c",
            "a/b; name*0*=euc-kr''%B0; name*1*=%A1.pdf; name*2=x%41",
            "a/b; name*0=a; name*1*=%41%4; name*2*=%",
            "a/b; name*1*=utf-8''b; name*0*=utf-8'ko'a",
            "a/b; name*0*=utf-8''a; name*0=c; name*1=d",
        ] {
            assert_eq!(
                naive_params(v),
                mailparse::parse_content_type(v).params,
                "{v}"
            );
        }
    }

    /// (a) An unknown charset label: mailparse read every non-ASCII byte
    /// as U+FFFD, and the text was relabelled UTF-8.
    #[test]
    fn unknown_charset_is_not_rewritten() {
        let h = "Content-Type: text/plain; charset=unknown-8bit\r\nContent-Transfer-Encoding: 8bit";
        assert_untouched(h, KO.as_bytes());
        let h = "Content-Type: text/plain; charset=x-unheard-of";
        let (euc, _, _) = encoding_rs::EUC_KR.encode(KO);
        assert_untouched(h, &euc);
        // utf-7 is not an encoding_rs charset either.
        assert_untouched("Content-Type: text/plain; charset=utf-7", b"+1VjVWA-");
    }

    /// (b) A replacement encoding: the whole text was one U+FFFD.
    #[test]
    fn replacement_charsets_are_not_rewritten() {
        for cs in ["iso-2022-kr", "hz-gb-2312", "csiso2022kr", "iso-2022-cn"] {
            let h = format!("Content-Type: text/plain; charset={cs}");
            assert_untouched(&h, b"\x1b$)C\x0e:H3gGO<<?d\x0f");
        }
    }

    /// (c) No charset: UTF-8 text stays UTF-8 (8bit or base64), anything
    /// else that is not ASCII is left as it is.
    #[test]
    fn missing_charset_is_read_as_utf8_only() {
        let body = format!("{KO}\r\n");
        assert_rewritten(
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: 8bit",
            body.as_bytes(),
            "text/plain",
            KO,
        );
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(body.as_bytes());
        assert_rewritten(
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64",
            b64.as_bytes(),
            "text/plain",
            KO,
        );
        assert_rewritten(
            "Content-Type: text/plain",
            b"plain ascii",
            "text/plain",
            "plain ascii",
        );
        let (euc, _, _) = encoding_rs::EUC_KR.encode(KO);
        assert_untouched(
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: 8bit",
            &euc,
        );
        // A US-ASCII label over 8-bit text says nothing either.
        assert_untouched(
            "Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 8bit",
            KO.as_bytes(),
        );
        // Malformed text in a known charset.
        assert_untouched(
            "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit",
            b"\xEC\x95 broken",
        );
        // A known charset is still converted.
        assert_rewritten(
            "Content-Type: text/plain; charset=euc-kr\r\nContent-Transfer-Encoding: 8bit",
            &euc,
            "text/plain",
            KO,
        );
    }

    /// (d) HTML without a MIME charset honours a UTF-8 <meta> declaration;
    /// another declaration (which would contradict the new UTF-8 label)
    /// leaves the part as it is.
    #[test]
    fn html_without_mime_charset() {
        for meta in [
            "<meta charset=\"utf-8\">",
            "<META CHARSET=UTF-8 />",
            "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\">",
        ] {
            let body = format!("<html><head>{meta}</head><body><p>{KO}</p></body></html>");
            assert_rewritten(
                "Content-Type: text/html\r\nContent-Transfer-Encoding: 8bit",
                body.as_bytes(),
                "text/html",
                &format!("<p>{KO}</p><p>download</p></body>"),
            );
        }
        let (euc, _, _) = encoding_rs::EUC_KR.encode(KO);
        let mut body = b"<html><head><meta charset=\"euc-kr\"></head><body>".to_vec();
        body.extend_from_slice(&euc);
        body.extend_from_slice(b"</body></html>");
        assert_untouched(
            "Content-Type: text/html\r\nContent-Transfer-Encoding: 8bit",
            &body,
        );
        assert_eq!(
            super::html_meta_charset(b"<meta name=x><meta content='text/html; charset = koi8-r'>"),
            Some("koi8-r".into())
        );
        let mut late = vec![b' '; 1024];
        late.extend_from_slice(b"<meta charset=utf-8>");
        assert_eq!(super::html_meta_charset(&late), None);
    }

    /// A part left as it is was defanged in place by extract: no reading
    /// of any leaf opens an embedded file.
    #[test]
    fn untouched_part_stays_defanged() {
        let body = format!("{KO}\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n");
        let h = "Content-Type: text/plain; charset=unknown-8bit\r\nContent-Transfer-Encoding: 8bit";
        let (r, out) = run(h, body.as_bytes());
        assert!(r.defanged >= 1);
        let ls = all_leaves(&out);
        for l in &ls {
            for v in text_views(l) {
                assert!(!has_encoded_line(&v), "{}", String::from_utf8_lossy(&v));
            }
        }
        let orig = ls
            .iter()
            .find(|l| {
                l.header("content-type")
                    .is_some_and(|c| c.contains("unknown-8bit"))
            })
            .unwrap();
        assert!(orig.raw_body().starts_with(KO.as_bytes()));
        assert!(ls.iter().any(|l| l.text().is_some_and(|t| t.contains(DL))));
    }

    /// No raw line of safe quoted-printable starts a delimiter or opens an
    /// embedded file, after a hard or a soft break.
    #[test]
    fn safe_qp_raw_lines_open_nothing() {
        let mut text = String::new();
        for l in [
            "begin 644 a.exe",
            "=ybegin line=128 size=2 name=a",
            "(This file must be converted with BinHex 4.0)",
            "--B",
        ] {
            text.push_str(l);
            text.push_str("\r\n");
            for pad in 70..80 {
                // A soft break right before the begin line.
                text.push_str(&"x".repeat(pad));
                text.push_str(l);
                text.push_str("\r\n");
            }
        }
        let q = encode_qp_safe(text.as_bytes());
        for l in q.split(|&c| c == b'\n') {
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            assert!(l.len() <= 76, "{}", String::from_utf8_lossy(l));
            assert!(!l.starts_with(b"-"), "{}", String::from_utf8_lossy(l));
        }
        assert!(!has_encoded_line(&q), "{}", String::from_utf8_lossy(&q));
        assert_eq!(decode_qp_lenient(&q), text.as_bytes());
    }

    /// A boundary regenerated inside signed content removes the signature
    /// (wrapper and signature part), and says so.
    #[test]
    fn boundary_fix_inside_signed_removes_the_signature() {
        let raw = "From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\n\
Content-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\nContent-Type: text/plain\r\n\r\nhi\r\n--A--x\r\n--A--\r\n\
--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n\
--B\r\nContent-Type: application/octet-stream; name=a.exe\r\nContent-Disposition: attachment; filename=a.exe\r\n\r\nMZ\r\n--B--\r\n";
        let mut p = parse(raw.as_bytes());
        let r = extract(&mut p, &Options::default()).unwrap();
        assert_eq!(r.attachments.len(), 1);
        assert!(r.signature_removed);
        let out = String::from_utf8_lossy(&p.to_bytes()).into_owned();
        assert!(!out.contains("multipart/signed"), "{out}");
        assert!(!out.contains("PGP SIGNATURE"), "{out}");
        let p = parse(out.as_bytes());
        let ls = all_leaves(&p);
        assert_eq!(ls.len(), 1, "{out}");
        assert!(ls[0].text().unwrap().contains("\r\n--A--x"), "{out}");
        // A collision outside the signed content leaves the signature.
        let raw = "From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n--B\tx\r\n--B\r\n\
Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\n\
Content-Type: text/plain\r\n\r\nsigned\r\n\
--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n\
--B\r\nContent-Type: application/octet-stream; name=a.exe\r\nContent-Disposition: attachment; filename=a.exe\r\n\r\nMZ\r\n--B--\r\n";
        let mut p = parse(raw.as_bytes());
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(!r.signature_removed);
        let out = String::from_utf8_lossy(&p.to_bytes()).into_owned();
        assert!(out.contains("multipart/signed"), "{out}");
        assert!(!out.contains("boundary=B\r\n"), "{out}");
    }

    /// mixed[alternative[plain, html], a.pdf] through extract and
    /// insert_banner.
    fn run_alt(plain: (&str, &[u8]), html: (&str, &[u8])) -> Part {
        let mut raw = b"From: a@x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n".to_vec();
        raw.extend_from_slice(plain.0.as_bytes());
        raw.extend_from_slice(b"\r\n\r\n");
        raw.extend_from_slice(plain.1);
        raw.extend_from_slice(b"\r\n--A\r\n");
        raw.extend_from_slice(html.0.as_bytes());
        raw.extend_from_slice(b"\r\n\r\n");
        raw.extend_from_slice(html.1);
        raw.extend_from_slice(b"\r\n--A--\r\n--B\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--B--\r\n");
        let mut p = parse(&raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert_eq!(r.attachments.len(), 1);
        insert_banner(&mut p, &ban());
        parse(&p.to_bytes())
    }

    /// The alternative of `out` and, for each of its two views, whether it
    /// shows the banner (a view is a leaf or a multipart/mixed of leaves).
    fn alt_views(out: &Part) -> (bool, bool) {
        let alt = out
            .children
            .iter()
            .find(|c| c.media_type().0 == "multipart/alternative")
            .expect("alternative kept");
        assert_eq!(
            alt.children.len(),
            2,
            "{}",
            String::from_utf8_lossy(&out.to_bytes())
        );
        let shows = |v: &Part, want: &str| {
            all_leaves(v)
                .iter()
                .any(|l| l.text().is_some_and(|t| t.contains(want)))
        };
        (
            shows(&alt.children[0], DL),
            shows(&alt.children[1], "<p>download</p>"),
        )
    }

    const PLAIN_OK: (&str, &[u8]) = (
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit",
        "안녕 hello".as_bytes(),
    );
    const HTML_BAD: (&str, &[u8]) = (
        "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit",
        b"<p>caf\xE9 hello</p>",
    );
    const PLAIN_BAD: (&str, &[u8]) = (
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit",
        b"caf\xE9 hello",
    );
    const HTML_OK: (&str, &[u8]) = (
        "Content-Type: text/html; charset=utf-8",
        b"<html><body><p>hello</p></body></html>",
    );

    /// The view that cannot be rewritten is wrapped as mixed[itself
    /// byte-identical, a banner of its type]: both views show the banner.
    #[test]
    fn alternative_view_that_fails_gets_its_own_banner() {
        for (plain, html, bad, bad_mt) in [
            (PLAIN_OK, HTML_BAD, HTML_BAD.1, "text/html"),
            (PLAIN_BAD, HTML_OK, PLAIN_BAD.1, "text/plain"),
        ] {
            let out = run_alt(plain, html);
            let o = String::from_utf8_lossy(&out.to_bytes()).into_owned();
            assert_eq!(alt_views(&out), (true, true), "{o}");
            let alt = &out.children[0];
            let i = usize::from(bad_mt == "text/html");
            let view = &alt.children[i];
            assert_eq!(view.media_type().0, "multipart/mixed", "{o}");
            assert_eq!(view.children.len(), 2, "{o}");
            assert_eq!(view.children[0].raw_body(), bad, "{o}");
            assert_eq!(view.children[0].media_type().0, bad_mt);
            assert_eq!(view.children[1].media_type().0, bad_mt);
            assert_eq!(view.children[1].media_type().1["charset"], "utf-8");
            // No separate banner part at the top.
            assert_eq!(out.children.len(), 1, "{o}");
        }
    }

    /// Both views fail: one banner part of its own, the views untouched.
    #[test]
    fn alternative_both_failing_get_a_banner_part() {
        let out = run_alt(PLAIN_BAD, HTML_BAD);
        let o = String::from_utf8_lossy(&out.to_bytes()).into_owned();
        assert_eq!(out.children.len(), 2, "{o}");
        // The banner alternative first, then the original one untouched.
        let orig = Part {
            children: out.children[1..].to_vec(),
            ..Default::default()
        };
        assert_eq!(alt_views(&orig), (false, false), "{o}");
        let ls = all_leaves(&out);
        assert!(ls.iter().any(|l| l.raw_body() == PLAIN_BAD.1));
        assert!(ls.iter().any(|l| l.raw_body() == HTML_BAD.1));
        assert!(
            ls.iter().any(|l| l.text().is_some_and(|t| t.contains(DL))),
            "{o}"
        );
    }

    const PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";
    const PDF_PART: &str = "Content-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n";

    fn related(params: &str, b: &str, parts: &[&str]) -> String {
        let mut s = format!("Content-Type: multipart/related; boundary={b}{params}\r\n\r\n");
        for p in parts {
            s.push_str(&format!("--{b}\r\n{p}"));
        }
        s + &format!("--{b}--\r\n")
    }

    /// A refused text/html body that is the root of a multipart/related
    /// (the first child, or the one start names, through a chain of
    /// relateds) is not wrapped alone, which would leave the related
    /// without its root: the outermost such related is wrapped whole, as
    /// mixed[related as it was, banner]. start still names a direct child,
    /// that child is of the related's type, the cid reference resolves and
    /// the HTML is byte-identical.
    #[test]
    fn wrap_keeps_related_root() {
        let html: &[u8] = b"<html><body><p>caf\xff</p><img src=\"cid:i@x\"></body></html>";
        let mut html_part = b"Content-Type: text/html; charset=utf-8\r\nContent-ID: <h@x>\r\nContent-Transfer-Encoding: 8bit\r\n\r\n".to_vec();
        html_part.extend_from_slice(html);
        html_part.extend_from_slice(b"\r\n");
        // Latin-1 keeps the 0xFF byte through the String plumbing below.
        let hp: String = html_part.iter().map(|&c| c as char).collect();
        let png = format!("Content-Type: image/png\r\nContent-ID: <i@x>\r\nContent-Transfer-Encoding: base64\r\n\r\n{PNG_B64}\r\n");
        let inner = related("; type=\"text/html\"; start=\"<h@x>\"", "R", &[&hp, &png]);
        for (what, rel) in [
            ("start", inner.clone()),
            (
                "first child",
                related("; type=\"text/html\"", "R", &[&hp, &png]),
            ),
            (
                "start not first",
                related("; type=\"text/html\"; start=\"<h@x>\"", "R", &[&png, &hp]),
            ),
            (
                "nested",
                related("; type=\"multipart/related\"", "Q", &[&inner]),
            ),
        ] {
            let s = format!(
                "From: a@x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nplain body\r\n--A\r\n{rel}--A--\r\n--M\r\n{PDF_PART}--M--\r\n"
            );
            let raw: Vec<u8> = s.chars().map(|c| c as u32 as u8).collect();
            let mut p = parse(&raw);
            let opts = Options {
                keep_inline_images: true,
                ..Default::default()
            };
            let r = extract(&mut p, &opts).unwrap();
            assert_eq!(r.attachments.len(), 1, "{what}");
            insert_banner(&mut p, &ban());
            let out = parse(&p.to_bytes());
            let o = String::from_utf8_lossy(&out.to_bytes()).into_owned();
            assert_eq!(alt_views(&out), (true, true), "{what}: {o}");
            let alt = &out.children[0];
            let view = &alt.children[1];
            assert_eq!(view.media_type().0, "multipart/mixed", "{what}: {o}");
            assert_eq!(view.children.len(), 2, "{what}: {o}");
            let (bt, bp) = view.children[1].media_type();
            assert_eq!(
                (bt.as_str(), bp["charset"].as_str()),
                ("text/html", "utf-8")
            );
            let mut r = &view.children[0];
            loop {
                let (mt, params) = r.media_type();
                assert_eq!(mt, "multipart/related", "{what}: {o}");
                let i = related_root_index(r);
                if let Some(s) = params.get("start") {
                    let id = r.children[i].header("content-id").unwrap_or_default();
                    assert_eq!(trim_content_id(&id), trim_content_id(s), "{what}: {o}");
                }
                let rt = r.children[i].media_type().0;
                assert_eq!(Some(&rt), params.get("type"), "{what}: {o}");
                if rt == "text/html" {
                    assert_eq!(r.children[i].raw_body(), html, "{what}");
                    assert!(
                        r.children.iter().any(|c| c
                            .header("content-id")
                            .is_some_and(|id| trim_content_id(&id) == "i@x")),
                        "{what}: {o}"
                    );
                    break;
                }
                r = &r.children[i];
            }
        }
    }

    /// Only a text part a view displays is wrapped: an inline text/html
    /// beside the plain body, which takes the banner, stays as it is, so
    /// the banner shows once. (A refused top-level body beside an inline
    /// text/plain: see `banner_in_every_displayed_view`.)
    #[test]
    fn wrap_only_displayed_bodies() {
        let ok_plain = "Content-Type: text/plain; charset=us-ascii\r\n\r\nplain body\r\n";
        let odd = "Content-Type: text/html; charset=unknown-8bit\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<p>caf\u{e9}</p>\r\n";
        let inner_mixed =
            format!("Content-Type: multipart/mixed; boundary=N\r\n\r\n--N\r\n{odd}--N--\r\n");
        let other_alt =
            format!("Content-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n{odd}--A--\r\n");
        for (what, parts, wrapped, html_banner) in [
            (
                "inline html beside the body",
                vec![ok_plain, odd],
                None,
                false,
            ),
            (
                "inline html in an inner mixed",
                vec![ok_plain, &inner_mixed],
                None,
                false,
            ),
            (
                "inline html in another alternative",
                vec![ok_plain, &other_alt],
                None,
                false,
            ),
        ] {
            let mut s = "From: a@x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n".to_string();
            for p in &parts {
                s.push_str(&format!("--M\r\n{p}"));
            }
            s.push_str(&format!("--M\r\n{PDF_PART}--M--\r\n"));
            let raw: Vec<u8> = s.chars().map(|c| c as u32 as u8).collect();
            let orig = parse(&raw);
            let mut p = parse(&raw);
            // A text/html after the first part of a multipart/mixed is
            // quarantined (HTML smuggling): the part is then gone.
            let r = extract(&mut p, &Options::default()).unwrap();
            let smuggled = r.attachments.iter().any(|a| a.content_type == "text/html");
            assert_eq!(r.attachments.len(), 1 + usize::from(smuggled), "{what}");
            insert_banner(&mut p, &ban());
            let out = parse(&p.to_bytes());
            let o = String::from_utf8_lossy(&out.to_bytes()).into_owned();
            assert!(
                !out.children
                    .iter()
                    .any(|c| c.media_type().0 == "multipart/alternative"
                        && all_leaves(c)
                            .iter()
                            .any(|l| l.text().is_some_and(|t| t.contains(DL)))),
                "{what}: banner part added: {o}"
            );
            let texts: Vec<String> = all_leaves(&out).iter().filter_map(|l| l.text()).collect();
            let n = texts.iter().filter(|t| t.contains(DL)).count();
            assert_eq!(n, 1, "{what}: {o}");
            let h = texts.iter().any(|t| t.contains("<p>download</p>"));
            assert_eq!(h, html_banner, "{what}: {o}");
            for i in 0..out.children.len().min(parts.len()) {
                let (got, was) = (&out.children[i], &orig.children[i]);
                if wrapped == Some(i) {
                    assert_eq!(got.media_type().0, "multipart/mixed", "{what}: {o}");
                    assert_eq!(got.children.len(), 2, "{what}: {o}");
                    assert_eq!(got.children[0].raw_body(), was.raw_body(), "{what}");
                    continue;
                }
                let find = |p: &Part| {
                    all_leaves(p)
                        .into_iter()
                        .find(|l| l.media_type().0 == "text/html")
                };
                if smuggled {
                    continue;
                }
                if let Some(w) = find(was) {
                    let g = find(got).expect("html kept");
                    assert_eq!(g.raw_body(), w.raw_body(), "{what}: {o}");
                    assert_eq!(all_leaves(got).len(), all_leaves(was).len(), "{what}: {o}");
                }
            }
        }
    }

    /// Whether a client preferring HTML (or plain text) can show `p` as an
    /// alternative: a text leaf it reads, the first child of a
    /// multipart/mixed (or other multipart), the root of a related or any
    /// alternative.
    fn client_shows(p: &Part, html: bool) -> bool {
        let mt = p.media_type().0;
        if !p.is_multipart() {
            return mt == "text/plain" || (html && mt == "text/html");
        }
        match mt.as_str() {
            "multipart/alternative" => p.children.iter().any(|c| client_shows(c, html)),
            "multipart/related" => client_shows(&p.children[related_root_index(p)], html),
            _ => client_shows(&p.children[0], html),
        }
    }

    /// The text a client preferring HTML (or plain text) shows for `p`: the
    /// last alternative it can show, the root of a related, the first
    /// child of a signed and every inline text part of a mixed.
    fn client_view(p: &Part, html: bool) -> String {
        let mt = p.media_type().0;
        if !p.is_multipart() {
            if p.disposition().0 == "attachment" || !mt.starts_with("text/") {
                return String::new();
            }
            return String::from_utf8_lossy(&p.decode_body()).into_owned() + "\n";
        }
        match mt.as_str() {
            "multipart/alternative" => p
                .children
                .iter()
                .rev()
                .find(|c| client_shows(c, html))
                .map_or_else(String::new, |c| client_view(c, html)),
            "multipart/related" => client_view(&p.children[related_root_index(p)], html),
            "multipart/signed" => client_view(&p.children[0], html),
            _ => p.children.iter().map(|c| client_view(c, html)).collect(),
        }
    }

    /// The banner shows exactly once in the view of an HTML client and of
    /// a plain-text client, wherever the displayed body is: in a nested
    /// mixed or alternative, the root a related's start names, or refused
    /// beside an inline text part no view displays as the body (which is
    /// left alone).
    #[test]
    fn banner_in_every_displayed_view() {
        let ok_plain = "Content-Type: text/plain; charset=us-ascii\r\n\r\nplain body\r\n";
        let ok_plain2 = "Content-Type: text/plain; charset=us-ascii\r\n\r\nplain two\r\n";
        let ok_html = "Content-Type: text/html; charset=us-ascii\r\n\r\n<html><body><p>html body</p></body></html>\r\n";
        let bad_plain = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\ncaf\u{ff} au lait\r\n";
        let bad_html = "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<html><body><p>caf\u{ff}</p></body></html>\r\n";
        let inline_plain = "Content-Type: text/plain; charset=us-ascii\r\nContent-Disposition: inline\r\n\r\nnote\r\n";
        let pdf_inline = "Content-Type: application/pdf; name=i.pdf\r\nContent-Disposition: inline; filename=i.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n";
        let res_html = "Content-Type: text/html; charset=us-ascii\r\nContent-ID: <res@x>\r\n\r\n<html><body>resource</body></html>\r\n";
        let root_html = "Content-Type: text/html; charset=us-ascii\r\nContent-ID: <root@x>\r\n\r\n<html><body>root</body></html>\r\n";
        let n = std::cell::Cell::new(0);
        let multi = |sub: &str, parts: &[&str]| {
            n.set(n.get() + 1);
            let b = format!("B{}", n.get());
            let mut s = format!("Content-Type: multipart/{sub}; boundary={b}\r\n\r\n");
            for p in parts {
                s.push_str(&format!("--{b}\r\n{p}"));
            }
            s + &format!("--{b}--\r\n")
        };
        let rel_start = related(
            "; type=\"text/html\"; start=\"<root@x>\"",
            "R",
            &[res_html, root_html],
        );
        let cases = [
            (
                "html refused in a nested mixed",
                multi(
                    "alternative",
                    &[ok_plain, &multi("mixed", &[bad_html, pdf_inline])],
                ),
            ),
            (
                "html refused first of a nested mixed with a second html",
                multi(
                    "mixed",
                    &[&multi(
                        "alternative",
                        &[ok_plain, &multi("mixed", &[bad_html, pdf_inline, ok_html])],
                    )],
                ),
            ),
            (
                "html refused in a nested alternative",
                multi(
                    "mixed",
                    &[
                        &multi(
                            "alternative",
                            &[ok_plain, &multi("alternative", &[ok_plain2, bad_html])],
                        ),
                        PDF_PART,
                    ],
                ),
            ),
            (
                "related start names the second html",
                multi(
                    "mixed",
                    &[&multi("alternative", &[ok_plain, &rel_start]), PDF_PART],
                ),
            ),
            (
                "refused html beside an inline plain",
                multi("mixed", &[bad_html, inline_plain, PDF_PART]),
            ),
            (
                "plain refused, html in a nested mixed",
                multi(
                    "mixed",
                    &[
                        &multi(
                            "alternative",
                            &[bad_plain, &multi("mixed", &[ok_html, pdf_inline])],
                        ),
                        PDF_PART,
                    ],
                ),
            ),
            (
                "apple mail inline layout",
                multi(
                    "alternative",
                    &[ok_plain, &multi("mixed", &[bad_html, pdf_inline, ok_html])],
                ),
            ),
            (
                "nested alternative of one html",
                multi(
                    "mixed",
                    &[
                        &multi(
                            "alternative",
                            &[ok_plain, &multi("alternative", &[bad_html])],
                        ),
                        PDF_PART,
                    ],
                ),
            ),
        ];
        for (what, body) in cases {
            let s = format!("From: a@x\r\nMIME-Version: 1.0\r\n{body}");
            let raw: Vec<u8> = s.chars().map(|c| c as u32 as u8).collect();
            let mut p = parse(&raw);
            let r = extract(&mut p, &Options::default()).unwrap();
            assert!(!r.attachments.is_empty(), "{what}");
            insert_banner(&mut p, &ban());
            let out = parse(&p.to_bytes());
            let o = String::from_utf8_lossy(&out.to_bytes()).into_owned();
            for html in [true, false] {
                let n = client_view(&out, html).matches("download").count();
                assert_eq!(n, 1, "{what}: html client {html} sees {n} banners: {o}");
            }
            let texts: Vec<String> = all_leaves(&out).iter().filter_map(|l| l.text()).collect();
            if what == "related start names the second html" {
                assert!(
                    texts.iter().any(|t| t.contains("root<p>download</p>"))
                        && !texts.iter().any(|t| t.contains("resource<p>download</p>")),
                    "{what}: {o}"
                );
            }
            if what == "refused html beside an inline plain" {
                assert!(
                    texts.iter().any(|t| t.trim_end() == "note"),
                    "{what}: inline plain changed: {o}"
                );
            }
        }
    }

    /// A displayed body inside multipart/signed content is not changed
    /// (that would break the signature): the outermost signed is wrapped
    /// whole when the other body takes the banner, else a banner part is
    /// added.
    #[test]
    fn banner_keeps_signed_content() {
        let signed = "Content-Type: multipart/signed; boundary=S; protocol=\"application/pgp-signature\"\r\n\r\n--S\r\nContent-Type: text/html; charset=us-ascii\r\n\r\n<html><body>signed</body></html>\r\n--S\r\nContent-Type: application/pgp-signature\r\n\r\nsig\r\n--S--\r\n";
        let s = format!("From: a@x\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nplain body\r\n--A\r\n{signed}--A--\r\n");
        let mut p = parse(s.as_bytes());
        insert_banner(&mut p, &ban());
        let bytes = p.to_bytes();
        let o = String::from_utf8_lossy(&bytes).into_owned();
        let out = parse(&bytes);
        for html in [true, false] {
            let n = client_view(&out, html).matches("download").count();
            assert_eq!(n, 1, "html client {html} sees {n} banners: {o}");
        }
        let view = &out.children[1];
        assert_eq!(view.media_type().0, "multipart/mixed", "{o}");
        assert_eq!(view.children.len(), 2, "{o}");
        assert!(
            o.contains(&signed[signed.find("\r\n\r\n").unwrap() + 4..]),
            "{o}"
        );

        let s = format!("From: a@x\r\n{signed}");
        let mut p = parse(s.as_bytes());
        insert_banner(&mut p, &ban());
        let o = String::from_utf8_lossy(&p.to_bytes()).into_owned();
        assert_eq!(p.media_type().0, "multipart/mixed", "{o}");
        assert_eq!(p.children.len(), 2, "{o}");
        assert!(
            o.contains(&signed[signed.find("\r\n\r\n").unwrap() + 4..]),
            "{o}"
        );
    }

    /// No raw line of a banner part the gateway writes starts with a
    /// uuencode begin line, wherever the soft line breaks fall (a long
    /// attachment name in the banner).
    #[test]
    fn banner_leaves_have_no_begin_lines() {
        for n in 0..100 {
            let evil = format!("{}begin 644 evil.exe", "A".repeat(n));
            let b = Banner {
                text: evil.clone(),
                html: evil.clone(),
            };
            for (plain, html) in [
                (PLAIN_OK, HTML_BAD),
                (PLAIN_BAD, HTML_OK),
                (PLAIN_BAD, HTML_BAD),
            ] {
                let mut raw = b"From: a@x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=A\r\n\r\n--A\r\n".to_vec();
                for v in [plain, html] {
                    raw.extend_from_slice(v.0.as_bytes());
                    raw.extend_from_slice(b"\r\n\r\n");
                    raw.extend_from_slice(v.1);
                    raw.extend_from_slice(b"\r\n--A");
                }
                raw.extend_from_slice(b"--\r\n");
                let mut p = parse(&raw);
                insert_banner(&mut p, &b);
                let out = p.to_bytes();
                for line in out.split(|&c| c == b'\n') {
                    assert!(
                        !line.to_ascii_lowercase().starts_with(b"begin"),
                        "{n}: {}",
                        String::from_utf8_lossy(&out)
                    );
                }
            }
        }
    }

    fn utf16(be: bool, bom: bool, s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend_from_slice(if be { &[0xFE, 0xFF] } else { &[0xFF, 0xFE] });
        }
        for u in s.encode_utf16() {
            out.extend_from_slice(&if be { u.to_be_bytes() } else { u.to_le_bytes() });
        }
        out
    }

    /// charset=utf-16 follows its BOM (the Java default is big-endian with
    /// FE FF), which is dropped; without a BOM the byte order is not known
    /// and the part stays as it is. An explicit utf-16le/be label without a
    /// BOM is read as labelled.
    #[test]
    fn utf16_bom_decides_the_byte_order() {
        use base64::Engine;
        let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        let h = "Content-Type: text/plain; charset=utf-16\r\nContent-Transfer-Encoding: base64";
        for be in [true, false] {
            let body = b64(&utf16(be, true, &format!("{KO} hello\r\n")));
            let (_, out) = run(h, body.as_bytes());
            let ls = all_leaves(&out);
            let l = ls
                .iter()
                .find(|l| l.media_type().0 == "text/plain")
                .unwrap();
            let t = String::from_utf8(l.decode_body()).unwrap();
            assert!(t.starts_with(&format!("{KO} hello")), "{t:?}");
            assert!(t.contains(DL) && !t.contains('\u{FEFF}'), "{t:?}");
        }
        for be in [true, false] {
            let body = b64(&utf16(be, false, &format!("{KO} hello\r\n")));
            assert_untouched(h, body.as_bytes());
        }
        assert_rewritten(
            "Content-Type: text/plain; charset=utf-16be\r\nContent-Transfer-Encoding: base64",
            b64(&utf16(true, false, KO)).as_bytes(),
            "text/plain",
            KO,
        );
        // A UTF-16 BOM under a single-byte label: what a client shows
        // depends on whether it follows the BOM.
        assert_untouched(
            "Content-Type: text/plain; charset=windows-1252\r\nContent-Transfer-Encoding: base64",
            b64(&utf16(false, true, "hello")).as_bytes(),
        );
        assert_eq!(
            decode_exact("utf-16", &utf16(true, true, "hi")).as_deref(),
            Some("hi")
        );
        assert_eq!(
            decode_exact("UTF-16LE", &utf16(false, true, "hi")).as_deref(),
            Some("hi")
        );
        assert_eq!(decode_exact("utf-16", &utf16(true, false, "hi")), None);
    }

    /// Charset labels outside the WHATWG list that mail clients send.
    #[test]
    fn charset_aliases_are_read() {
        let (euc, _, _) = encoding_rs::EUC_KR.encode(KO);
        for cs in ["cp949", "MS949", "x-windows-949", "uhc", "\"cp949\""] {
            assert_eq!(decode_exact(cs, &euc).as_deref(), Some(KO), "{cs}");
            assert_rewritten(
                &format!(
                    "Content-Type: text/plain; charset={cs}\r\nContent-Transfer-Encoding: 8bit"
                ),
                &euc,
                "text/plain",
                KO,
            );
        }
        let (sj, _, _) = encoding_rs::SHIFT_JIS.encode("日本語");
        assert_eq!(decode_exact("cp932", &sj).as_deref(), Some("日本語"));
        let (gb, _, _) = encoding_rs::GBK.encode("中文");
        assert_eq!(decode_exact("cp936", &gb).as_deref(), Some("中文"));
        assert_eq!(decode_exact("euc-cn", &gb).as_deref(), Some("中文"));
        let (b5, _, _) = encoding_rs::BIG5.encode("中文");
        assert_eq!(decode_exact("cp950", &b5).as_deref(), Some("中文"));
        assert_eq!(decode_exact("cp874", b"\xA1").as_deref(), Some("ก"));
        assert_eq!(decode_exact("latin-1", b"caf\xE9").as_deref(), Some("café"));
        // The defang charset reading resolves them too.
        let mut raw = b"Content-Type: text/plain; charset=cp949\r\n\r\n".to_vec();
        raw.extend_from_slice(&euc);
        assert_eq!(parse(&raw).text().as_deref(), Some(KO));
    }

    /// An Outlook-style ks_c_5601-1987 HTML body rewritten as UTF-8 no
    /// longer declares the old charset in its <meta> tags.
    #[test]
    fn html_meta_charset_is_rewritten_to_utf8() {
        let html = format!(
            "<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=ks_c_5601-1987\"><META charset='ks_c_5601-1987'></head><body><p>{KO}</p></body></html>"
        );
        let (euc, _, _) = encoding_rs::EUC_KR.encode(&html);
        let (_, out) = run(
            "Content-Type: text/html; charset=\"ks_c_5601-1987\"\r\nContent-Transfer-Encoding: 8bit",
            &euc,
        );
        let ls = all_leaves(&out);
        let l = ls.iter().find(|l| l.media_type().0 == "text/html").unwrap();
        assert_eq!(l.media_type().1["charset"], "utf-8");
        let t = String::from_utf8(l.decode_body()).unwrap();
        assert!(!t.to_ascii_lowercase().contains("ks_c_5601"), "{t}");
        assert!(t.contains("content=\"text/html; charset=utf-8\""), "{t}");
        assert!(t.contains("<META charset='utf-8'>"), "{t}");
        assert!(t.contains(KO) && t.contains("<p>download</p>"), "{t}");
        assert_eq!(html_meta_charset(t.as_bytes()).as_deref(), Some("utf-8"));
    }

    /// The defang readings of a UTF-16 body with a BOM: the BOM-directed
    /// one and the label-directed one (utf-16be FF FE ... read big-endian
    /// by a client ignoring the BOM).
    #[test]
    fn defang_reads_bom_and_label_readings() {
        use base64::Engine;
        let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        // Little-endian text with an LE BOM under a big-endian label: only
        // the BOM-directed reading opens the file.
        let body = utf16(
            false,
            true,
            "hi\r\nbegin 644 a.exe\r\n#35H*\r\n`\r\nend\r\n",
        );
        let mut raw = b"Content-Type: text/plain; charset=utf-16be\r\nContent-Transfer-Encoding: base64\r\n\r\n".to_vec();
        raw.extend_from_slice(b64(&body).as_bytes());
        let p = parse(&raw);
        let views = text_views(&p);
        assert!(views.iter().any(|v| has_encoded_line(v)));
        let mut p = parse(&raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(
            r.attachments.iter().any(|a| a.filename == "a.exe"),
            "{:?}",
            r.attachments
                .iter()
                .map(|a| (&a.filename, a.data.len()))
                .collect::<Vec<_>>()
        );
        assert!(text_views(&p).iter().all(|v| !has_encoded_line(v)));
        // Big-endian text with an LE BOM under utf-16be: the label reading
        // (what a client ignoring the BOM shows) opens it.
        let mut body = vec![0xFF, 0xFE];
        body.extend_from_slice(&utf16(
            true,
            false,
            "hi\r\nbegin 644 b.exe\r\n#35H*\r\n`\r\nend\r\n",
        ));
        let mut raw = b"Content-Type: text/plain; charset=utf-16be\r\nContent-Transfer-Encoding: base64\r\n\r\n".to_vec();
        raw.extend_from_slice(b64(&body).as_bytes());
        let p = parse(&raw);
        assert!(text_views(&p).iter().any(|v| has_encoded_line(v)));
        let mut p = parse(&raw);
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(r.attachments.iter().any(|a| a.filename == "b.exe"));
        assert!(text_views(&p).iter().all(|v| !has_encoded_line(v)));
    }

    #[test]
    fn quoted_cte_tokens() {
        assert_eq!(cte_token("\"base64\""), "base64");
        assert_eq!(cte_token(" \"7bit\" "), "7bit");
        assert_eq!(cte_token("\"Quoted-Printable\"; x"), "quoted-printable");
        assert_eq!(cte_token("\""), "\"");
        let p = parse(
            b"Content-Type: text/plain\r\nContent-Transfer-Encoding: \"base64\"\r\n\r\naGk=\r\n",
        );
        assert_eq!(p.decode_body(), b"hi");
    }

    /// Per-part uuencode bodies cannot multiply the stored objects: each
    /// x-uue part is one entity of the shared budget, however many blocks
    /// it holds, and everything beyond MAX_ATTACHMENTS goes into one
    /// overflow blob.
    #[test]
    fn many_uuencoded_parts_stay_within_the_cap() {
        let block = "begin 644 a\r\n!80``\r\n`\r\nend\r\n".repeat(65);
        let mut raw =
            String::from("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n");
        for _ in 0..9000 {
            raw.push_str("--B\r\nContent-Type: a/b\r\nContent-Transfer-Encoding: x-uue\r\n\r\n");
            raw.push_str(&block);
        }
        raw.push_str("--B--\r\n");
        let mut p = parse(raw.as_bytes());
        let r = extract(&mut p, &Options::default()).unwrap();
        assert!(
            r.attachments.len() <= MAX_ATTACHMENTS,
            "{}",
            r.attachments.len()
        );
        assert_eq!(r.attachments.last().unwrap().filename, OVERFLOW_NAME);
        let d = crate::mimeproc::parse(raw.as_bytes()).unwrap();
        assert!(
            d.attachments.len() <= MAX_PARTS + 1,
            "{}",
            d.attachments.len()
        );
    }

    /// An inline image in a uuencode transfer encoding is never kept inline
    /// (a second block could be anything, e.g. evil.exe): it is extracted.
    #[test]
    fn uuencoded_inline_image_is_extracted() {
        use base64::Engine;
        let png = base64::engine::general_purpose::STANDARD
            .decode(tests::PNG_1X1)
            .unwrap();
        let mut uu = String::from("begin 644 logo.png\r\n");
        for c in png.chunks(45) {
            let mut l = vec![(32 + c.len() as u8) as char];
            for g in c.chunks(3) {
                let b = [g[0], *g.get(1).unwrap_or(&0), *g.get(2).unwrap_or(&0)];
                let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
                for k in (0..4).rev() {
                    let v = ((n >> (6 * k)) & 63) as u8;
                    l.push(if v == 0 { '`' } else { (32 + v) as char });
                }
            }
            uu.extend(l);
            uu.push_str("\r\n");
        }
        uu.push_str("`\r\nend\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n");
        let raw = format!("From: a@x\r\nContent-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n<img src=cid:logo>\r\n--B\r\nContent-Type: image/png\r\nContent-ID: <logo>\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n{uu}--B--\r\n");
        let opts = Options {
            keep_inline_images: true,
            ..Default::default()
        };
        let mut p = parse(raw.as_bytes());
        let blocked = |n: &str| n.ends_with(".exe");
        let r = extract_with(&mut p, &opts, &blocked).unwrap();
        assert_eq!(r.attachments.len(), 1);
        assert_eq!(r.attachments[0].filename, "evil.exe");
        assert!(!String::from_utf8_lossy(&p.to_bytes()).contains("Content-ID: <logo>"));
        // Without the second block too: a uuencoded picture is a file.
        let raw = raw.replace("begin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n", "");
        let mut p = parse(raw.as_bytes());
        let r = extract_with(&mut p, &opts, &blocked).unwrap();
        assert_eq!(r.attachments.len(), 1, "{:?}", r.skipped);
    }
}

#[cfg(test)]
mod r34_tests {
    use super::*;

    /// Subjects and file names with raw 8-bit bytes, as the Go gateway read
    /// them (testdata/mime/raw-8bit-go.jsonl: the raw fields in hex).
    #[test]
    fn raw_8bit_fields_as_in_go() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/mime/raw-8bit-go.jsonl"
        );
        let (mut n, mut differs) = (0, Vec::new());
        for l in std::fs::read_to_string(dir).unwrap().lines() {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let hex = v["raw"].as_str().unwrap();
            let raw: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            let p = parse(&[&raw[..], b"\r\n\r\nx\r\n"].concat());
            let got = if v["kind"] == "subject" {
                crate::mimeproc::subject_of(&p)
            } else {
                crate::mimeproc::sanitize_filename(&extracted_name(&p, &|_| false))
            };
            let want = v["go"].as_str().unwrap();
            // Better here: a name on a "begin" line, damaged UTF-8 or UTF-8
            // declared as EUC-KR (Go took both for CP949), and encoded words
            // in an RFC 2231 value.
            let has = |s: &[u8]| raw.windows(s.len()).any(|w| w == s);
            let known = has(b"begin ")
                || has("견적".as_bytes()) && got.contains("견적")
                || got.contains('가') && want.contains("=?")
                || has(b"''plain") && has(b"*1");
            if got != want && !known {
                differs.push(format!("{}: go {want:?}, here {got:?}", raw.escape_ascii()));
            }
            n += 1;
        }
        assert!(n > 100 && differs.is_empty(), "{n}\n{}", differs.join("\n"));
    }
}
