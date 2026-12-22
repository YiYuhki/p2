//! Structural MIME rewriting. Port of the Go `internal/mimeproc` Part tree,
//! `Extract` and `InsertBanner`: the message is parsed into a tree of raw-byte
//! parts so that every part the gateway does not touch is re-serialized
//! byte-for-byte, attachments are removed in place (multipart/signed wrappers
//! are unwrapped when their content changes), and the download banner is
//! appended to the first text/plain and text/html bodies (quoted-printable,
//! UTF-8), or added as a new multipart/alternative part when neither exists.
//!
//! This is the gateway's single MIME parser: quarantine *and* the DLP scanner
//! ([`crate::mimeproc::parse`]) both walk this tree, so what is inspected is
//! exactly the structure recipients are given. `mailparse` is only ever run on
//! single, non-multipart leaves (with a synthesized Content-Type), so its
//! unbounded multipart recursion can never be reached with attacker input.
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

use mailparse::{parse_content_disposition, parse_content_type};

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
    /// Conflicting duplicate Content-Type / Content-Disposition /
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
            .filter(|&b| b != b'\r' && b != b'\n')
            .collect();
        String::from_utf8_lossy(&v).trim().to_string()
    }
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
    /// Cached [`Part::filename`] (reset whenever a field changes).
    fname: OnceCell<String>,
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
            fname: OnceCell::new(),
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
    let mut budget = MAX_PARTS;
    parse_part(&crlf(raw), 0, false, &mut budget)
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
            self.unfolded.extend_from_slice(&raw[i..j.min(span.1)]);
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

fn parse_part(raw: &[u8], depth: usize, digest_child: bool, budget: &mut usize) -> Part {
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
        ..Default::default()
    };
    if p.opaque.is_none() && p.ambiguous_content_headers() {
        p.opaque = Some(Opaque::Ambiguous);
    }
    if p.opaque.is_some() {
        p.body = body.to_vec();
        return p;
    }
    let (mt, params) = p.media_type();
    if mt.starts_with("multipart/") {
        if let Some(b) = params.get("boundary").filter(|b| !b.is_empty()) {
            if depth >= MAX_DEPTH {
                p.opaque = Some(Opaque::Depth);
            } else if let Some(sp) = split_multipart(body, b, *budget) {
                let digest = mt == "multipart/digest";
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
                            parse_part(piece, depth + 1, digest, budget)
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

impl Part {
    /// Serializes the part (headers, blank line, body or children).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 512);
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        if self.verbatim {
            out.extend_from_slice(&self.body);
            return;
        }
        let sep = self.has_sep || !self.body.is_empty() || self.boundary.is_some();
        let n = self.fields.len();
        for (i, f) in self.fields.iter().enumerate() {
            out.extend_from_slice(&f.raw);
            if !f.raw.ends_with(b"\r\n") && (i + 1 < n || sep) {
                out.extend_from_slice(b"\r\n");
            }
        }
        if sep {
            out.extend_from_slice(b"\r\n");
        }
        match &self.boundary {
            Some(b) => {
                if let Some(p) = &self.preamble {
                    out.extend_from_slice(p);
                    out.extend_from_slice(b"\r\n");
                }
                let n = self.children.len();
                for (i, c) in self.children.iter().enumerate() {
                    out.extend_from_slice(b"--");
                    out.extend_from_slice(b.as_bytes());
                    match &c.delim_tail {
                        Some(t) => out.extend_from_slice(t),
                        None => out.extend_from_slice(b"\r\n"),
                    }
                    let before = out.len();
                    c.write(out);
                    let last = i + 1 == n;
                    let empty_tight = c.no_tail_crlf && out.len() == before;
                    if !(last && self.open_ended) && !empty_tight {
                        out.extend_from_slice(b"\r\n");
                    }
                }
                if !self.open_ended {
                    out.extend_from_slice(b"--");
                    out.extend_from_slice(b.as_bytes());
                    out.extend_from_slice(b"--");
                    out.extend_from_slice(&self.epilogue);
                }
            }
            None => out.extend_from_slice(&self.body),
        }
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
        self.fname = OnceCell::new();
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
    /// Content-Transfer-Encoding fields, or a duplicated parameter in one:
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
            if vals.windows(2).any(|w| w[0] != w[1]) {
                return true;
            }
            if let Some(v) = vals.first() {
                // Parameter names are case-insensitive (and may be quoted
                // or padded): compare them normalized.
                let v: String = v
                    .chars()
                    .filter(|c| !c.is_whitespace() && *c != '"')
                    .collect::<String>()
                    .to_ascii_lowercase();
                // Parameters are split exactly as mailparse splits them.
                // Absurdly many parameters: refuse rather than parse them.
                if v.matches(';').count() > MAX_PARAMS {
                    return true;
                }
                let mut seen: Vec<&str> = Vec::new();
                for kv in v.split(';').skip(1) {
                    if let Some((k, _)) = kv.split_once('=') {
                        if seen.contains(&k) {
                            return true;
                        }
                        seen.push(k);
                    }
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
                    if rfc2231_pairs(&raw)
                        .iter()
                        .any(|(plain, starred)| name_ext(plain) != name_ext(starred))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Lowercase media type and its parameters. A missing (or empty)
    /// Content-Type defaults to text/plain; charset=us-ascii (message/rfc822
    /// in a multipart/digest), RFC 2045 §5.2 / RFC 2046 §5.1.5. A present but
    /// syntactically invalid one is treated as application/octet-stream, so
    /// it is never trusted as displayable text.
    pub fn media_type(&self) -> (String, BTreeMap<String, String>) {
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
        let mt = mt.to_ascii_lowercase();
        if !valid_media_type(&mt) {
            return ("application/octet-stream".into(), params);
        }
        params
            .entry("charset".into())
            .or_insert_with(|| "us-ascii".into());
        (mt, params)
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

    /// Decoded (RFC 2231/2047) filename, unsanitized, or "". Only the tail of
    /// an overlong raw value is decoded (it holds the base name and
    /// extension), and the result is cached.
    pub fn filename(&self) -> String {
        self.fname
            .get_or_init(|| {
                let (_, dp) = self.disposition();
                // An empty CD filename (`filename=""`) does not hide the
                // Content-Type name clients fall back to.
                let raw = match dp.get("filename").filter(|n| !n.trim().is_empty()) {
                    Some(n) => n.clone(),
                    None => self.media_type().1.remove("name").unwrap_or_default(),
                };
                crate::mimeproc::decode_header(tail_str(&raw, MAX_RAW_NAME))
            })
            .clone()
    }

    /// Every decoded name the entity carries: the Content-Disposition
    /// filename and the Content-Type name (clients differ in which one they
    /// show and save under), without empty or repeated ones.
    pub fn names(&self) -> Vec<String> {
        let mut out = vec![self.filename()];
        // Both forms of an RFC 2231 plain+starred pair (clients show the
        // starred one).
        for name in ["content-disposition", "content-type"] {
            if let Some(raw) = self
                .fields
                .iter()
                .find(|f| f.name == name)
                .map(Field::value)
            {
                for (p, st) in rfc2231_pairs(&raw) {
                    for n in [p, st] {
                        if !n.is_empty() && !out.contains(&n) {
                            out.push(n);
                        }
                    }
                }
            }
        }
        if self.disposition().1.contains_key("filename") {
            if let Some(n) = self.media_type().1.remove("name") {
                let n = crate::mimeproc::decode_header(tail_str(&n, MAX_RAW_NAME));
                if !out.contains(&n) {
                    out.push(n);
                }
            }
        }
        // What a naive (non-quote-aware) parameter parser reads, as some
        // clients and filters do: `name="logo.gif;.js"` is `logo.gif` there.
        for n in self.naive_names() {
            if !out.contains(&n) {
                out.push(n);
            }
        }
        // The plain readings of every name (the bytes, whatever charset an
        // encoded word or RFC 2231 value declares).
        for name in ["content-disposition", "content-type"] {
            if let Some(raw) = self.header(name) {
                for n in plain_param_names(&raw) {
                    if !out.contains(&n) {
                        out.push(n);
                    }
                }
            }
        }
        // A uuencoded transfer encoding names the file on its begin line.
        for n in self.uu_names() {
            if !out.contains(&n) {
                out.push(n);
            }
        }
        out.retain(|n| !n.is_empty());
        out
    }

    /// The names on the "begin <mode> <name>" lines of a leaf whose transfer
    /// encoding is uuencode (clients save the file under that name).
    pub(crate) fn uu_names(&self) -> Vec<String> {
        if !self.is_uuencoded_cte() || self.opaque.is_some() || self.is_multipart() {
            return Vec::new();
        }
        self.body
            .split(|&c| c == b'\n')
            .filter_map(|l| uu_begin(trim_eol(l)).map(|(n, _)| n))
            .take(MAX_ATTACHMENTS)
            .collect()
    }

    /// The Content-Disposition filename and Content-Type name as mailparse
    /// reads them (it splits parameters on every `;`, quoted or not).
    fn naive_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(v) = self.header("content-disposition") {
            out.extend(parse_content_disposition(&v).params.remove("filename"));
        }
        if let Some(v) = self.header("content-type") {
            out.extend(parse_content_type(&v).params.remove("name"));
        }
        out.iter()
            .map(|n| crate::mimeproc::decode_header(tail_str(n, MAX_RAW_NAME)))
            .collect()
    }

    /// The quote-aware reading of the entity's names differs from the naive
    /// one ([`Part::naive_names`]): what a recipient sees depends on its
    /// parser.
    fn names_disagree(&self) -> bool {
        let ours = [
            self.disposition().1.remove("filename"),
            self.media_type().1.remove("name"),
        ];
        let naive = [
            self.header("content-disposition")
                .and_then(|v| parse_content_disposition(&v).params.remove("filename")),
            self.header("content-type")
                .and_then(|v| parse_content_type(&v).params.remove("name")),
        ];
        ours != naive
    }

    /// Sanitized [`Part::names`] (non-empty only).
    fn safe_names(&self) -> Vec<String> {
        self.names()
            .iter()
            .map(|n| crate::mimeproc::sanitize_filename(n))
            .filter(|n| !n.is_empty())
            .collect()
    }

    /// The lowercase Content-Transfer-Encoding ("" when absent).
    fn cte(&self) -> String {
        self.header("content-transfer-encoding")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    }

    /// uuencode used as a transfer encoding (not a registered CTE, but
    /// decoded by common clients).
    pub(crate) fn is_uuencoded_cte(&self) -> bool {
        matches!(
            self.cte().as_str(),
            "x-uuencode" | "uuencode" | "x-uue" | "uue"
        )
    }

    /// Body with the transfer encoding removed. Multipart (and opaque)
    /// entities are returned raw: `mailparse` is never run on them.
    pub fn decode_body(&self) -> Vec<u8> {
        if self.is_uuencoded_cte() && self.opaque.is_none() && !self.is_multipart() {
            // One entity, one attachment: no block limit needed here.
            let (_, blocks, _) = split_uuencode(&self.body, usize::MAX);
            if !blocks.is_empty() {
                return blocks.into_iter().flat_map(|b| b.data).collect();
            }
        }
        let Some(lb) = self.leaf_bytes() else {
            return self.body.clone();
        };
        match mailparse::parse_mail(&lb) {
            Ok(m) => m.get_body_raw().unwrap_or_else(|_| self.body.clone()),
            Err(_) => self.body.clone(),
        }
    }

    /// Body decoded to UTF-8 text using the declared charset (None for
    /// multiparts or an undecodable body).
    pub fn text(&self) -> Option<String> {
        mailparse::parse_mail(&self.leaf_bytes()?)
            .ok()?
            .get_body()
            .ok()
    }

    /// A self-contained single-part entity for `mailparse`: a synthesized,
    /// non-multipart Content-Type plus the first Content-Transfer-Encoding.
    /// None for multiparts, so `mailparse`'s multipart recursion is unreachable.
    fn leaf_bytes(&self) -> Option<Vec<u8>> {
        let (mt, mut params) = self.media_type();
        if self.opaque.is_some() || self.is_multipart() || mt.starts_with("multipart/") {
            return None;
        }
        // Only the charset steers decoding; other parameters (names with
        // quoted ';') could be split differently by mailparse.
        params.retain(|k, _| k == "charset");
        let mut out = Vec::with_capacity(self.body.len() + 128);
        if mt != "message/rfc822" || self.header("content-type").is_some() {
            out.extend_from_slice(
                format!("Content-Type: {}\r\n", format_media_type(&mt, &params)).as_bytes(),
            );
        }
        if let Some(cte) = self.header("content-transfer-encoding") {
            out.extend_from_slice(format!("Content-Transfer-Encoding: {cte}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        Some(out)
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
        self.body = src.body;
        self.children = src.children;
        self.preamble = src.preamble;
        self.epilogue = src.epilogue;
        self.boundary = src.boundary;
        self.open_ended = src.open_ended;
        self.opaque = src.opaque;
        self.digest_child = src.digest_child;
    }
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
/// raw header value (case and quotes preserved).
fn rfc2231_pairs(raw: &str) -> Vec<(String, String)> {
    let (_, params) = split_params(tail_str(raw, MAX_RAW_NAME * 4));
    let mut out = Vec::new();
    for (k, plain) in params.iter().filter(|(k, _)| !k.contains('*')) {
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
/// without `=` are dropped.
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
        .map(|h| h.trim().to_string())
        .unwrap_or_default();
    let params = segs
        .iter()
        .skip(1)
        .filter_map(|seg| {
            let (k, v) = seg.split_once('=')?;
            Some((k.trim().to_ascii_lowercase(), unquote(v.trim())))
        })
        .collect();
    (head, params)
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
            bytes.extend_from_slice(v.as_bytes());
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
        let b = v.as_bytes();
        let mut j = 0;
        while j < b.len() {
            if b[j] == b'%' && j + 2 < b.len() {
                let h = std::str::from_utf8(&b[j + 1..j + 3]).ok();
                if let Some(x) = h.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    bytes.push(x);
                    j += 3;
                    continue;
                }
            }
            bytes.push(b[j]);
            j += 1;
        }
    }
    Some((charset, bytes))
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

/// One uuencoded file found in a text body.
pub(crate) struct UuBlock {
    pub(crate) name: String,
    pub(crate) data: Vec<u8>,
}

/// Finds uuencoded blocks in `data` the way Thunderbird does
/// (mimeunty.cpp, mimeenc.cpp); returns the text with the blocks removed,
/// the decoded files (at most `max`) and, when there are more, the raw
/// remainder of `data` from the first block beyond `max` onwards
/// (undecoded). A block opens at a begin line (see [`uu_begin`]). A name
/// with a file extension needs nothing more; any other name needs a
/// plausible data line (see [`uu_data_line`]) among the next three
/// non-blank lines, so prose such as "begin 0600 Monday." stays text. A
/// block runs to an end line (see [`uu_end_line`]), the next begin line or
/// the end of the text; one opened by its begin line alone (no plausible
/// data line follows) also stops before the first prose line (see
/// [`uu_prose_line`]), which stays in the text. Its lines are decoded
/// leniently (see [`uu_decode_line`]). A file may be empty. Linear.
pub(crate) fn split_uuencode(data: &[u8], max: usize) -> (Vec<u8>, Vec<UuBlock>, Option<Vec<u8>>) {
    let mut rest: Vec<u8> = Vec::new();
    let mut blocks: Vec<UuBlock> = Vec::new();
    if !data.windows(6).any(|w| w == b"begin " || w == b"begin\t") {
        return (data.to_vec(), blocks, None);
    }
    let mut cur: Option<UuBlock> = None;
    // The open block was opened by its begin line alone.
    let mut weak = false;
    let mut off = 0;
    let lines: Vec<&[u8]> = data.split_inclusive(|&b| b == b'\n').collect();
    // next_text[i]: the first non-blank line at or after line i (one O(n)
    // pass, so the look-ahead below is O(1) per begin line).
    let mut next_text = vec![lines.len(); lines.len() + 1];
    for i in (0..lines.len()).rev() {
        next_text[i] = if trim_eol(lines[i]).is_empty() {
            next_text[i + 1]
        } else {
            i
        };
    }
    // A plausible data line among the three non-blank lines after line li.
    let data_ahead = |li: usize| {
        let mut j = li + 1;
        for _ in 0..3 {
            let k = next_text[j.min(lines.len())];
            if k >= lines.len() {
                return false;
            }
            if uu_data_line(trim_eol(lines[k])) {
                return true;
            }
            j = k + 1;
        }
        false
    };
    for (li, &line) in lines.iter().enumerate() {
        let start = off;
        off += line.len();
        let t = trim_eol(line);
        let begin = uu_begin(t).and_then(|(name, ext)| {
            let plausible = data_ahead(li);
            (ext || plausible).then_some((name, plausible))
        });
        if let Some((name, plausible)) = begin {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            if blocks.len() >= max {
                return (rest, blocks, Some(data[start..].to_vec()));
            }
            cur = Some(UuBlock {
                name,
                data: Vec::new(),
            });
            weak = !plausible;
            continue;
        }
        match cur.as_mut() {
            None => rest.extend_from_slice(line),
            Some(_) if weak && uu_prose_line(t) => {
                // Not data: the block ends here and the text stays.
                blocks.push(cur.take().unwrap());
                rest.extend_from_slice(line);
            }
            Some(b) => {
                if uu_end_line(t) {
                    if t != b"end" {
                        // Thunderbird hands the closing line to the decoder.
                        uu_decode_line(t, &mut b.data);
                    }
                    blocks.push(cur.take().unwrap());
                } else {
                    uu_decode_line(t, &mut b.data);
                }
            }
        }
    }
    if let Some(b) = cur {
        blocks.push(b);
    }
    (rest, blocks, None)
}

/// Looks like a uuencoded data line: a length character in ' '..='`' for
/// 1 to 45 bytes, a line long enough to hold them, and the characters
/// that encode them (the first 1 + 4*ceil(n/3)) all in ' '..='`', so no
/// lowercase letters. Characters beyond them are ignored, as decoders do.
fn uu_data_line(t: &[u8]) -> bool {
    let uu = |b: &u8| (b' '..=b'`').contains(b);
    let Some(first) = t.first().filter(|b| uu(b)) else {
        return false;
    };
    let n = ((first - b' ') & 63) as usize;
    if n == 0 || n > 45 {
        return false;
    }
    let need = 1 + (n * 4).div_ceil(3);
    let full = 1 + n.div_ceil(3) * 4;
    t.len() >= need && t[..full.min(t.len())].iter().all(uu)
}

/// A line that is clearly prose, not uuencoded data: lowercase letters and
/// a space between two words.
fn uu_prose_line(t: &[u8]) -> bool {
    t.iter().any(u8::is_ascii_lowercase)
        && t.windows(3)
            .any(|w| w[0].is_ascii_alphabetic() && w[1] == b' ' && w[2].is_ascii_alphabetic())
}

/// A begin-line name with a file extension: one token (no whitespace)
/// whose part after the last dot is 1 to 10 letters or digits, trailing
/// dots ignored (Windows drops them: "invoice.exe." is invoice.exe).
fn uu_has_extension(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    let Some((_, e)) = name.rsplit_once('.') else {
        return false;
    };
    if !(1..=10).contains(&e.len()) || !e.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    // A single-token name with any extension, or a name with spaces
    // ("my invoice.exe") whose extension is a risky/document type; prose
    // like "with e.g." or "see v1.2" stays text.
    !name.bytes().any(|b| b.is_ascii_whitespace())
        || UU_RISKY_EXTS.contains(&e.to_ascii_lowercase().as_str())
}

const UU_RISKY_EXTS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta",
    "lnk", "msi", "msp", "jar", "ps1", "psm1", "reg", "cpl", "dll", "html", "htm", "xhtml", "svg",
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "rtf", "zip",
    "rar", "7z", "gz", "tar", "iso", "img", "vhd", "one", "chm", "apk", "dmg", "app", "sh",
];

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

/// Embedded binary encodings other than uuencode that mail clients render as
/// attachments (yEnc, BinHex 4.0). Not decoded here: a text part carrying one
/// is extracted whole. At least as broad as Thunderbird: any "=ybegin " line
/// with a name= (it also wants line= and size=), any line starting with
/// "(This file must be converted with BinHex".
pub(crate) fn has_other_binary_encoding(data: &[u8]) -> bool {
    data.split(|&b| b == b'\n').any(|line| {
        let t = line.trim_ascii_start();
        (t.starts_with(b"=ybegin ") && t.windows(5).any(|w| w == b"name="))
            || t.starts_with(b"(This file must be converted with BinHex")
    })
}

/// "begin 644 name" → (name, has an extension). Thunderbird's form: at
/// column 0, "begin", spaces or tabs, three or four octal digits, a space
/// or tab and the name. An empty name is kept (Thunderbird shows a
/// nameless attachment) but, having no extension, needs a data line (see
/// [`split_uuencode`]).
fn uu_begin(t: &[u8]) -> Option<(String, bool)> {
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
    let name = String::from_utf8_lossy(name).trim().to_string();
    let ext = uu_has_extension(&name);
    Some((name, ext))
}

/// Decodes one uuencoded line into `out` as Thunderbird's decoder does
/// (mimeenc.cpp mime_decode_uue_buffer): the length character says how
/// many bytes (capped at what the line holds), characters beyond them are
/// ignored, nothing is range-checked, and blank and zero-length lines add
/// nothing.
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
        let c: Vec<u8> = (0..4).map(|i| v(*ch.get(i).unwrap_or(&b'`'))).collect();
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
}

#[derive(Debug, PartialEq, Eq)]
pub enum ExtractError {
    Encrypted,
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

/// A detached signature part that may stay in place: a signature media type,
/// nameless or conventionally named (smime.p7s, signature.asc, *.sig — both
/// the Content-Type name and the Content-Disposition filename), not blocked,
/// small, and actually shaped like a signature (an ASCII-armored PGP
/// signature, or a CMS signedData that is detached: no eContent). Anything
/// else in the signature slot is extracted. DLP still text-scans a kept
/// signature ([`signature_text`]), it only does not count as uninspectable.
fn signature_ok(p: &Part, blocked: &dyn Fn(&str) -> bool) -> bool {
    let mt = p.media_type().0;
    if p.is_multipart() || p.opaque.is_some() || !is_signature_type(&mt) {
        return false;
    }
    let names_ok = p.safe_names().iter().all(|n| {
        let name = n.to_ascii_lowercase();
        (name == "smime.p7s"
            || name == "signature.asc"
            || (name.ends_with(".sig") && name.len() > 4))
            && !blocked(n)
            && !blocked(&name)
    });
    if !names_ok {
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
    signed.media_type().0 == "multipart/signed"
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
        && c.media_type().0 == "application/pgp-encrypted"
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
            ctl.media_type().0 == "application/pgp-encrypted"
                && String::from_utf8_lossy(&ctl.decode_body()).contains("Version: 1")
                && data.media_type().0 == "application/octet-stream"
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
    for l in &body[start..] {
        let l = l.trim();
        if l.starts_with('=') {
            break; // CRC-24 checksum line
        }
        b64.push_str(l);
    }
    let out = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    (!out.is_empty()).then_some(out)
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
/// filename or Content-Type name), or a text leaf embeds a uuencoded file
/// with a blocked name.
fn any_blocked_name(p: &Part, blocked: &dyn Fn(&str) -> bool) -> bool {
    any_blocked_name_in(p, blocked, 0)
}

/// Embedded messages searched for blocked names; deeper ones count as
/// blocked (they cannot be checked).
const MAX_BLOCKED_SEARCH_DEPTH: usize = 3;

fn any_blocked_name_in(p: &Part, blocked: &dyn Fn(&str) -> bool, msg_depth: usize) -> bool {
    if p.safe_names().iter().any(|n| blocked(n)) {
        return true;
    }
    let mt = p.media_type().0;
    if !p.is_multipart() && p.opaque.is_none() && (mt == "message/rfc822" || mt == "message/global")
    {
        // An attached message: its own attachments count too.
        if msg_depth >= MAX_BLOCKED_SEARCH_DEPTH {
            return true;
        }
        let inner = parse(&p.decode_body());
        return any_blocked_name_in(&inner, blocked, msg_depth + 1);
    }
    if !p.is_multipart() && p.opaque.is_none() && p.media_type().0 == "text/plain" {
        let body = p.decode_body();
        if has_other_binary_encoding(&body) {
            return true;
        }
        let (_, blocks, rest) = split_uuencode(&body, MAX_PARTS);
        if rest.is_some()
            || blocks.iter().any(|b| {
                let n = crate::mimeproc::sanitize_filename(&b.name);
                n.is_empty() || blocked(&n)
            })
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
    res: ExtractResult,
    /// Entities left in the per-message budget ([`MAX_PARTS`], shared by MIME
    /// entities and uuencoded files).
    budget: usize,
    /// Content beyond [`MAX_ATTACHMENTS`] (one uninspectable blob).
    overflow: Option<Vec<u8>>,
}

impl Ctx<'_> {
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
    let mut ctx = Ctx {
        opts,
        blocked,
        res: ExtractResult::default(),
        budget: MAX_PARTS.saturating_sub(count_parts(root)),
        overflow: None,
    };
    if is_opaque_encrypted(root) && !any_blocked_name(root, blocked) {
        if opts.encrypted_reject {
            return Err(ExtractError::Encrypted);
        }
        ctx.res.skipped = "encrypted".into();
        return Ok(ctx.finish());
    }
    let (mt, _) = root.media_type();
    if mt == "multipart/signed"
        && root.opaque.is_none()
        && opts.signed_passthrough
        && is_well_formed_signed(root, blocked)
        && !any_blocked_name(root, blocked)
    {
        ctx.res.skipped = "signed".into();
        return Ok(ctx.finish());
    }
    if !root.is_multipart() {
        if is_attachment(root, &ctx) {
            ctx.push(extract_leaf(root, ctx.blocked));
            root.make_multipart_mixed();
        } else {
            extract_uuencoded(root, &mut ctx);
        }
        return Ok(ctx.finish());
    }
    walk(root, &mut ctx)?;
    if root.is_multipart() && root.children.is_empty() {
        root.make_multipart_mixed();
    }
    Ok(ctx.finish())
}

fn walk(p: &mut Part, ctx: &mut Ctx) -> Result<bool, ExtractError> {
    let (mt, _) = p.media_type();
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
        p.open_ended = false;
        return Ok(true);
    }

    let mut changed = false;
    let mixed = p.media_type().0 == "multipart/mixed";
    let kids = std::mem::take(&mut p.children);
    for (i, c) in kids.into_iter().enumerate() {
        // A text/html leaf after the first part of multipart/mixed is not the
        // message body: clients list it as an attachment (ATT00001.htm) and
        // render it in a browser, so it is quarantined like one (HTML
        // smuggling).
        if mixed
            && i > 0
            && !c.is_multipart()
            && c.opaque.is_none()
            && c.media_type().0 == "text/html"
        {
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
        p.open_ended = false;
    }
    Ok(changed)
}

/// Processes one child: returns the part to keep (if any) and whether anything
/// was removed.
fn process_child(c: Part, ctx: &mut Ctx) -> Result<(Option<Part>, bool), ExtractError> {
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
    let ch = extract_uuencoded(&mut c, ctx);
    Ok((Some(c), ch))
}

/// Moves uuencoded files embedded in a kept text/plain body out into
/// attachments (clients render them as attachments). Returns true when the
/// body changed.
fn extract_uuencoded(p: &mut Part, ctx: &mut Ctx) -> bool {
    if p.is_multipart() || p.opaque.is_some() || p.media_type().0 != "text/plain" {
        return false;
    }
    let data = p.decode_body();
    if has_other_binary_encoding(&data) {
        // yEnc / BinHex: move the whole text out as one opaque attachment.
        ctx.budget = ctx.budget.saturating_sub(1);
        ctx.push_raw(data);
        p.set_header("Content-Transfer-Encoding", "7bit");
        p.body = Vec::new();
        return true;
    }
    let max = ctx.budget.min(MAX_ATTACHMENTS);
    let (rest, blocks, remainder) = split_uuencode(&data, max);
    if blocks.is_empty() && remainder.is_none() {
        return false;
    }
    ctx.budget = ctx.budget.saturating_sub(blocks.len());
    for b in blocks {
        let mut name = crate::mimeproc::sanitize_filename(&b.name);
        if name.is_empty() {
            name = "attachment.bin".into();
        }
        ctx.push(Extracted {
            filename: name,
            content_type: "application/octet-stream".into(),
            data: b.data,
        });
    }
    if let Some(r) = remainder {
        // Beyond the budget: the rest of the text, undecoded, as one blob.
        ctx.push_raw(r);
    }
    if matches!(p.cte().as_str(), "" | "7bit" | "8bit" | "binary") {
        p.body = rest;
    } else {
        p.set_header("Content-Transfer-Encoding", "quoted-printable");
        p.body = encode_qp(&rest);
    }
    true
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
    let (mt, _) = p.media_type();
    if p.opaque.is_some() || mt.starts_with("multipart/") {
        return true; // opaque, or an unsplit multipart (no boundary)
    }
    if p.is_uuencoded_cte() {
        return true;
    }
    let (disp, _) = p.disposition();
    if disp == "attachment" {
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
            && raster_image_ok(&mt, &p.decode_body())
        {
            return false;
        }
    }
    // Any name (CD filename or CT name, in any reading) makes it a file to
    // clients, whichever one a client shows.
    if !name.is_empty() || !p.safe_names().is_empty() {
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
    let names = p.safe_names();
    if let Some(n) = names.iter().find(|n| blocked(n)) {
        return n.clone();
    }
    let f = p.filename();
    if !crate::mimeproc::sanitize_filename(&f).is_empty() {
        return f;
    }
    names.into_iter().next().unwrap_or_default()
}

fn extract_leaf(p: &Part, blocked: &dyn Fn(&str) -> bool) -> Extracted {
    let (mt, _) = p.media_type();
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
    let (mt, _) = p.media_type();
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

/// Appends the banner to the first text/plain and first text/html body
/// parts; if neither can be modified, adds a new banner part.
pub fn insert_banner(root: &mut Part, b: &Banner) {
    let mut plain: Option<Vec<usize>> = None;
    let mut html: Option<Vec<usize>> = None;
    find_bodies(root, &mut Vec::new(), &mut plain, &mut html);
    let ok_plain = plain
        .map(|path| append_to_text(node_mut(root, &path), &b.text, false))
        .unwrap_or(false);
    let ok_html = html
        .map(|path| append_to_text(node_mut(root, &path), &b.html, true))
        .unwrap_or(false);
    if !(ok_plain || ok_html) {
        add_banner_part(root, b);
    }
}

fn node_mut<'a>(root: &'a mut Part, path: &[usize]) -> &'a mut Part {
    let mut n = root;
    for &i in path {
        n = &mut n.children[i];
    }
    n
}

fn find_bodies(
    p: &Part,
    path: &mut Vec<usize>,
    plain: &mut Option<Vec<usize>>,
    html: &mut Option<Vec<usize>>,
) {
    let (mt, _) = p.media_type();
    if p.is_multipart() {
        if mt == "multipart/signed" || mt == "multipart/encrypted" {
            return;
        }
        for (i, c) in p.children.iter().enumerate() {
            path.push(i);
            find_bodies(c, path, plain, html);
            path.pop();
        }
        return;
    }
    if p.disposition().0 == "attachment" {
        return;
    }
    match mt.as_str() {
        "text/plain" if plain.is_none() => *plain = Some(path.clone()),
        "text/html" if html.is_none() => *html = Some(path.clone()),
        _ => {}
    }
}

fn append_to_text(p: &mut Part, banner: &str, is_html: bool) -> bool {
    let (mt, mut params) = p.media_type();
    let Some(text) = p.text() else {
        return false;
    };
    let text = if is_html {
        insert_before_body_end(&text, banner)
    } else {
        format!(
            "{}\r\n\r\n{}\r\n",
            text.trim_end_matches(['\r', '\n']),
            banner
        )
    };
    params.insert("charset".into(), "utf-8".into());
    params.remove("format"); // appending breaks format=flowed / delsp
    params.remove("delsp");
    p.set_header("Content-Type", &format_media_type(&mt, &params));
    p.set_header("Content-Transfer-Encoding", "quoted-printable");
    p.body = encode_qp(text.as_bytes());
    p.has_sep = true;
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
    let text = crlf(b);
    let mut out = Vec::with_capacity(text.len() * 11 / 10);
    let lines: Vec<&[u8]> = text.split(|&c| c == b'\n').collect();
    for (li, raw_line) in lines.iter().enumerate() {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let mut col = 0;
        for (i, &c) in line.iter().enumerate() {
            let last = i + 1 == line.len();
            let enc = !(c == b' ' || c == b'\t' || (33..=126).contains(&c) && c != b'=')
                || ((c == b' ' || c == b'\t') && last);
            let tok: Vec<u8> = if enc {
                format!("={c:02X}").into_bytes()
            } else {
                vec![c]
            };
            if col + tok.len() > 75 {
                out.extend_from_slice(b"=\r\n");
                col = 0;
            }
            out.extend_from_slice(&tok);
            col += tok.len();
        }
        if li + 1 < lines.len() {
            out.extend_from_slice(b"\r\n");
        }
    }
    out
}

fn leaf(ct: &str, body: &str) -> Part {
    let mut p = Part::default();
    p.add_header("Content-Type", ct);
    p.add_header("Content-Transfer-Encoding", "quoted-printable");
    p.body = encode_qp(body.as_bytes());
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
    let (mt, _) = root.media_type();
    if mt == "multipart/mixed" && root.is_multipart() {
        root.children.insert(0, alt);
        return;
    }
    // Wrap the existing content into a new multipart/mixed root.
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
    if inner.fields.is_empty() {
        inner.add_header("Content-Type", "text/plain; charset=us-ascii");
    }
    root.make_multipart_mixed();
    root.children = vec![alt, inner];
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
        let t = std::time::Instant::now();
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
                "From: a@x\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nComment: x\r\n\r\n{}\r\n=abcd\r\n-----END PGP MESSAGE-----\r\n--E--\r\n",
                b64(pkts)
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
            ("uuencode-nonmime", b"From: a@x\r\nSubject: s\r\n\r\nsee attached\r\n\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n", &d),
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
            assert!(!String::from_utf8_lossy(&root.to_bytes()).contains("begin 644"));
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
            let t = std::time::Instant::now();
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
        for i in 0..iters {
            let mut v: Vec<u8> = if i % 10 == 0 {
                (0..r.gen_range(0..200)).map(|_| r.gen()).collect()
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
        let st = std::time::Instant::now();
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
        let st = std::time::Instant::now();
        let _ = s.scan_message(raw);
        let dlp = st.elapsed();
        eprintln!(
            "R2PERF {label} ({} KB): mime {mime:?} dlp {dlp:?}",
            raw.len() / 1024
        );
        let lim = std::time::Duration::from_secs(2);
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
        b8.extend(std::iter::repeat(b'a').take(1 << 20));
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
            ("uu-in-qp", b"From: a@x\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nsee\r\nbegin=20644 evil.exe\r\n#35H*\r\n`\r\nend\r\n", &o),
            ("utf7-name", b"From: a@x\r\nContent-Type: multipart/related; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n<img src=cid:x>\r\n--B\r\nContent-Type: image/png; name=\"=?utf-7?Q?a+AC4-exe?=\"\r\nContent-ID: <x>\r\n\r\n\x89PNG MZ\r\n--B--\r\n", &o),
            ("signed-uuencode", b"From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nsee\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n--B\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n--B--\r\n", &sp),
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
        let t = std::time::Instant::now();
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
    fn uuencode_and_yenc_binhex_extracted() {
        let opts = Options::default();
        for body in [
            "hi\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n",
            "hi\r\n=ybegin line=128 size=2 name=evil.exe\r\nxx\r\n=yend size=2\r\n",
            "(This file must be converted with BinHex 4.0)\r\n:abc:\r\n",
        ] {
            let raw = format!("From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{body}");
            let mut p = parse(raw.as_bytes());
            let r = extract(&mut p, &opts).unwrap();
            assert_eq!(r.attachments.len(), 1, "{body:?}");
            assert!(
                !String::from_utf8_lossy(&p.to_bytes()).contains("evil.exe")
                    || body.starts_with("(This")
            );
        }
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
        for v in [
            "text/plain; charset=UTF-8",
            "text/plain; charset=\"utf-8\"",
            "text/plain;charset=utf-8",
            "TEXT/plain; charset=utf-8",
        ] {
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
        // A text body with a harmless uuencoded file still passes.
        let ok_uu = String::from_utf8_lossy(pgp).replace(
            "hello\r\n",
            "see\r\nbegin 644 notes.txt\r\n#35H*\r\n`\r\nend\r\n",
        );
        assert_eq!(run(ok_uu.as_bytes(), &sp).1, "signed");
        // A non-armored signature body is not kept.
        let fake = String::from_utf8_lossy(pgp).replace("-----BEGIN PGP SIGNATURE-----", "MZ");
        let (n, s, _) = run(fake.as_bytes(), &sp);
        assert_eq!((n.len(), s.as_str()), (1, ""));
        // S/MIME enveloped-data with both names smime.p7m stays encrypted.
        let env = b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m\r\nContent-Disposition: attachment; filename=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n";
        assert_eq!(run(env, &Options::default()).1, "encrypted");
    }

    #[test]
    fn uuencode_extraction_is_bounded() {
        let raw = format!(
            "From: a@x\r\nSubject: s\r\n\r\n{}",
            "begin 644 a\r\n#35H*\r\nend\r\n".repeat(400_000)
        );
        let mut root = parse(raw.as_bytes());
        let r = extract_with(&mut root, &Options::default(), &|_: &str| false).unwrap();
        assert!(
            r.attachments.len() <= MAX_ATTACHMENTS,
            "{}",
            r.attachments.len()
        );
        let last = r.attachments.last().unwrap();
        assert_eq!(last.filename, OVERFLOW_NAME);
        assert!(last.data.len() > 1_000_000);
        assert!(!String::from_utf8_lossy(&root.to_bytes()).contains("begin 644"));
        // Shared with MIME entities: many parts plus many uuencoded blocks.
        let mut m = String::from("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n");
        for _ in 0..1500 {
            m.push_str("--B\r\nContent-Type: application/octet-stream; name=a.bin\r\n\r\nx\r\n");
        }
        m.push_str("--B\r\nContent-Type: text/plain\r\n\r\n");
        m.push_str(&"begin 644 b\r\n#35H*\r\nend\r\n".repeat(5000));
        m.push_str("--B--\r\n");
        let mut root = parse(m.as_bytes());
        let r = extract_with(&mut root, &Options::default(), &|_: &str| false).unwrap();
        assert_eq!(r.attachments.len(), MAX_ATTACHMENTS);
        assert_eq!(r.attachments.last().unwrap().filename, OVERFLOW_NAME);
        // The DLP view is bounded too.
        let p = crate::mimeproc::parse(raw.as_bytes()).unwrap();
        assert!(p.attachments.len() <= MAX_ATTACHMENTS + 1);
        assert!(!p.uninspectable.is_empty());
    }

    /// "MZ\n" uuencoded ("#35H*") as the variants Thunderbird still decodes:
    /// a blank line after "begin", trailing characters on the first data
    /// line, a zero-length line right after "begin" (and a few more).
    const UU_VARIANTS: &[(&str, &str)] = &[
        (
            "blank line",
            "begin 644 invoice.exe\r\n\r\n#35H*\r\n`\r\nend\r\n",
        ),
        (
            "trailing",
            "begin 644 invoice.exe\r\n#35H* x\r\n`\r\nend\r\n",
        ),
        (
            "zero-length",
            "begin 644 invoice.exe\r\n`\r\n#35H*\r\nend\r\n",
        ),
        (
            "blank+zero",
            "begin 644 invoice.exe\r\n\r\n`\r\n\r\n#35H*\r\nend\r\n",
        ),
        ("lowercase", "begin 644 invoice.exe\r\n#35H*abc\r\nend\r\n"),
        ("no end", "begin 0755 invoice.exe\r\n\r\n#35H*\r\n"),
    ];

    #[test]
    fn uuencode_thunderbird_variants_are_extracted() {
        for (label, block) in UU_VARIANTS {
            let raw = format!(
                "From: a@b.c\r\nContent-Type: text/plain\r\n\r\nsee below\r\n\r\n{block}bye\r\n"
            );
            let mut root = parse(raw.as_bytes());
            let r = extract_with(&mut root, &Options::default(), &exe).unwrap();
            assert_eq!(r.attachments.len(), 1, "{label}");
            assert_eq!(r.attachments[0].filename, "invoice.exe", "{label}");
            assert!(r.attachments[0].data.starts_with(b"MZ\n"), "{label}");
            let out = String::from_utf8_lossy(&root.to_bytes()).into_owned();
            assert!(
                !out.contains("invoice.exe") && !out.contains("#35H*"),
                "{label}: {out}"
            );
            assert!(out.contains("see below"), "{label}");
            // A signed message carrying one is not passed through.
            let sp = Options {
                signed_passthrough: true,
                ..Default::default()
            };
            let signed = format!("From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nsee\r\n{block}--B\r\nContent-Type: application/pgp-signature; name=signature.asc\r\nContent-Disposition: attachment; filename=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--B--\r\n");
            let (n, s, _) = run(signed.as_bytes(), &sp);
            assert!(
                s.is_empty() && n.contains(&"invoice.exe".to_string()),
                "{label}: {n:?} {s}"
            );
        }
        // The begin line alone opens an attachment, whatever follows.
        for body in [
            "begin 644 invoice.exe\r\n",
            "begin 644 invoice.exe\r\nhello there\r\n",
            "begin 644 invoice.exe.\r\n",
            "begin 644 \r\n#35H*\r\nend\r\n",
            "begin 644 my invoice\r\n\r\n#35H*\r\n",
        ] {
            let raw = format!("From: a@b.c\r\nContent-Type: text/plain\r\n\r\nhi\r\n{body}");
            let (n, _, _) = run(raw.as_bytes(), &Options::default());
            assert_eq!(n.len(), 1, "{body:?}");
        }
        // Each block closes at its end line; text after it stays.
        let raw = b"From: a@b.c\r\nContent-Type: text/plain\r\n\r\nbegin 644 a.exe\r\n#35H*\r\nend\r\nmiddle\r\nbegin 644 b.exe\r\n#35H*\r\n  closing line\r\nafter\r\n";
        let (n, _, out) = run(raw, &Options::default());
        assert_eq!(n, ["a.exe", "b.exe"]);
        assert!(out.contains("middle") && out.contains("after") && !out.contains("closing"));
    }

    #[test]
    fn yenc_binhex_thunderbird_variants_are_extracted() {
        for body in [
            "=ybegin size=2 name=evil.exe\r\nxx\r\n=yend size=2\r\n",
            "=ybegin line=128 name=evil.exe\r\nxx\r\n=yend size=2\r\n",
            "=ybegin line=128 size=2 name=\r\nxx\r\n=yend size=2\r\n",
            "=ybegin part=1 line=128 size=2 name=evil.exe\r\nxx\r\n",
            "(This file must be converted with BinHex 4.0)\r\n\r\n:abc:\r\n",
            "(This file must be converted with BinHex 5.0)\r\n:abc:\r\n",
        ] {
            let raw = format!("From: a@b.c\r\nContent-Type: text/plain\r\n\r\nhi\r\n{body}");
            let (n, _, out) = run(raw.as_bytes(), &Options::default());
            assert_eq!(n.len(), 1, "{body:?}");
            assert!(!out.contains("xx") && !out.contains(":abc:"), "{body:?}");
            let dlp = crate::mimeproc::parse(raw.as_bytes()).unwrap();
            assert!(
                dlp.uninspectable.iter().any(|u| u.contains("yEnc/BinHex")),
                "{body:?}: {:?}",
                dlp.uninspectable
            );
        }
    }

    #[test]
    fn prose_mentioning_begin_is_not_uuencode() {
        for body in [
            "We begin 644 tests tomorrow.\r\nThe end\r\n",
            "begin 644 lines of text\r\nThis is just prose.\r\nend\r\n",
            "begin 644 lines of text\r\n\r\nand more prose\r\n",
            "begin 12 things to do\r\nfirst\r\n",
            "begin 644\r\n",
            "beginning 644 x\r\n",
            "=ybegin of the story\r\n",
            "Please note: (This file must be converted with BinHex 4.0)\r\n",
        ] {
            let raw = format!("From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{body}");
            let (n, _, out) = run(raw.as_bytes(), &Options::default());
            assert!(n.is_empty(), "{body:?}: {n:?}");
            assert_eq!(out.as_bytes(), raw.as_bytes(), "{body:?}");
            let dlp = crate::mimeproc::parse(raw.as_bytes()).unwrap();
            assert!(
                dlp.attachments.is_empty() && dlp.uninspectable.is_empty(),
                "{body:?}"
            );
        }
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

/// Prose begin lines ("begin 0600 Monday.") are text, not uuencode.
#[cfg(test)]
mod uu_prose_tests {
    use super::*;

    fn exe(n: &str) -> bool {
        n.to_ascii_lowercase().ends_with(".exe")
    }

    fn run(raw: &[u8], o: &Options) -> (Vec<Extracted>, String, String) {
        let mut root = parse(raw);
        let r = extract_with(&mut root, o, &exe).unwrap();
        (
            r.attachments,
            r.skipped,
            String::from_utf8_lossy(&root.to_bytes()).into_owned(),
        )
    }

    /// Lines that read like prose, not like a uuencode header.
    const PROSE: &[&str] = &[
        "begin 0600 Monday.",
        "begin 1000 sharp",
        "  begin 644 report.txt",
        " begin 644 evil.exe",
        "\tbegin 644 evil.exe",
        "begin 100644 evil.exe",
        "begin 7 evil.exe",
        "begin 2026 strong.",
        "begin 1200 units/week, see v1.2 notes",
        "begin 2025 with e.g. new hires",
    ];

    #[test]
    fn prose_begin_lines_leave_the_body_alone() {
        for line in PROSE {
            let body = format!(
                "Hi team,\r\n\r\nWe will\r\n{line}\r\nPlease review the plan.\r\n\r\n-- \r\nKim Minsu\r\nACME\r\n"
            );
            let raw = format!("From: a@b.c\r\nContent-Type: text/plain\r\n\r\n{body}");
            let (n, s, out) = run(raw.as_bytes(), &Options::default());
            assert!(n.is_empty() && s.is_empty(), "{line:?}");
            assert_eq!(out.as_bytes(), raw.as_bytes(), "{line:?}");
            let dlp = crate::mimeproc::parse(raw.as_bytes()).unwrap();
            assert!(
                dlp.attachments.is_empty() && dlp.uninspectable.is_empty(),
                "{line:?}"
            );
            // A signed message carrying one stays signed and intact.
            let sp = Options {
                signed_passthrough: true,
                ..Default::default()
            };
            let signed = format!("From: a@x\r\nContent-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\n{body}--B\r\nContent-Type: application/pgp-signature; name=signature.asc\r\nContent-Disposition: attachment; filename=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--B--\r\n");
            let (n, s, out) = run(signed.as_bytes(), &sp);
            assert!(n.is_empty() && s == "signed", "{line:?}: {s}");
            assert_eq!(out.as_bytes(), signed.as_bytes(), "{line:?}");
        }
    }

    #[test]
    fn begin_in_html_is_not_uuencode() {
        for html in [
            "<p><span>We will begin</span></p>\r\nbegin 2026 Q1.</span></p>\r\n<p>thanks</p>\r\n",
            "<p>x</p>\r\nbegin 644 invoice.exe\r\n#35H*\r\n`\r\nend\r\n",
        ] {
            let raw = format!("From: a@b.c\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/html\r\n\r\n{html}--B--\r\n");
            let (n, _, out) = run(raw.as_bytes(), &Options::default());
            assert!(n.is_empty(), "{html:?}");
            assert_eq!(out.as_bytes(), raw.as_bytes(), "{html:?}");
        }
    }

    #[test]
    fn extensionless_file_with_data_lines_is_extracted() {
        for (block, name) in [
            ("begin 644 data\r\n#35H*\r\n`\r\nend\r\n", "data"),
            ("begin 644 my file\r\n#35H*\r\n`\r\nend\r\n", "my file"),
            // Trailing junk on the data line is ignored.
            ("begin 644 my file\r\n#35H*x\r\n`\r\nend\r\n", "my file"),
            // One junk line before the data.
            ("begin 644 my file\r\nx\r\n#35H*\r\n`\r\nend\r\n", "my file"),
            ("begin 0600 Monday.\r\n\r\n#35H*\r\nend\r\n", "Monday."),
        ] {
            let raw = format!(
                "From: a@b.c\r\nContent-Type: text/plain\r\n\r\nsee below\r\n{block}bye\r\n"
            );
            let (n, _, out) = run(raw.as_bytes(), &Options::default());
            assert_eq!(n.len(), 1, "{block:?}");
            assert_eq!(n[0].data, b"MZ\n", "{block:?}");
            assert_eq!(
                n[0].filename,
                crate::mimeproc::sanitize_filename(name),
                "{block:?}"
            );
            assert!(!out.contains("#35H*") && out.contains("bye"), "{block:?}");
        }
    }

    #[test]
    fn begin_line_alone_stops_at_prose() {
        let raw = b"From: a@b.c\r\nContent-Type: text/plain\r\n\r\nhi\r\nbegin 644 invoice.exe\r\n`\r\nhello there, see you\r\n\r\n-- \r\nKim\r\n";
        let (n, _, out) = run(raw, &Options::default());
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].filename, "invoice.exe");
        assert!(!out.contains("invoice.exe"), "{out}");
        assert!(
            out.contains("hello there, see you\r\n\r\n-- \r\nKim\r\n"),
            "{out}"
        );
    }

    #[test]
    fn data_line_rule() {
        for (t, ok) in [
            ("#35H*", true),
            ("#35H*abc", true),
            ("#35H* x", true),
            ("M35H*", false),
            ("#35h*", false),
            ("`", false),
            ("x", false),
            ("", false),
            ("Monday.", false),
            ("SHARP", false),
        ] {
            assert_eq!(uu_data_line(t.as_bytes()), ok, "{t:?}");
        }
        for (n, ok) in [
            ("invoice.exe", true),
            ("invoice.exe.", true),
            ("v1.2", true),
            ("strong.", false),
            ("Monday.", false),
            ("Q1.</span></p>", false),
            ("my invoice.exe", true),
            ("see v1.2", false),
            ("with e.g.", false),
            ("a.toolongextension", false),
            ("sharp", false),
            ("", false),
        ] {
            assert_eq!(uu_has_extension(n), ok, "{n:?}");
        }
    }
}
