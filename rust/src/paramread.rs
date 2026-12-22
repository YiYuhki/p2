//! What other mail software may read as a Content-Type / Content-Disposition
//! parameter. The same as the Go `internal/mimeproc/paramread.go`.
//!
//! The MIME tree ([`crate::mimetree`]) uses one reading of a header. Clients
//! and servers differ on unquoted special characters, comments, quoted pairs,
//! folding, RFC 2231 forms, repeated parameters and overlong values, so for
//! the values that decide what a recipient sees (a multipart's boundary, a
//! file name) this module lists every reading instead: wherever the
//! parameter's name is followed by "=" in the raw field, whatever is around
//! it, its value is read in each of those ways.

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

/// Most characters of a boundary software is known to compare at least (RFC
/// 2046 allows 70; Dovecot keeps 80): longer ones are compared by this prefix.
pub(crate) const MAX_BOUNDARY_LEN: usize = 70;

/// Most places in a field that are read as the parameter; a field with more
/// is not read at all (see the callers: it fails closed).
const MAX_OCCURRENCES: usize = 16;

/// The same for file names, which software cuts into many RFC 2231 sections.
const MAX_NAME_OCCURRENCES: usize = 64;

/// Most bytes looked at between names and their "=" in one field (a comment
/// without an end is looked at to the end of the field), so that a hostile
/// field is read in linear time. A field with more fails closed as well.
const MAX_BETWEEN: usize = 64 << 10;

/// Most bytes read of a boundary value (only its start matters).
const MAX_BOUNDARY_READ: usize = 1024;

/// Most bytes read of a name value.
const MAX_NAME_READ: usize = 8 * 1024;

/// Most bytes in all readings of the names in one field; one with more is not
/// read at all.
const MAX_NAME_READINGS: usize = 512 << 10;

/// Most bytes in all readings of names in one message, and what each reading
/// counts on top of its length. A name of 60 sections takes about 100 KB, one
/// of five 10 KB.
const MAX_MESSAGE_READINGS: usize = 16 << 20;
const READING_OVERHEAD: usize = 64;

/// How many times its own size, and how many bytes more, of a message is
/// parsed again as messages inside it.
const MAX_NESTED_PARSES: usize = 4;
const NESTED_ALLOWANCE: usize = 1 << 20;

/// What is left of the allowances of one message, shared by all its parts and
/// the messages inside it, for work that could multiply with something else:
/// the readings of names with the number of parts, the parsing of messages in
/// messages with their depth. What finds one used up fails closed, as what is
/// over a limit of its own does.
#[derive(Debug)]
pub(crate) struct Limits {
    readings: AtomicUsize,
    nested: AtomicUsize,
}

impl Limits {
    pub(crate) fn new(size: usize) -> Self {
        Limits {
            readings: MAX_MESSAGE_READINGS.into(),
            nested: (MAX_NESTED_PARSES * size + NESTED_ALLOWANCE).into(),
        }
    }

    fn take(left: &AtomicUsize, n: usize) -> bool {
        let l = left.load(Relaxed);
        left.store(l.saturating_sub(n), Relaxed);
        l >= n
    }

    /// Draws a reading of `n` bytes; false when that is too much.
    fn reading(&self, n: usize) -> bool {
        Self::take(&self.readings, n + READING_OVERHEAD)
    }

    /// Draws the parsing of an inner message of `n` bytes.
    pub(crate) fn nested(&self, n: usize) -> bool {
        Self::take(&self.nested, n)
    }
}

/// Most beginnings of delimiter lines one boundary parameter may have. With
/// more, any line starting with "--" may be one.
const MAX_NEEDLES: usize = 32;

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// RFC 2045 token characters.
fn is_token(b: u8) -> bool {
    (33..=126).contains(&b) && !b"()<>@,;:\\\"/[]?=".contains(&b)
}

fn trim(mut v: &[u8]) -> &[u8] {
    while let [b, rest @ ..] = v {
        if !is_ws(*b) {
            break;
        }
        v = rest;
    }
    while let [rest @ .., b] = v {
        if !is_ws(*b) {
            break;
        }
        v = rest;
    }
    v
}

/// Length of the (nested) comment at the start of `v`; None when it has no
/// end.
fn comment_len(v: &[u8]) -> Option<usize> {
    let (mut depth, mut i) = (0, 0);
    while i < v.len() {
        match v[i] {
            b'\\' => i += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// `v` without its RFC 822 comments (outside quoted strings). One without an
/// end is left in.
pub(crate) fn strip_comments(v: &str) -> Cow<'_, str> {
    if !v.contains('(') {
        return Cow::Borrowed(v);
    }
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let (mut quoted, mut i) = (false, 0);
    while i < b.len() {
        match b[i] {
            b'\\' if quoted && i + 1 < b.len() => {
                out.push(b[i]);
                i += 1;
            }
            b'"' => quoted = !quoted,
            b'(' if !quoted => match comment_len(&b[i..]) {
                Some(n) => {
                    i += n;
                    continue;
                }
                None => {
                    out.extend_from_slice(&b[i..]);
                    break;
                }
            },
            _ => {}
        }
        out.push(b[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// `v` after leading white space and comments.
fn skip_cfws(mut v: &[u8]) -> &[u8] {
    loop {
        while v.first().is_some_and(|&b| is_ws(b)) {
            v = &v[1..];
        }
        if v.first() != Some(&b'(') {
            return v;
        }
        match comment_len(v) {
            Some(n) => v = &v[n..],
            None => return v,
        }
    }
}

/// The ways a folded value is unfolded: the line break removed, the fold
/// replaced by one space, the fold removed.
fn unfoldings(raw: &[u8]) -> Vec<Vec<u8>> {
    let raw = trim(raw);
    if !raw.iter().any(|&b| b == b'\r' || b == b'\n') {
        return vec![raw.to_vec()];
    }
    let mut out = vec![Vec::new(), Vec::new(), Vec::new()];
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\r' && raw[i] != b'\n' {
            out.iter_mut().for_each(|o| o.push(raw[i]));
            i += 1;
            continue;
        }
        while i < raw.len() && is_ws(raw[i]) {
            if raw[i] != b'\r' && raw[i] != b'\n' {
                out[0].push(raw[i]);
            }
            i += 1;
        }
        out[1].push(b' ');
    }
    out
}

/// A place in a field read as a parameter.
struct Occurrence<'a> {
    /// Where the parameter's name starts.
    at: usize,
    /// What follows the "=".
    val: &'a [u8],
    /// With an RFC 2231 mark ("*").
    ext: bool,
    /// What is between the first "*" and the "=": "", "0", "0*".
    sect: Vec<u8>,
}

/// What follows the "=" wherever `name` (lowercase) is followed by one, with
/// only an RFC 2231 section, white space, comments, quotes, backslashes or
/// control characters between them. None: more than `max`.
fn occurrences<'a>(v: &'a [u8], name: &str, max: usize) -> Option<Vec<Occurrence<'a>>> {
    let n = name.len();
    let mut out = Vec::new();
    let (mut i, mut between) = (0, 0);
    while i + n < v.len() {
        if !v[i..i + n].eq_ignore_ascii_case(name.as_bytes()) {
            i += 1;
            continue;
        }
        let at = i;
        i += n;
        let (mut rest, mut ext, mut sect) = (&v[i..], false, Vec::new());
        loop {
            rest = skip_cfws(rest);
            match rest.first() {
                Some(&b) if ext && is_token(b) => sect.push(b),
                Some(b'*') => ext = true,
                Some(b'"' | b'\\') => {}
                Some(&b) if b < b' ' => {}
                _ => break,
            }
            rest = &rest[1..];
        }
        between += match rest.first() {
            Some(b'(') => v.len() - i, // without an end
            _ => v.len() - i - rest.len(),
        };
        if between > MAX_BETWEEN {
            return None;
        }
        if rest.first() == Some(&b'=') {
            if out.len() == max {
                return None;
            }
            let val = &rest[1..];
            out.push(Occurrence { at, val, ext, sect });
        }
    }
    Some(out)
}

/// The content of the quoted string at the start of `v`, with quoted pairs
/// resolved and as it is, and what follows it.
fn quoted(v: &[u8]) -> (Vec<u8>, &[u8], &[u8]) {
    let mut val = Vec::new();
    let mut i = 1;
    while i < v.len() && v[i] != b'"' {
        if v[i] == b'\\' && i + 1 < v.len() {
            i += 1;
        }
        val.push(v[i]);
        i += 1;
    }
    (val, &v[1..i], v.get(i + 1..).unwrap_or(&[]))
}

fn until(v: &[u8], stop: impl Fn(u8) -> bool) -> &[u8] {
    &v[..v.iter().position(|&b| stop(b)).unwrap_or(v.len())]
}

/// The distinct readings of the parameter value at the start of `v`.
fn value_readings(v: &[u8], ext: bool) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut add = |v: &[u8]| {
        if !out.iter().any(|o| o == v) {
            out.push(v.to_vec());
        }
    };
    let plain = &v[until(v, |b| !is_ws(b)).len()..];
    let bare = skip_cfws(v);
    let starts = if bare.len() == plain.len() {
        vec![bare]
    } else {
        vec![plain, bare]
    };
    let mut vals: Vec<Vec<u8>> = Vec::new();
    for s in starts {
        if s.first() == Some(&b'"') {
            let (val, raw, rest) = quoted(s);
            let tail = until(rest, |b| b == b';');
            if !skip_cfws(tail).is_empty() {
                let mut joined = val.clone();
                joined.extend(trim(tail).iter().filter(|&&b| b != b'"'));
                vals.push(joined);
            }
            vals.push(until(raw, |b| b == b'"').to_vec());
            vals.push(until(raw, |b| b == b';').to_vec());
            vals.push(raw.to_vec());
            vals.push(val);
        } else {
            vals.push(until(s, |b| !is_token(b)).to_vec());
            vals.push(trim(until(s, |b| b == b';')).to_vec());
        }
    }
    for (i, v) in vals.iter().enumerate() {
        if vals[..i].contains(v) {
            continue;
        }
        let trimmed = Some(trim(v)).filter(|t| t.len() < v.len());
        for t in [Some(&v[..]), trimmed].into_iter().flatten() {
            add(t);
            if let [b'<', inner @ .., b'>'] | [b'\'', inner @ .., b'\''] = t {
                add(inner);
            }
            if t.contains(&b'\\') {
                let bare = t.iter().filter(|&&b| b != b'\\' && b != b'"');
                add(&bare.copied().collect::<Vec<u8>>());
            }
            if t.windows(2).any(|w| w == b"=?") {
                let t = String::from_utf8_lossy(t);
                add(crate::mimeproc::decode_header(&t).as_bytes());
            }
            if ext {
                // charset'language'value, percent-encoded.
                let mut it = t.splitn(3, |&b| b == b'\'');
                let bare = match (it.next(), it.next(), it.next()) {
                    (Some(_), Some(_), Some(v)) => v,
                    _ => t,
                };
                add(bare);
                if t.contains(&b'%') {
                    add(&percent_decode(t));
                    add(&percent_decode(bare));
                }
            }
        }
    }
    out
}

pub(crate) fn percent_decode(v: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        if v[i] == b'%' && i + 2 < v.len() {
            if let (Some(a), Some(b)) = (hex(v[i + 1]), hex(v[i + 2])) {
                out.push(a << 4 | b);
                i += 3;
                continue;
            }
        }
        out.push(v[i]);
        i += 1;
    }
    out
}

/// Every reading of the values of parameter `name` in the raw field value
/// `raw`. None: too many places to read.
fn readings(raw: &[u8], name: &str, max: usize) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for v in unfoldings(raw) {
        for o in occurrences(&v, name, MAX_OCCURRENCES)? {
            out.extend(value_readings(&o.val[..o.val.len().min(max)], o.ext));
        }
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// How a multipart is split by software that reads its boundary parameter,
/// or compares delimiter lines, differently.
#[derive(Clone, Debug)]
pub(crate) struct Delimiters {
    /// A line starting with one of these may be taken for a delimiter: "--"
    /// and the reading, without those that start with another one.
    pub(crate) needles: Vec<Vec<u8>>,
    /// Some software may read another boundary, or none, so it may take a
    /// close delimiter for an opening one or not split the body at all.
    pub(crate) ambiguous: bool,
}

/// The [`Delimiters`] of a multipart split at `boundary` whose raw
/// Content-Type value is `raw`.
pub(crate) fn delimiters(raw: &[u8], boundary: &str) -> Delimiters {
    let ours = boundary.as_bytes();
    // Too many: any line starting with "--".
    let mut all = readings(raw, "boundary", MAX_BOUNDARY_READ).unwrap_or(vec![Vec::new()]);
    let ambiguous =
        ours.len() > MAX_BOUNDARY_LEN || all.iter().any(|v| v != ours) || !is_strict(raw);
    all.push(ours.to_vec());
    all.iter_mut().for_each(|v| v.truncate(MAX_BOUNDARY_LEN));
    all.sort();
    // Sorted, a value follows its prefixes.
    let mut needles: Vec<Vec<u8>> = Vec::new();
    for v in all {
        let n = [b"--", &v[..]].concat();
        if !needles.last().is_some_and(|p| n.starts_with(p)) {
            needles.push(n);
        }
    }
    if needles.len() > MAX_NEEDLES {
        return Delimiters {
            needles: vec![b"--".to_vec()],
            ambiguous: true,
        };
    }
    Delimiters { needles, ambiguous }
}

/// The needles ([`Delimiters::needles`]) of the multiparts open around a
/// line, matched against its start all at once: the cost of a line does not
/// depend on how many there are. A trie; node 0 is the empty string.
#[derive(Default)]
pub(crate) struct NeedleSet {
    nodes: Vec<NeedleNode>,
    /// For each open multipart, the nodes there were before it, and the ones
    /// that got a child or it as an owner.
    open: Vec<(usize, Vec<usize>)>,
}

#[derive(Default)]
struct NeedleNode {
    kids: Vec<(u8, usize)>,
    /// The multiparts (by depth, ascending) this is a needle of.
    owners: Vec<usize>,
}

impl NeedleSet {
    /// Adds the needles of a multipart in the ones open.
    pub(crate) fn open(&mut self, needles: &[Vec<u8>]) {
        if self.nodes.is_empty() {
            self.nodes.push(NeedleNode::default());
        }
        let (len, depth) = (self.nodes.len(), self.open.len());
        let mut touched = Vec::new();
        for needle in needles {
            let mut n = 0;
            for &c in needle {
                n = match self.nodes[n].kids.iter().find(|k| k.0 == c) {
                    Some(k) => k.1,
                    None => {
                        let new = self.nodes.len();
                        self.nodes[n].kids.push((c, new));
                        touched.push(n);
                        self.nodes.push(NeedleNode::default());
                        new
                    }
                };
            }
            self.nodes[n].owners.push(depth);
            touched.push(n);
        }
        self.open.push((len, touched));
    }

    /// Removes those of the innermost one.
    pub(crate) fn close(&mut self) {
        let Some((len, touched)) = self.open.pop() else {
            return;
        };
        let depth = self.open.len();
        self.nodes.truncate(len);
        for n in touched {
            if let Some(n) = self.nodes.get_mut(n) {
                n.kids.retain(|k| k.1 < len);
                n.owners.retain(|&o| o < depth);
            }
        }
    }

    /// Calls `keep` with the depth of each multipart that has a needle `line`
    /// starts with and that needle's length; false: that needle is no longer
    /// looked for.
    pub(crate) fn matches(&mut self, line: &[u8], mut keep: impl FnMut(usize, usize) -> bool) {
        let mut n = 0;
        for i in 0..=line.len() {
            let Some(node) = self.nodes.get_mut(n) else {
                return;
            };
            if !node.owners.is_empty() {
                node.owners.retain(|&o| keep(o, i));
            }
            let kid = line
                .get(i)
                .and_then(|c| node.kids.iter().find(|k| k.0 == *c));
            match kid {
                Some(k) => n = k.1,
                None => return,
            }
        }
    }
}

/// The body of a part that is no multipart has a line that starts like a
/// delimiter of a boundary parameter in its raw Content-Type value `raw`:
/// some software (Email::MIME) splits it there whatever the type. (Without
/// such a line the parameter is harmless; mailing list software leaves one.)
pub(crate) fn hides_parts(raw: &[u8], body: &[u8]) -> bool {
    let Some(mut all) = readings(raw, "boundary", MAX_BOUNDARY_READ) else {
        return true;
    };
    all.retain(|v| !v.is_empty());
    if all.is_empty() {
        return false;
    }
    if all.len() > MAX_NEEDLES {
        all = vec![Vec::new()];
    }
    let mut set = NeedleSet::default();
    set.open(&all);
    let mut hit = false;
    body.split(|&c| c == b'\r' || c == b'\n').any(|l| {
        if let Some(l) = l.strip_prefix(b"--") {
            set.matches(l, |_, _| {
                hit = true;
                true
            });
        }
        hit
    })
}

/// The boundary in raw Content-Type value `raw` has a quoted pair: software
/// differs on whether the backslash is part of it.
pub(crate) fn boundary_has_quoted_pair(raw: &[u8]) -> bool {
    unfoldings(raw).iter().any(|v| {
        occurrences(v, "boundary", MAX_OCCURRENCES).map_or(true, |o| {
            o.iter().any(|o| {
                let v = skip_cfws(o.val);
                v.first() == Some(&b'"') && quoted(v).1.contains(&b'\\')
            })
        })
    })
}

/// `raw` is a Content-Type value every parser reads alike: "type/subtype"
/// tokens, then "; name=value" parameters whose values are tokens or quoted
/// strings (white space around the separators and empty parameters allowed,
/// and an unquoted "/" in the value of any but the boundary: type=text/html).
fn is_strict(raw: &[u8]) -> bool {
    fn token(v: &[u8]) -> Option<&[u8]> {
        let n = until(v, |b| !is_token(b)).len();
        (n > 0).then(|| &v[n..])
    }
    fn ws(v: &[u8]) -> &[u8] {
        &v[until(v, |b| !is_ws(b)).len()..]
    }
    fn params(v: &[u8]) -> Option<()> {
        let mut v = ws(token(token(ws(v))?.strip_prefix(b"/")?)?);
        while !v.is_empty() {
            v = ws(v.strip_prefix(b";")?);
            if v.is_empty() || v[0] == b';' {
                continue;
            }
            let after = token(v)?;
            let boundary = v[..v.len() - after.len()].eq_ignore_ascii_case(b"boundary");
            v = ws(ws(after).strip_prefix(b"=")?);
            v = if v.first() == Some(&b'"') {
                let (_, raw, rest) = quoted(v);
                if raw.len() + 2 > v.len() || raw.iter().any(|&b| b < b' ' && !is_ws(b)) {
                    return None;
                }
                rest
            } else {
                let mut v = token(v)?;
                while let (false, Some(rest)) = (boundary, v.strip_prefix(b"/")) {
                    v = token(rest)?;
                }
                v
            };
            v = ws(v);
        }
        Some(())
    }
    params(raw).is_some()
}

/// The names (raw: not yet decoded or sanitized) a raw Content-Type or
/// Content-Disposition value may give the entity, see [`name_readings`].
#[derive(Clone, Debug, Default)]
pub(crate) struct NameReadings {
    /// Every reading of a "name" or "filename" parameter. The start of an
    /// unquoted value before a special character is only listed when it has
    /// an extension. Of a value cut into RFC 2231 sections (`name*0=`,
    /// `name*1*=`, also `name*00=` or `name*x=`): the sections joined.
    pub(crate) names: Vec<String>,
    /// Every reading of each such section by itself, which is no name (most
    /// mailers cut a long one anywhere) but what software that does not know
    /// RFC 2231 may show: only good for finding a blocked extension.
    pub(crate) parts: Vec<String>,
}

/// The start of `v` (at `pos` in the field) up to the end of the parameter
/// value there: the ";" after it, or the end of `v` for a quoted string without
/// an end (`open` is set to where it starts and ends). One that starts inside
/// such a string has no end either, and whoever gets to it ended the one before
/// at a ";": it is ended there as well, so that all of them together are not
/// much longer than the field.
fn own_value<'a>(v: &'a [u8], pos: usize, open: &mut (usize, usize)) -> &'a [u8] {
    let s = skip_cfws(v);
    let mut at = v.len() - s.len();
    let q = pos + at;
    if s.first() == Some(&b'"') && (q <= open.0 || q >= open.1) {
        let mut i = 1;
        while i < s.len() && s[i] != b'"' {
            i += 1 + usize::from(s[i] == b'\\');
        }
        if i >= s.len() {
            *open = (q, pos + v.len());
            return v;
        }
        at += i + 1;
    }
    &v[..at + until(&v[at..], |b| b == b';').len()]
}

/// The [`NameReadings`] of a raw field value. None: too many places to read, or
/// too much for what is left of `limits`.
pub(crate) fn name_readings(raw: &[u8], limits: &Limits) -> Option<NameReadings> {
    let (mut all, mut cut) = (Vec::new(), Vec::new());
    let mut size = 0;
    let mut charge = |read: &[Vec<u8>]| {
        read.iter().all(|v| {
            size += v.len();
            size <= MAX_NAME_READINGS && limits.reading(v.len())
        })
    };
    for v in unfoldings(raw) {
        let (mut name, mut filename) = (Vec::new(), Vec::new());
        let mut open = (0, 0); // a quoted string without an end: what is in it
        for mut o in occurrences(&v, "name", MAX_NAME_OCCURRENCES)? {
            // Not the end of another parameter's name ("x-name").
            let file = o.at >= 4 && v[o.at - 4..o.at].eq_ignore_ascii_case(b"file");
            let start = if file { o.at - 4 } else { o.at };
            if start > 0 && is_token(v[start - 1]) {
                continue;
            }
            let pos = v.len() - o.val.len();
            o.val = own_value(&o.val[..o.val.len().min(MAX_NAME_READ)], pos, &mut open);
            let read = value_readings(o.val, o.ext);
            if !charge(&read) {
                return None;
            }
            if o.sect.is_empty() {
                all.extend(read);
            } else {
                cut.extend_from_slice(&read);
                let s = Section::new(&o, read);
                if file {
                    filename.push(s);
                } else {
                    name.push(s);
                }
            }
        }
        for s in [name, filename].into_iter().filter(|s| !s.is_empty()) {
            let (joined, again) = join_sections(s);
            if !charge(&joined) {
                return None;
            }
            all.extend(joined);
            all.extend(again);
        }
    }
    let distinct = |v: Vec<Vec<u8>>| {
        let mut out: Vec<String> = v
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .filter(|v| !v.trim().is_empty())
            .collect();
        out.sort();
        out.dedup();
        out
    };
    let all = distinct(all);
    // Not the starts of another reading (sorted, that follows it).
    let mut names = Vec::with_capacity(all.len());
    let mut rest = all.into_iter().peekable();
    while let Some(v) = rest.next() {
        if v.contains('.') || !rest.peek().is_some_and(|o| o.starts_with(&v)) {
            names.push(v);
        }
    }
    let parts = distinct(cut);
    Some(NameReadings { names, parts })
}

/// One RFC 2231 section of a parameter.
struct Section {
    /// None: not a number.
    n: Option<u32>,
    star: bool,
    val: Vec<u8>,
    /// Every reading of it ([`value_readings`]).
    read: Vec<Vec<u8>>,
}

impl Section {
    fn new(o: &Occurrence, read: Vec<Vec<u8>>) -> Self {
        let (num, star) = match o.sect.strip_suffix(b"*") {
            Some(n) => (n, true),
            None => (&o.sect[..], false),
        };
        let digits = num.iter().all(u8::is_ascii_digit);
        let n = std::str::from_utf8(num).ok().filter(|_| digits);
        let n = n.and_then(|n| n.parse().ok());
        let v = skip_cfws(o.val);
        let val = if v.first() == Some(&b'"') {
            quoted(v).0
        } else {
            trim(until(v, |b| b == b';')).to_vec()
        };
        Section { n, star, val, read }
    }
}

/// Reads the RFC 2231 sections of one parameter, in the order of the field:
/// joined, in that order, in the order of their numbers and up to the first
/// number missing. Each by itself is a reading of the whole value too (the
/// second list) when a number is repeated or nothing is left joined.
fn join_sections(mut secs: Vec<Section>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut joined = Vec::new();
    let repeated = (secs.iter().enumerate())
        .any(|(i, s)| s.n.is_some() && secs[..i].iter().any(|o| o.n == s.n));
    let join = |secs: &[Section]| {
        let mut out = Vec::new();
        for (i, s) in secs.iter().enumerate() {
            let mut v = &s.val[..];
            if !s.star {
                out.extend_from_slice(v);
                continue;
            }
            if i == 0 {
                // charset'language'value
                v = v.splitn(3, |&b| b == b'\'').nth(2).unwrap_or(v);
            }
            out.extend(percent_decode(v));
        }
        out
    };
    let first = join(&secs);
    let blank = trim(&first).is_empty();
    joined.push(first);
    secs.sort_by_key(|s| s.n.unwrap_or(u32::MAX));
    joined.push(join(&secs));
    let gap = (0..).zip(&secs).position(|(i, s)| s.n != Some(i));
    joined.extend(gap.map(|i| join(&secs[..i])));
    let again = if repeated || blank {
        secs.into_iter().flat_map(|s| s.read).collect()
    } else {
        Vec::new()
    };
    (joined, again)
}

/// Text outside the parts of a multipart (a preamble or an epilogue) with a
/// Content-Type or Content-Disposition field on a line: a part to software
/// that finds other delimiters, or (Email::MIME) that takes a preamble with
/// header fields for one. No mailer writes one there.
pub(crate) fn frame_has_part(b: &[u8]) -> bool {
    b.split(|&c| c == b'\r' || c == b'\n').any(|l| {
        ["content-type", "content-disposition"].iter().any(|n| {
            l.len() >= n.len()
                && l[..n.len()].eq_ignore_ascii_case(n.as_bytes())
                && matches!(trim(&l[n.len()..]).first(), None | Some(b':'))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same table as in the Go `TestDelimiterReadings`.
    #[test]
    fn delimiter_readings() {
        let l = |n| "L".repeat(n);
        for (raw, ours, needles, ambiguous) in [
            ("m/x; boundary=ab", "ab", vec!["ab"], false),
            ("m/x; boundary=\"a b:c\" ;", "a b:c", vec!["a b:c"], false),
            ("m/x;\r\n\tBoundary = \"ab\"", "ab", vec!["ab"], false),
            ("m/x; boundary=a b", "a b", vec!["a"], true),
            ("m/x; boundary=----=_P", "----=_P", vec!["----"], true),
            ("m/x; boundary=<ab>", "<ab>", vec![""], true),
            ("m/x; boundary=(c)\"ab\"", "(c)ab", vec![""], true),
            ("m/x; boundary=\"ab\"c", "abc", vec!["ab"], true),
            ("m/x; boundary='ab'", "'ab'", vec!["'ab'", "ab"], true),
            ("m/x; boundary=\"ab \"", "ab ", vec!["ab"], true),
            ("m/x; boundary=\"a\r\n b\"", "a b", vec!["a b", "ab"], true),
            (
                "m/x; boundary*0=ab; boundary*1=cd",
                "abcd",
                vec!["ab", "cd"],
                true,
            ),
            (
                "m/x; boundary*=us-ascii''%41b",
                "Ab",
                vec!["%41b", "Ab", "us-ascii''%41b", "us-ascii''Ab"],
                true,
            ),
            (
                "m/x; q=\"; boundary=cd\"; boundary=ab",
                "ab",
                vec!["ab", "cd"],
                true,
            ),
            ("m/x (c); boundary=ab", "ab", vec!["ab"], true),
            ("m/x y; boundary=ab", "ab", vec!["ab"], true),
            ("m/x; type=text/html; boundary=ab", "ab", vec!["ab"], false),
            ("m/x; type=a@b; boundary=ab", "ab", vec!["ab"], true),
            ("m/x; boundary=a/b", "a/b", vec!["a"], true),
        ] {
            let d = delimiters(raw.as_bytes(), ours);
            let got: Vec<&str> = d
                .needles
                .iter()
                .map(|n| std::str::from_utf8(&n[2..]).unwrap())
                .collect();
            assert_eq!((got, d.ambiguous), (needles, ambiguous), "{raw}");
        }
        for (n, ambiguous) in [(70, false), (71, true), (81, true)] {
            let d = delimiters(format!("m/x; boundary=\"{}\"", l(n)).as_bytes(), &l(n));
            assert_eq!(d.needles, vec![format!("--{}", l(70)).into_bytes()]);
            assert_eq!(d.ambiguous, ambiguous, "{n}");
        }
        let many = format!("m/x{}", "; boundary=ab".repeat(40));
        assert_eq!(
            delimiters(many.as_bytes(), "ab").needles,
            vec![b"--".to_vec()]
        );
    }

    /// More needles than [`MAX_NEEDLES`]: any line starting with "--".
    #[test]
    fn needles_are_bounded() {
        for (n, all) in [(5, false), (15, true)] {
            let more: String = (0..n)
                .map(|i| format!("; x{i}-boundary*=\"u''%4{i:x}\""))
                .collect();
            let d = delimiters(format!("m/x; boundary=ab{more}").as_bytes(), "ab");
            assert!(d.ambiguous && d.needles.len() <= MAX_NEEDLES);
            assert_eq!(d.needles == [b"--"], all, "{:?}", d.needles);
        }
    }

    #[test]
    fn needle_set() {
        let v = |n: &[&str]| -> Vec<Vec<u8>> { n.iter().map(|n| n.as_bytes().to_vec()).collect() };
        let find = |s: &mut NeedleSet, l: &str, keep: bool| {
            let mut out = Vec::new();
            s.matches(l.as_bytes(), |d, n| {
                out.push((d, n));
                keep
            });
            out
        };
        let mut s = NeedleSet::default();
        assert!(find(&mut s, "--A", true).is_empty());
        s.open(&v(&["--A", "--B"]));
        s.open(&v(&["--A", "--AB"]));
        assert_eq!(find(&mut s, "--ABC", true), [(0, 3), (1, 3), (1, 4)]);
        assert_eq!(find(&mut s, "--", true), []);
        s.close();
        assert_eq!(find(&mut s, "--ABC", true), [(0, 3)]);
        s.open(&v(&["--"]));
        assert_eq!(find(&mut s, "--B", false), [(1, 2), (0, 3)]);
        assert_eq!(find(&mut s, "--B", false), []);
        s.close();
        assert_eq!(find(&mut s, "--A", true), [(0, 3)]);
    }

    /// Fields made to be read over and over fail closed instead.
    #[test]
    fn hostile_fields_are_bounded() {
        for s in ["name(", "name*", "name(name)", "name=", "name\"", "name\\("] {
            let t = std::time::Instant::now();
            let l = Limits::new(0);
            assert!(
                name_readings(s.repeat(200_000).as_bytes(), &l).is_none(),
                "{s}"
            );
            assert!(t.elapsed().as_secs() < 5, "{s}: {:?}", t.elapsed());
        }
    }

    #[test]
    fn comments() {
        for (v, want) in [
            ("(c) a(b(c)\\))d", " ad"),
            ("\"(c)\"(d)", "\"(c)\""),
            ("a(b", "a(b"),
        ] {
            assert_eq!(strip_comments(v), want);
        }
    }
}
