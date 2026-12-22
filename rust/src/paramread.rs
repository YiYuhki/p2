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

/// Most characters of a boundary software is known to compare at least (RFC
/// 2046 allows 70; Dovecot keeps 80): longer ones are compared by this prefix.
pub(crate) const MAX_BOUNDARY_LEN: usize = 70;

/// Most places in a field that are read as the parameter; a field with more
/// is not read at all (see the callers: it fails closed).
const MAX_OCCURRENCES: usize = 16;

/// Most bytes looked at between names and their "=" in one field (a comment
/// without an end is looked at to the end of the field), so that a hostile
/// field is read in linear time. A field with more fails closed as well.
const MAX_BETWEEN: usize = 64 << 10;

/// Most bytes read of a boundary value (only its start matters).
const MAX_BOUNDARY_READ: usize = 1024;

/// Most bytes read of a name value.
const MAX_NAME_READ: usize = 8 * 1024;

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

/// What follows the "=" wherever `name` (lowercase) is followed by one, with
/// only an RFC 2231 section, white space, comments, quotes, backslashes or
/// control characters between them; and whether there was a section. None:
/// too many.
fn occurrences<'a>(v: &'a [u8], name: &str) -> Option<Vec<(&'a [u8], bool)>> {
    let n = name.len();
    let mut out = Vec::new();
    let (mut i, mut between) = (0, 0);
    while i + n < v.len() {
        if !v[i..i + n].eq_ignore_ascii_case(name.as_bytes()) {
            i += 1;
            continue;
        }
        i += n;
        let (mut rest, mut ext) = (&v[i..], false);
        loop {
            rest = skip_cfws(rest);
            match rest.first() {
                Some(b'*') => ext = true,
                Some(b'"' | b'\\') => {}
                Some(&b) if b < b' ' || (ext && is_token(b)) => {}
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
            if out.len() == MAX_OCCURRENCES {
                return None;
            }
            out.push((&rest[1..], ext));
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

/// Adds the readings of the parameter value at the start of `v`.
fn value_readings(v: &[u8], ext: bool, out: &mut Vec<Vec<u8>>) {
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
    for v in vals {
        for t in [&v[..], trim(&v)] {
            out.push(t.to_vec());
            if let [b'<', inner @ .., b'>'] | [b'\'', inner @ .., b'\''] = t {
                out.push(inner.to_vec());
            }
            if t.contains(&b'\\') {
                let bare = t.iter().filter(|&&b| b != b'\\' && b != b'"');
                out.push(bare.copied().collect());
            }
            if t.windows(2).any(|w| w == b"=?") {
                let t = String::from_utf8_lossy(t);
                out.push(crate::mimeproc::decode_header(&t).into_bytes());
            }
            if ext {
                // charset'language'value, percent-encoded.
                let mut it = t.splitn(3, |&b| b == b'\'');
                let bare = match (it.next(), it.next(), it.next()) {
                    (Some(_), Some(_), Some(v)) => v,
                    _ => t,
                };
                for t in [t, bare] {
                    out.push(t.to_vec());
                    out.push(percent_decode(t));
                }
            }
        }
    }
}

fn percent_decode(v: &[u8]) -> Vec<u8> {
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
        for (val, ext) in occurrences(&v, name)? {
            value_readings(&val[..val.len().min(max)], ext, &mut out);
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
    Delimiters { needles, ambiguous }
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
    !all.is_empty()
        && body.split(|&c| c == b'\r' || c == b'\n').any(|l| {
            l.strip_prefix(b"--")
                .is_some_and(|l| all.iter().any(|v| l.starts_with(v)))
        })
}

/// The boundary in raw Content-Type value `raw` has a quoted pair: software
/// differs on whether the backslash is part of it.
pub(crate) fn boundary_has_quoted_pair(raw: &[u8]) -> bool {
    unfoldings(raw).iter().any(|v| {
        occurrences(v, "boundary").map_or(true, |o| {
            o.iter().any(|(v, _)| {
                let v = skip_cfws(v);
                v.first() == Some(&b'"') && quoted(v).1.contains(&b'\\')
            })
        })
    })
}

/// `raw` is a Content-Type value every parser reads alike: "type/subtype"
/// tokens, then "; name=value" parameters whose values are tokens or quoted
/// strings (white space around the separators and empty parameters allowed).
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
            v = ws(ws(token(v)?).strip_prefix(b"=")?);
            v = if v.first() == Some(&b'"') {
                let (_, raw, rest) = quoted(v);
                if raw.len() + 2 > v.len() || raw.iter().any(|&b| b < b' ' && !is_ws(b)) {
                    return None;
                }
                rest
            } else {
                token(v)?
            };
            v = ws(v);
        }
        Some(())
    }
    params(raw).is_some()
}

/// The names (raw: not yet decoded or sanitized) a raw Content-Type or
/// Content-Disposition value may give the entity: every reading of a "name"
/// or "filename" parameter, in any RFC 2231 form. The start of an unquoted
/// value before a special character is only listed when it has an extension.
/// None: too many places to read.
pub(crate) fn name_readings(raw: &[u8]) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for v in readings(raw, "name", MAX_NAME_READ)? {
        let v = String::from_utf8_lossy(&v).into_owned();
        if !v.trim().is_empty() && !out.contains(&v) {
            out.push(v);
        }
    }
    // Starts of another reading.
    let all = out.clone();
    out.retain(|v| v.contains('.') || !all.iter().any(|o| o.len() > v.len() && o.starts_with(v)));
    Some(out)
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

    /// Fields made to be read over and over fail closed instead.
    #[test]
    fn hostile_fields_are_bounded() {
        for s in ["name(", "name*", "name(name)", "name=", "name\"", "name\\("] {
            let t = std::time::Instant::now();
            assert!(name_readings(s.repeat(200_000).as_bytes()).is_none(), "{s}");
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
