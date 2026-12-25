//! Reads tar archives (V7, ustar, PAX, GNU, star; sparse files) that are in
//! memory, after Go's archive/tar (BSD licence, The Go Authors).

use std::collections::HashMap;
use std::io::{self, Read};

const BLOCK: usize = 512;
/// The longest extended header or name read.
const MAX_SPECIAL: i64 = 1 << 20;

/// The archive is damaged.
#[derive(Debug, PartialEq)]
pub(super) struct Damaged;

/// The bytes of the map of a sparse file.
const MAX_MAP: usize = 1 << 20;

type Res<T> = Result<T, Damaged>;

/// A file of the archive.
pub(super) struct TarFile<'a> {
    pub name: String,
    pub size: u64,
    pub data: TarData<'a>,
}

pub(super) enum TarData<'a> {
    /// The data as it is in the archive.
    Plain(&'a [u8]),
    /// Holes are to be filled in, or the end is missing.
    Read(Sparse<'a>),
}

/// The data of a sparse file: `map` says where the pieces of `data` go.
pub(super) struct Sparse<'a> {
    data: &'a [u8],
    map: std::vec::IntoIter<(u64, u64)>,
    cur: (u64, u64),
    at: u64,
    size: u64,
}

impl Read for Sparse<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at == self.cur.0 + self.cur.1 && self.at < self.size {
            match self.map.next() {
                Some(e) => self.cur = e,
                None => self.cur = (self.size, 0),
            }
            if self.at < self.cur.0 {
                break;
            }
        }
        if self.at >= self.size || out.is_empty() {
            return Ok(0);
        }
        let (at, len) = self.cur;
        if self.at < at {
            let n = (at - self.at).min(out.len() as u64) as usize;
            out[..n].fill(0);
            self.at += n as u64;
            return Ok(n);
        }
        let n = (at + len - self.at)
            .min(out.len() as u64)
            .min(self.data.len() as u64) as usize;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        out[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        self.at += n as u64;
        Ok(n)
    }
}

pub(super) struct Tar<'a> {
    b: &'a [u8],
    /// Bytes to the end of the current file, and of its padding.
    skip: (u64, u64),
}

/// A field up to its NUL.
fn string(f: &[u8]) -> String {
    let n = f.iter().position(|&c| c == 0).unwrap_or(f.len());
    String::from_utf8_lossy(&f[..n]).into_owned()
}

fn octal(f: &[u8]) -> Res<i64> {
    let blank = |c: &u8| *c == b' ' || *c == 0;
    let Some(a) = f.iter().position(|c| !blank(c)) else {
        return Ok(0);
    };
    let b = f.iter().rposition(|c| !blank(c)).map_or(a, |i| i + 1);
    let digits = string(&f[a..b]);
    if !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Damaged);
    }
    u64::from_str_radix(&digits, 8)
        .map(|n| n as i64)
        .map_err(|_| Damaged)
}

/// An octal or binary number.
fn number(f: &[u8]) -> Res<i64> {
    if f[0] & 0x80 == 0 {
        return octal(f);
    }
    let inv = if f[0] & 0x40 != 0 { 0xff } else { 0 };
    let mut x = 0u64;
    for (i, &c) in f.iter().enumerate() {
        let c = (c ^ inv) & if i == 0 { 0x7f } else { 0xff };
        if x >> 56 != 0 {
            return Err(Damaged);
        }
        x = x << 8 | u64::from(c);
    }
    if x >> 63 != 0 {
        return Err(Damaged);
    }
    Ok(if inv == 0 { x as i64 } else { !(x as i64) })
}

fn decimal(s: &str) -> Res<i64> {
    s.parse().map_err(|_| Damaged)
}

#[derive(PartialEq, Clone, Copy)]
enum Format {
    V7,
    Ustar,
    Star,
    Gnu,
}

fn format_of(h: &[u8]) -> Res<Format> {
    let want = octal(&h[148..156])?;
    let at = |i: usize| if (148..156).contains(&i) { b' ' } else { h[i] };
    let unsigned: i64 = (0..BLOCK).map(|i| i64::from(at(i))).sum();
    let signed: i64 = (0..BLOCK).map(|i| i64::from(at(i) as i8)).sum();
    if want != unsigned && want != signed {
        return Err(Damaged);
    }
    Ok(match (&h[257..263], &h[263..265]) {
        (b"ustar\0", _) if &h[508..512] == b"tar\0" => Format::Star,
        (b"ustar\0", _) => Format::Ustar,
        (b"ustar ", b" \0") => Format::Gnu,
        _ => Format::V7,
    })
}

type Records = HashMap<String, String>;

fn pax_records(b: &[u8]) -> Res<Records> {
    let mut out = Records::new();
    let mut map: Vec<String> = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        let sp = rest.iter().position(|&c| c == b' ').ok_or(Damaged)?;
        let n = std::str::from_utf8(&rest[..sp]).map_err(|_| Damaged)?;
        let n = usize::try_from(decimal(n)?).map_err(|_| Damaged)?;
        if n < 5 || n > rest.len() || n <= sp + 1 || rest[n - 1] != b'\n' {
            return Err(Damaged);
        }
        let rec = &rest[sp + 1..n - 1];
        rest = &rest[n..];
        let eq = rec.iter().position(|&c| c == b'=').ok_or(Damaged)?;
        let (k, v) = (&rec[..eq], &rec[eq + 1..]);
        let named = matches!(k, b"path" | b"linkpath" | b"uname" | b"gname");
        if k.is_empty() || if named { v } else { k }.contains(&0) {
            return Err(Damaged);
        }
        let k = String::from_utf8_lossy(k).into_owned();
        let v = String::from_utf8_lossy(v).into_owned();
        // Version 0.0 of sparse files repeats these two.
        match k.as_str() {
            "GNU.sparse.offset" | "GNU.sparse.numbytes" => {
                if map.len().is_multiple_of(2) != (k == "GNU.sparse.offset") || v.contains(',') {
                    return Err(Damaged);
                }
                map.push(v);
            }
            _ => {
                out.insert(k, v);
            }
        }
    }
    if !map.is_empty() {
        out.insert("GNU.sparse.map".into(), map.join(","));
    }
    Ok(out)
}

impl<'a> Tar<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Tar { b, skip: (0, 0) }
    }

    /// What follows the end of the archive.
    pub fn rest(&self) -> &'a [u8] {
        self.b
    }

    fn block(&mut self) -> Res<Option<&'a [u8]>> {
        if self.b.is_empty() {
            return Ok(None);
        }
        if self.b.len() < BLOCK {
            return Err(Damaged);
        }
        let (h, rest) = self.b.split_at(BLOCK);
        self.b = rest;
        Ok(Some(h))
    }

    /// The data of the current file from here on (all there is of it).
    fn body(&self) -> &'a [u8] {
        &self.b[..self.b.len().min(self.skip.0 as usize)]
    }

    fn special(&mut self) -> Res<&'a [u8]> {
        let b = self.body();
        if (b.len() as u64) < self.skip.0 || self.skip.0 > MAX_SPECIAL as u64 {
            return Err(Damaged);
        }
        Ok(b)
    }

    /// The next file with data.
    pub fn next(&mut self) -> Res<Option<TarFile<'a>>> {
        let mut pax = Records::new();
        let mut long_name = String::new();
        loop {
            if self.skip.0 > self.b.len() as u64 {
                return Err(Damaged);
            }
            self.b = &self.b[self.skip.0 as usize..];
            self.b = &self.b[self.b.len().min(self.skip.1 as usize)..];
            self.skip = (0, 0);

            let Some(h) = self.block()? else {
                return Ok(None);
            };
            if h.iter().all(|&c| c == 0) {
                return match self.block()? {
                    Some(h) if h.iter().any(|&c| c != 0) => Err(Damaged),
                    _ => Ok(None),
                };
            }
            let format = format_of(h)?;
            let mut kind = h[156];
            let mut name = string(&h[..100]);
            let mut size = number(&h[124..136])?;
            for f in [&h[100..108], &h[108..116], &h[116..124], &h[136..148]] {
                number(f)?;
            }
            if format != Format::V7 {
                number(&h[329..337])?;
                number(&h[337..345])?;
                let prefix = match format {
                    Format::Ustar => string(&h[345..500]),
                    Format::Star => {
                        number(&h[476..488])?;
                        number(&h[488..500])?;
                        string(&h[345..476])
                    }
                    // Old versions of Go wrote a prefix here.
                    _ if [&h[345..357], &h[357..369]]
                        .iter()
                        .any(|f| f[0] != 0 && number(f).is_err()) =>
                    {
                        Some(string(&h[345..500]))
                            .filter(|s| s.is_ascii())
                            .unwrap_or_default()
                    }
                    _ => String::new(),
                };
                if !prefix.is_empty() {
                    name = format!("{prefix}/{name}");
                }
            }
            self.data(kind, size)?;
            match kind {
                b'x' => {
                    pax = pax_records(self.special()?)?;
                    continue;
                }
                b'g' => {
                    pax_records(self.special()?)?;
                    pax.clear();
                    long_name.clear();
                    continue;
                }
                b'L' => {
                    long_name = string(self.special()?);
                    continue;
                }
                b'K' => {
                    self.special()?;
                    continue;
                }
                _ => {}
            }
            for (k, v) in pax.iter().filter(|(_, v)| !v.is_empty()) {
                match k.as_str() {
                    "path" => name.clone_from(v),
                    "size" => size = decimal(v)?,
                    "uid" | "gid" => {
                        decimal(v)?;
                    }
                    "atime" | "mtime" | "ctime" => {
                        let (s, ns) = v.split_once('.').unwrap_or((v, ""));
                        decimal(s)?;
                        if !ns.bytes().all(|c| c.is_ascii_digit()) {
                            return Err(Damaged);
                        }
                    }
                    _ => {}
                }
            }
            if !long_name.is_empty() {
                name = std::mem::take(&mut long_name);
            }
            if kind == 0 {
                kind = if name.ends_with('/') { b'5' } else { b'0' };
            }
            self.data(kind, size)?;
            let map = if kind == b'S' {
                Some(self.old_sparse(h, format, &mut size)?)
            } else {
                self.pax_sparse(&pax, &mut name, &mut size)?
            };
            if let Some(map) = &map {
                if header_only(kind) || !valid_map(map, size) {
                    return Err(Damaged);
                }
            }
            let marked = pax.keys().any(|k| k.starts_with("GNU.sparse."));
            pax.clear();
            // Kinds nobody knows are unpacked like files. (Links and devices have no
            // data; the others are headers, labels and lists of names.)
            let other =
                header_only(kind) || matches!(kind, b'A' | b'D' | b'E' | b'I' | b'N' | b'V' | b'X');
            if other || size == 0 {
                continue;
            }
            let data = self.body();
            let size = size as u64;
            let whole = map.is_none() && !marked && size <= data.len() as u64;
            return Ok(Some(TarFile {
                name,
                size,
                data: if whole {
                    TarData::Plain(data)
                } else {
                    let map = map.unwrap_or_else(|| vec![(0, size as i64)]);
                    let map: Vec<_> = (map.iter()).map(|&(a, n)| (a as u64, n as u64)).collect();
                    TarData::Read(Sparse {
                        data,
                        map: map.into_iter(),
                        cur: (0, 0),
                        at: 0,
                        size,
                    })
                },
            }));
        }
    }

    /// Notes where the data of the file ends.
    fn data(&mut self, kind: u8, size: i64) -> Res<()> {
        let n = if header_only(kind) { 0 } else { size };
        let n = u64::try_from(n).map_err(|_| Damaged)?;
        self.skip = (n, n.wrapping_neg() % BLOCK as u64);
        Ok(())
    }

    /// The map of a sparse file in the old GNU format, in its header and the
    /// blocks after it.
    fn old_sparse(&mut self, h: &[u8], format: Format, size: &mut i64) -> Res<Vec<(i64, i64)>> {
        if format != Format::Gnu {
            return Err(Damaged);
        }
        *size = number(&h[483..495])?;
        let mut map = Vec::new();
        let (mut entries, mut more) = (&h[386..482], h[482] > 0);
        for _ in 0..MAX_MAP / BLOCK {
            for e in entries.chunks_exact(24) {
                if e[0] == 0 {
                    break;
                }
                map.push((number(&e[..12])?, number(&e[12..])?));
            }
            if !more {
                return Ok(map);
            }
            let b = self.block()?.ok_or(Damaged)?;
            (entries, more) = (&b[..504], b[504] > 0);
        }
        Err(Damaged)
    }

    /// The map of a sparse file in a PAX format, if it is one.
    fn pax_sparse(
        &mut self,
        pax: &Records,
        name: &mut String,
        size: &mut i64,
    ) -> Res<Option<Vec<(i64, i64)>>> {
        let get = |k: &str| pax.get(k).map_or("", String::as_str);
        let (major, minor) = (get("GNU.sparse.major"), get("GNU.sparse.minor"));
        let in_data = match (major, minor) {
            ("0", "0" | "1") => false,
            ("1", "0") => true,
            ("", "") if !get("GNU.sparse.map").is_empty() => false,
            _ => return Ok(None),
        };
        if !get("GNU.sparse.name").is_empty() {
            *name = get("GNU.sparse.name").into();
        }
        let real = Some(get("GNU.sparse.size")).filter(|s| !s.is_empty());
        let real = real.unwrap_or(get("GNU.sparse.realsize"));
        if !real.is_empty() {
            *size = decimal(real)?;
        }
        let pairs = |v: Vec<&str>| {
            v.chunks_exact(2)
                .map(|p| Ok((decimal(p[0])?, decimal(p[1])?)))
                .collect::<Res<Vec<_>>>()
        };
        if !in_data {
            let n = decimal(get("GNU.sparse.numblocks"))?;
            let v: Vec<&str> = match get("GNU.sparse.map") {
                "" => vec![],
                m => m.split(',').collect(),
            };
            if n < 0 || i64::try_from(v.len()).ok() != n.checked_mul(2) {
                return Err(Damaged);
            }
            return pairs(v).map(Some);
        }
        // Lines of numbers in front of the data, padded to a block.
        let b = self.body();
        let mut lines = b.split_inclusive(|&c| c == b'\n');
        let mut used = 0;
        let mut line = || {
            let l = lines.next().and_then(|l| l.strip_suffix(b"\n"));
            let l = l.ok_or(Damaged)?;
            used += l.len() + 1;
            std::str::from_utf8(l).map_err(|_| Damaged)
        };
        let n = decimal(line()?)?;
        if n < 0 {
            return Err(Damaged);
        }
        let mut v = Vec::new();
        for _ in 0..n.checked_mul(2).ok_or(Damaged)? {
            v.push(line()?);
            if v.len() > MAX_MAP {
                return Err(Damaged);
            }
        }
        let map = pairs(v)?;
        let used = used.next_multiple_of(BLOCK);
        if used > b.len().min(MAX_MAP) {
            return Err(Damaged);
        }
        self.b = &self.b[used..];
        self.skip.0 -= used as u64;
        Ok(Some(map))
    }
}

fn header_only(kind: u8) -> bool {
    matches!(kind, b'1'..=b'6')
}

fn valid_map(map: &[(i64, i64)], size: i64) -> bool {
    let mut end = 0;
    size >= 0
        && map.iter().all(|&(at, len)| {
            let ok = at >= end && len >= 0 && at.checked_add(len).is_some_and(|e| e <= size);
            end = at.saturating_add(len);
            ok
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, size: usize, kind: u8, edit: impl Fn(&mut [u8])) -> Vec<u8> {
        let mut h = vec![0; BLOCK];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        h[156] = kind;
        h[257..265].copy_from_slice(b"ustar\x0000");
        edit(&mut h);
        h[148..156].fill(b' ');
        let sum: u32 = h.iter().map(|&c| u32::from(c)).sum();
        h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        h
    }

    fn file(name: &str, data: &[u8], kind: u8) -> Vec<u8> {
        let mut b = header(name, data.len(), kind, |_| {});
        b.extend(data);
        b.resize(b.len().next_multiple_of(BLOCK), 0);
        b
    }

    fn list(b: &[u8]) -> (Vec<(String, Vec<u8>, bool)>, bool) {
        let mut t = Tar::new(b);
        let mut out = Vec::new();
        loop {
            match t.next() {
                Ok(Some(f)) => {
                    let (mut data, mut ok) = (Vec::new(), true);
                    match f.data {
                        TarData::Plain(d) => data.extend(d),
                        TarData::Read(mut r) => ok = r.read_to_end(&mut data).is_ok(),
                    }
                    out.push((f.name, data, ok));
                }
                Ok(None) => return (out, true),
                Err(Damaged) => return (out, false),
            }
        }
    }

    #[test]
    fn names_links_and_ends() {
        let long = "n".repeat(300);
        let mut b = file("a.txt", b"one", b'0');
        b.extend(file("dir/", b"", b'5'));
        b.extend(file("link", b"", b'2'));
        b.extend(file(
            "x",
            format!("{} path={long}\n", 306 + 4).as_bytes(),
            b'x',
        ));
        b.extend(file("b", b"two", 0));
        b.extend(file("x", format!("{long}g\0").as_bytes(), b'L'));
        b.extend(file("c", b"three", b'0'));
        let want = vec![
            ("a.txt".to_string(), b"one".to_vec(), true),
            (long.clone(), b"two".to_vec(), true),
            (long + "g", b"three".to_vec(), true),
        ];
        // The end may be missing.
        assert_eq!(list(&b), (want.clone(), true));
        b.extend([0; 1024]);
        assert_eq!(list(&b), (want, true));
        // A file longer than the archive: what there is of it, and an error.
        let cut = [file("a", &[b'x'; 700], b'0'), vec![]].concat();
        let (files, ok) = list(&cut[..BLOCK + 600]);
        assert!(!ok && files == [("a".to_string(), vec![b'x'; 600], false)]);
        assert!(!list(&[b'x'; 2048]).1);
    }

    #[test]
    fn sparse_files() {
        let mut want = vec![0; 5000];
        want[1000..1003].copy_from_slice(b"abc");
        want[4000..4002].copy_from_slice(b"de");
        let rec = |k: &str, v: &str| {
            let n = k.len() + v.len() + 3;
            let len = n + (n + 2).to_string().len();
            format!("{len} {k}={v}\n")
        };
        let pax = |recs: &[(&str, &str)], data: &[u8]| {
            let recs: String = recs
                .iter()
                .map(|(k, v)| rec(&format!("GNU.sparse.{k}"), v))
                .collect();
            [file("x", recs.as_bytes(), b'x'), file("s", data, b'0')].concat()
        };
        let mut data = b"2\n1000\n3\n4000\n2\n".to_vec();
        data.resize(BLOCK, 0);
        data.extend(b"abcde");
        for b in [
            pax(
                &[
                    ("major", "1"),
                    ("minor", "0"),
                    ("name", "s"),
                    ("realsize", "5000"),
                ],
                &data,
            ),
            pax(
                &[
                    ("size", "5000"),
                    ("numblocks", "2"),
                    ("map", "1000,3,4000,2"),
                ],
                b"abcde",
            ),
            pax(
                &[
                    ("size", "5000"),
                    ("numblocks", "2"),
                    ("offset", "1000"),
                    ("numbytes", "3"),
                    ("offset", "4000"),
                    ("numbytes", "2"),
                ],
                b"abcde",
            ),
        ] {
            assert_eq!(
                list(&b),
                (vec![("s".to_string(), want.clone(), true)], true)
            );
        }
        let mut old = header("s", 5, b'S', |h| {
            h[257..265].copy_from_slice(b"ustar  \0");
            for (i, n) in [1000, 3, 4000, 2].iter().enumerate() {
                h[386 + 12 * i..397 + 12 * i].copy_from_slice(format!("{n:011o}").as_bytes());
            }
            h[483..494].copy_from_slice(format!("{:011o}", 5000).as_bytes());
        });
        old.extend(b"abcde");
        old.resize(2 * BLOCK, 0);
        assert_eq!(list(&old), (vec![("s".to_string(), want, true)], true));
    }
}
