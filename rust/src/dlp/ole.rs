//! Compound files (OLE): HWP 5, legacy Office documents, encrypted OOXML, and
//! what is in their streams. Reading the file follows
//! github.com/richardlehane/mscfb (Apache licence 2.0), which the Go gateway
//! uses, so that damaged files give the same; it runs in a parser child
//! ([`super::child`]). The crates for it are stricter.

use std::collections::HashSet;

/// The start of a compound file.
pub(super) const MAGIC: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const NO_STREAM: u32 = 0xFFFF_FFFF;
/// Smaller streams are in the mini stream, in sectors of 64 bytes.
const MINI_CUTOFF: u64 = 4096;
const MINI: usize = 64;
/// Counts in the header above this are not believed.
const MAX_COUNT: u32 = 64_000;

/// The file is damaged.
#[derive(Debug)]
pub(super) struct Damaged;

type Res<T> = Result<T, Damaged>;

pub(super) struct Ole<'a> {
    b: &'a [u8],
    sector: usize,
    /// The sectors of the FAT.
    fat: Vec<u32>,
    mini_fat: Vec<u32>,
    /// The sectors of the mini stream.
    mini: Vec<u32>,
    entries: Vec<Entry>,
}

struct Entry {
    name: String,
    left: u32,
    right: u32,
    child: u32,
    start: u32,
    size: u64,
}

/// A stream: its name with the names of the directories it is in, and its
/// size.
pub(super) struct Found {
    pub key: String,
    pub size: u64,
    start: u32,
}

/// Directories named in the key of a stream.
const MAX_PATH: usize = 16;

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Follows a chain of sectors; one that comes back is an error.
#[derive(Default)]
struct Chain {
    back: HashSet<u32>,
}

impl Chain {
    fn step(&mut self, from: u32, to: u32) -> Res<u32> {
        if to == from || to < from && !self.back.insert(to) {
            return Err(Damaged);
        }
        Ok(to)
    }
}

impl<'a> Ole<'a> {
    pub fn open(b: &'a [u8]) -> Res<Ole<'a>> {
        let h = b
            .get(..512)
            .filter(|h| h.starts_with(MAGIC))
            .ok_or(Damaged)?;
        let sector = match (h[30], h[31]) {
            (9, 0) => 512,
            (12, 0) => 4096,
            _ => return Err(Damaged),
        };
        let at = |i: usize| le32(&h[i..]);
        let major = u16::from_le_bytes([h[26], h[27]]);
        let (fats, dir, mini_fat, mini_fats) = (at(44), at(48), at(60), at(64));
        let (mut difat, difats) = (at(68), at(72));
        let per = sector as u32 / 4 - 1;
        // (With the overflows of the library.)
        let listed = difats.wrapping_mul(per).wrapping_add(109);
        if difats > 0 && listed > fats.wrapping_add(per)
            || mini_fats > fats.wrapping_mul(sector as u32 / 64)
        {
            return Err(Damaged);
        }
        let mut o = Ole {
            b,
            sector,
            fat: (0..109).map(|i| at(76 + 4 * i)).collect(),
            mini_fat: Vec::new(),
            mini: Vec::new(),
            entries: Vec::new(),
        };
        let mut chain = Chain::default();
        for _ in 0..difats {
            let s = o.sector_at(difat)?;
            let (list, next) = s.split_at(sector - 4);
            o.fat.extend(list.chunks_exact(4).map(le32));
            difat = chain.step(difat, le32(next))?;
        }
        o.read_directory(dir, major)?;
        let start = o.entries.first().ok_or(Damaged)?.start;
        if start != END_OF_CHAIN && mini_fat != END_OF_CHAIN && mini_fats > 0 {
            if mini_fats > MAX_COUNT {
                return Err(Damaged);
            }
            o.mini_fat.push(mini_fat);
            for i in 1..mini_fats as usize {
                let next = o.next(o.mini_fat[i - 1], false)?;
                o.mini_fat.push(next);
            }
            let (mut s, mut chain) = (start, Chain::default());
            while s != END_OF_CHAIN {
                o.mini.push(s);
                s = chain.step(s, o.next(s, false)?)?;
            }
        }
        Ok(o)
    }

    fn bytes(&self, at: u64, len: usize) -> Res<&'a [u8]> {
        let at = usize::try_from(at).map_err(|_| Damaged)?;
        self.b
            .get(at..at.checked_add(len).ok_or(Damaged)?)
            .ok_or(Damaged)
    }

    /// Where a sector is. (The number after the last one is that of the
    /// header.)
    fn offset(&self, n: u32) -> u64 {
        u64::from(n.wrapping_add(1)) * self.sector as u64
    }

    fn sector_at(&self, n: u32) -> Res<&'a [u8]> {
        self.bytes(self.offset(n), self.sector)
    }

    /// The sector that follows `n` in its chain.
    fn next(&self, n: u32, mini: bool) -> Res<u32> {
        let per = self.sector as u32 / 4;
        let table = if mini { &self.mini_fat } else { &self.fat };
        let s = *table.get((n / per) as usize).ok_or(Damaged)?;
        let at = u64::from(s.wrapping_add(1)) * self.sector as u64 + u64::from(n % per * 4);
        self.bytes(at, 4).map(le32)
    }

    fn read_directory(&mut self, mut s: u32, major: u16) -> Res<()> {
        let mut chain = Chain::default();
        while s != END_OF_CHAIN {
            for e in self.sector_at(s)?.chunks_exact(128) {
                let stream = e[66] == 2;
                let size = if major > 3 {
                    let n = u64::from(le32(&e[120..])) | u64::from(le32(&e[124..])) << 32;
                    if n > i64::MAX as u64 {
                        0
                    } else {
                        n
                    }
                } else {
                    le32(&e[120..]).into()
                };
                self.entries.push(Entry {
                    name: entry_name(e),
                    left: le32(&e[68..]),
                    right: le32(&e[72..]),
                    child: le32(&e[76..]),
                    start: le32(&e[116..]),
                    size: if stream { size } else { 0 },
                });
            }
            s = chain.step(s, self.next(s, false)?)?;
        }
        Ok(())
    }

    /// The streams that hold something, in the order of their directory.
    pub fn streams(&self) -> Res<Vec<Found>> {
        /// What is left to do for an entry.
        enum Do {
            Enter,
            Visit,
        }
        let mut out = Vec::new();
        let mut seen = 0;
        let mut root = true;
        // Directories, as (the index of the one it is in, its name, depth).
        let mut paths: Vec<(usize, usize, usize)> = Vec::new();
        const NONE: usize = usize::MAX;
        let mut todo = vec![(Do::Enter, 0u32, NONE)];
        while let Some((what, i, path)) = todo.pop() {
            let e = self.entries.get(i as usize).ok_or(Damaged)?;
            if let Do::Enter = what {
                seen += 1;
                if seen > self.entries.len() {
                    return Err(Damaged);
                }
                todo.push((Do::Visit, i, path));
                if e.left != NO_STREAM {
                    todo.push((Do::Enter, e.left, path));
                }
                continue;
            }
            // The first one is the root.
            if !std::mem::take(&mut root) && e.size > 0 {
                let mut names = Vec::new();
                let mut p = path;
                while p != NONE {
                    let (up, name, depth) = paths[p];
                    if depth < MAX_PATH {
                        names.push(name);
                    }
                    p = up;
                }
                let mut key = String::new();
                for &n in names.iter().rev() {
                    key.push_str(&self.entries[n].name);
                    key.push('/');
                }
                key.push_str(&e.name);
                out.push(Found {
                    key: key.replace('\0', ""),
                    size: e.size,
                    start: e.start,
                });
            }
            if e.right != NO_STREAM {
                todo.push((Do::Enter, e.right, path));
            }
            if e.child != NO_STREAM {
                let mut below = path;
                if i > 0 {
                    let depth = if path == NONE { 0 } else { paths[path].2 + 1 };
                    paths.push((path, i as usize, depth));
                    below = paths.len() - 1;
                }
                todo.push((Do::Enter, e.child, below));
            }
        }
        Ok(out)
    }

    /// Reads a stream in pieces; `use_` says whether to go on. What cannot be
    /// read ends it with an error.
    pub fn read(&self, f: &Found, use_: &mut dyn FnMut(&[u8]) -> bool) -> Res<()> {
        let mini = f.size < MINI_CUTOFF;
        let size = if mini { MINI } else { self.sector };
        let mut left = f.size;
        let mut s = f.start;
        while left > 0 {
            let at = if mini {
                let per = (self.sector / MINI) as u32;
                let holder = *self.mini.get((s / per) as usize).ok_or(Damaged)?;
                self.offset(holder) + u64::from(s % per) * MINI as u64
            } else {
                self.offset(s)
            };
            let n = left.min(size as u64) as usize;
            if !use_(self.bytes(at, n)?) {
                return Ok(());
            }
            left -= n as u64;
            if n == size {
                s = self.next(s, mini)?;
            }
        }
        Ok(())
    }
}

/// The name of a directory entry, without a control character at its start
/// (which marks special streams).
fn entry_name(e: &[u8]) -> String {
    let len = usize::from(e[64]) | usize::from(e[65]) << 8;
    if !(4..=64).contains(&len) {
        return String::new();
    }
    let u: Vec<u16> = (e[..2 * (len / 2 - 1)].chunks_exact(2))
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let printable = char::from_u32(u[0].into()).is_some_and(is_print);
    String::from_utf16_lossy(&u[usize::from(!printable)..])
}

fn is_print(c: char) -> bool {
    c == ' ' || !c.is_control() && !c.is_whitespace() && !crate::mimeproc::is_format_char(c)
}

/// Unwraps the file of an OLE package object (the \x01Ole10Native stream):
/// size, flags, label, original path, a reserved word pair, the temporary path
/// and the file data, each length-prefixed or NUL-terminated.
pub(super) fn package(b: &[u8]) -> Option<(String, &[u8])> {
    let mut rest = b.get(6..)?;
    let mut string = || {
        let n = rest.iter().position(|&c| c == 0)?;
        let s = &rest[..n];
        rest = &rest[n + 1..];
        Some(s)
    };
    let (label, path) = (string()?, string()?);
    let block = |b: &[u8]| Some(4 + le32(b.get(..4)?) as usize);
    let rest = rest.get(4..)?;
    let rest = rest.get(block(rest)?..)?;
    let data = rest.get(4..block(rest)?)?;
    let path = String::from_utf8_lossy(path).replace('\\', "/");
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if name.is_empty() || name == "." {
        return Some((String::from_utf8_lossy(label).into_owned(), data));
    }
    Some((name.to_string(), data))
}

/// The strings in a stream of a legacy document, like `strings` does: those of
/// UTF-16LE (Word and Excel store most text this way), then those of single
/// bytes. They are cells: separate strings or records.
pub(super) fn strings(b: &[u8]) -> String {
    let mut out = String::new();
    let mut run: Vec<u16> = Vec::new();
    let text = |c: u16| matches!(c, 0x20..=0x7e | 0xac00..=0xd7a3 | 0x3130..=0x318f);
    for c in b.chunks_exact(2).chain([&[0, 0][..]]) {
        let c = u16::from_le_bytes([c[0], c[1]]);
        if text(c) {
            run.push(c);
            continue;
        }
        if run.len() >= 4 {
            out.push_str(&String::from_utf16_lossy(&run));
            out.push(super::scan::CELL);
        }
        run.clear();
    }
    let mut sep = "";
    for s in b.split(|c| !(0x20..0x7f).contains(c)) {
        if s.len() >= 6 {
            out.push_str(sep);
            out.extend(s.iter().map(|&c| c as char));
            sep = "\u{1F}";
        }
    }
    out
}

/// The stream is of a Word or PowerPoint document that needs a password. (Of
/// Excel's see [`super::xls::is_encrypted`].)
pub(super) fn is_encrypted(key: &str, b: &[u8]) -> bool {
    match key {
        "WordDocument" => b.len() > 12 && b.starts_with(&[0xec, 0xa5]) && b[11] & 1 != 0,
        "Current User" => b.get(12..16) == Some(&[0xdf, 0xc4, 0xd1, 0xf3]),
        _ => false,
    }
}

// ---- HWP 5 ----

/// The kind of HWP document, from the FileHeader stream.
pub(super) struct Hwp {
    pub compressed: bool,
    pub encrypted: bool,
    /// 배포용 문서: the text is encrypted, and what stands in its place is
    /// empty.
    pub distribution: bool,
}

pub(super) fn is_hwp(header: &[u8]) -> bool {
    header.starts_with(b"HWP Document File")
}

impl Hwp {
    pub fn new(header: &[u8]) -> Option<Hwp> {
        let props = le32(header.get(36..40)?);
        Some(Hwp {
            compressed: props & 1 != 0,
            encrypted: props & 2 != 0,
            distribution: props & 4 != 0,
        })
    }
}

/// The text of the paragraphs in the records of a section, and whether they
/// could all be read.
pub(super) fn hwp_text(mut b: &[u8]) -> (String, bool) {
    const PARA_TEXT: u32 = 0x10 + 51;
    let mut out = String::new();
    while b.len() >= 4 {
        let h = le32(b);
        b = &b[4..];
        let mut size = h as usize >> 20;
        if size == 0xfff {
            if b.len() < 4 {
                return (out, false);
            }
            size = le32(b) as usize;
            b = &b[4..];
        }
        let Some(rec) = b.get(..size) else {
            return (out, false);
        };
        if h & 0x3ff == PARA_TEXT {
            paragraph(&mut out, rec);
            out.push('\n');
        }
        b = &b[size..];
    }
    (out, true)
}

/// UTF-16LE text; inline and extended control characters take 8 units.
fn paragraph(out: &mut String, b: &[u8]) {
    let mut u = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i + 1 < b.len() {
        let c = u16::from_le_bytes([b[i], b[i + 1]]);
        i += 2;
        match c {
            10 | 13 => u.push(b'\n'.into()),
            0 | 24..=31 => {}
            1..=23 => {
                u.push(b' '.into());
                i += 14;
            }
            _ => u.push(c),
        }
    }
    out.push_str(&String::from_utf16_lossy(&u));
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A compound file (512-byte sectors, no mini stream) with the given
    /// streams below the root, directories where there is no data. `link`
    /// may change the directory entries (128 bytes each; 0 is the root).
    pub(crate) fn ole_file(streams: &[(&str, Option<&[u8]>)], link: &dyn Fn(&mut [u8])) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        let mut fat: Vec<u32> = Vec::new();
        let put = |body: &mut Vec<u8>, fat: &mut Vec<u32>, b: &[u8]| {
            let first = fat.len() as u32;
            body.extend(b);
            body.resize(body.len().next_multiple_of(512), 0);
            while fat.len() * 512 < body.len() {
                fat.push(fat.len() as u32 + 1);
            }
            if let Some(l) = fat.last_mut() {
                *l = END_OF_CHAIN;
            }
            first
        };
        let mut dir = vec![0; (streams.len() / 4 + 1) * 512];
        let mut entry = |i: usize, name: &str, kind: u8, start: u32, size: usize| {
            let e = &mut dir[128 * i..][..128];
            let u: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            e[..u.len()].copy_from_slice(&u);
            e[64] = u.len() as u8 + 2;
            e[66] = kind;
            e[68..80].fill(0xff);
            e[116..120].copy_from_slice(&start.to_le_bytes());
            e[120..124].copy_from_slice(&(size as u32).to_le_bytes());
        };
        entry(0, "Root Entry", 5, END_OF_CHAIN, 0);
        for (i, (name, data)) in streams.iter().enumerate() {
            match data {
                None => entry(i + 1, name, 1, 0, 0),
                Some(d) => {
                    let mut d = d.to_vec();
                    d.resize(d.len().max(4096), 0);
                    let start = put(&mut body, &mut fat, &d);
                    entry(i + 1, name, 2, start, d.len());
                }
            }
        }
        for i in 0..streams.len() {
            // Each the right sibling of the last one.
            let at = if i == 0 { 76 } else { 128 * i + 72 };
            dir[at..at + 4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
        }
        link(&mut dir);
        let dir_at = put(&mut body, &mut fat, &dir);
        let fat_at = fat.len();
        let mut n = 1;
        while (fat_at + n).div_ceil(128) > n {
            n += 1;
        }
        fat.extend(std::iter::repeat_n(0xFFFF_FFFD, n));
        fat.resize(128 * n, NO_STREAM);
        body.extend(fat.iter().flat_map(|v| v.to_le_bytes()));
        let mut h = vec![0; 512];
        h[..8].copy_from_slice(MAGIC);
        for (at, v) in [(24, 0x3e), (26, 3), (28, 0xfffe), (30, 9u16), (32, 6)] {
            h[at..at + 2].copy_from_slice(&v.to_le_bytes());
        }
        let words = [
            (44, n as u32),
            (48, dir_at),
            (56, 4096),
            (60, END_OF_CHAIN),
            (68, END_OF_CHAIN),
        ];
        let fats = (0..109).map(|i| {
            (
                76 + 4 * i,
                if i < n {
                    (fat_at + i) as u32
                } else {
                    NO_STREAM
                },
            )
        });
        for (at, v) in words.into_iter().chain(fats) {
            h[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        h.extend(body);
        h
    }

    fn list(b: &[u8]) -> Res<Vec<(String, Vec<u8>)>> {
        let o = Ole::open(b)?;
        let read = |f: Found| {
            let mut out = Vec::new();
            o.read(&f, &mut |b| {
                out.extend(b);
                true
            })?;
            Ok((f.key, out))
        };
        o.streams()?.into_iter().map(read).collect()
    }

    #[test]
    fn streams_in_directories() {
        let big = vec![7; 5000];
        let b = ole_file(
            &[
                ("\u{1}Ole10Native", Some(b"abc")),
                ("dir", None),
                ("x", Some(&big)),
            ],
            &|d| {
                // x is in the directory.
                d[128 * 2 + 72..][..4].fill(0xff);
                d[128 * 2 + 76..][..4].copy_from_slice(&3u32.to_le_bytes());
            },
        );
        let got = list(&b).unwrap();
        let names: Vec<_> = got.iter().map(|(k, d)| (k.as_str(), d.len())).collect();
        assert_eq!(names, [("Ole10Native", 4096), ("dir/x", 5000)]);
        assert!(got[1].1 == big);
        // Cut short, or a circle of entries.
        assert!(Ole::open(&b[..2000]).is_err());
        let b = ole_file(&[("a", Some(b"abc")), ("b", None)], &|d| {
            d[128 * 2 + 76..][..4].copy_from_slice(&1u32.to_le_bytes());
        });
        assert!(list(&b).is_err());
    }

    #[test]
    fn hwp_records_and_strings() {
        let mut rec = (0x43u32 | 0xfff << 20).to_le_bytes().to_vec();
        let text: Vec<u8> = "\u{2}abcdefg가나\r9"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        rec.extend((text.len() as u32).to_le_bytes());
        rec.extend(&text);
        assert_eq!(hwp_text(&rec), (" 가나\n9\n".into(), true));
        rec.extend(0xfff0_0043u32.to_le_bytes());
        rec.extend(u32::MAX.to_le_bytes());
        assert_eq!(hwp_text(&rec), (" 가나\n9\n".into(), false));
        let mut s: Vec<u8> = "가나다라x"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        s.extend(b"\0\0abcdef\x01abc");
        assert_eq!(strings(&s), "가나다라x\u{1f}abcdef");
    }

    #[test]
    fn package_objects() {
        let mut b =
            b"\x20\0\0\0\x02\0label\0C:\\tmp\\a.txt\0\0\0\x03\0\x02\0\0\0a\0\x05\0\0\0hello.."
                .to_vec();
        assert_eq!(package(&b), Some(("a.txt".into(), &b"hello"[..])));
        b.truncate(b.len() - 4);
        assert_eq!(package(&b), None);
    }
}
