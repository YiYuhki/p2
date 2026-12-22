//! /ToUnicode maps of PDF fonts.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap};
use std::io::{BufRead, BufReader, Read};

use super::object::{Fail, Res, Value};

/// Bounds on what is kept of a map. A map has a few code space ranges, and
/// there are 65536 codes of two bytes.
const MAX_SPACES: usize = 1 << 10;
const MAX_RANGES: usize = 1 << 17;
/// Codes remembered per map.
const MAX_MEMO: usize = 1 << 16;

type Bytes = Vec<u8>;

/// Finds the first (in the order they were added) of many ranges of strings
/// that holds one, by binary search.
#[derive(Default)]
pub(super) struct Spans {
    ranges: Vec<(Bytes, Bytes, usize)>,
    /// Sorted; built by the first [`Spans::find`].
    from: Vec<Span>,
}

/// Starts at a string (or right after it): `id` is the first of the ranges
/// that hold what follows, up to the next span.
struct Span {
    at: Bytes,
    after: bool,
    id: Option<usize>,
}

impl Spans {
    pub fn add(&mut self, lo: &[u8], hi: &[u8], id: usize) {
        if lo <= hi {
            self.ranges.push((lo.to_vec(), hi.to_vec(), id));
        }
    }

    fn build(&mut self) {
        let ranges = std::mem::take(&mut self.ranges);
        let mut edges: Vec<(&[u8], bool, usize)> = Vec::with_capacity(2 * ranges.len());
        for (i, (lo, hi, _)) in ranges.iter().enumerate() {
            edges.push((lo, false, i));
            edges.push((hi, true, i));
        }
        edges.sort_unstable();
        // The open ranges, the first added on top; closed ones are removed
        // when they get there.
        let mut open = BinaryHeap::new();
        let mut closed = vec![false; ranges.len()];
        for (k, &(at, after, i)) in edges.iter().enumerate() {
            if after {
                closed[i] = true;
            } else {
                open.push(Reverse(i));
            }
            if edges.get(k + 1).is_some_and(|e| (e.0, e.1) == (at, after)) {
                continue;
            }
            while open.peek().is_some_and(|r| closed[r.0]) {
                open.pop();
            }
            self.from.push(Span {
                at: at.to_vec(),
                after,
                id: open.peek().map(|r| ranges[r.0].2),
            });
        }
    }

    /// The id of the first range that holds `v`.
    pub fn find(&mut self, v: &[u8]) -> Option<usize> {
        if !self.ranges.is_empty() {
            self.build();
        }
        let n = self.from.partition_point(|s| match s.at[..].cmp(v) {
            Ordering::Equal => !s.after,
            o => o == Ordering::Less,
        });
        self.from.get(n.checked_sub(1)?)?.id
    }
}

struct Range {
    lo: Bytes,
    /// For `lo`, or an array with one for each.
    dst: Arg,
}

/// A map.
#[derive(Default)]
pub(super) struct CMap {
    /// Code space ranges, by the length of their codes.
    spaces: [Spans; 4],
    chars: HashMap<Bytes, Bytes>,
    ranges: Vec<Range>,
    /// `ranges`, by the length of their first code.
    spans: [Spans; 4],
    memo: HashMap<Bytes, Option<String>>,
    space_n: usize,
    /// Code space ranges, characters and ranges read, and as many as the map
    /// says there are.
    entries: usize,
    declared: usize,
    /// It holds more than the limits.
    pub over: bool,
}

/// An operand: a string, or an array of them.
#[derive(Clone, Default)]
struct Arg {
    s: Bytes,
    each: Option<Vec<Bytes>>,
}

const MOST: usize = 1 << 40;

struct Input<'d> {
    r: BufReader<Box<dyn Read + 'd>>,
}

impl Input<'_> {
    /// The next byte, which stays; None at the end or where the data is
    /// broken.
    fn peek(&mut self) -> Res<Option<u8>> {
        match self.r.fill_buf() {
            Ok(b) => Ok(b.first().copied()),
            Err(e) => match Fail::from(e) {
                Fail::Bad(_) => Ok(None),
                e => Err(e),
            },
        }
    }

    fn next(&mut self) -> Res<Option<u8>> {
        let c = self.peek()?;
        self.r.consume(usize::from(c.is_some()));
        Ok(c)
    }

    /// A hexadecimal string after its '<'; None for "<<" or an empty one.
    fn hex(&mut self) -> Res<Option<Bytes>> {
        let (mut out, mut half) = (Vec::new(), false);
        while let Some(c) = self.next()? {
            match c {
                b'<' => break,
                b'>' => return Ok(Some(out).filter(|o| !o.is_empty())),
                _ => {}
            }
            let Some(d) = (c as char).to_digit(16) else {
                continue;
            };
            match out.last_mut() {
                Some(l) if half => *l |= d as u8,
                _ => out.push((d << 4) as u8),
            }
            half = !half;
        }
        Ok(None)
    }
}

impl CMap {
    /// Reads a map. Only the strings between the begin... and end...
    /// operators matter; everything else in the PostScript program is skipped.
    pub fn read(v: &Value<'_>) -> Res<CMap> {
        let mut r = Input {
            r: BufReader::with_capacity(4096, v.reader()?),
        };
        let mut m = CMap::default();
        let mut args: Vec<Arg> = Vec::new();
        let mut list: Option<Vec<Bytes>> = None;
        let mut number = 0; // the last one read
        while let Some(c) = r.next()? {
            match c {
                b'<' => {
                    if let Some(s) = r.hex()? {
                        match &mut list {
                            Some(l) => l.push(s),
                            None => args.push(Arg { s, each: None }),
                        }
                    }
                }
                b'[' => list = Some(Vec::new()),
                b']' => {
                    if list.is_some() {
                        args.push(Arg {
                            s: Vec::new(),
                            each: list.take(),
                        });
                    }
                }
                b'%' => while r.next()?.is_some_and(|c| c != b'\n' && c != b'\r') {},
                b'0'..=b'9' => {
                    number = usize::from(c - b'0');
                    while let Some(c) = r.peek()?.filter(u8::is_ascii_digit) {
                        number = MOST.min(number * 10 + usize::from(c - b'0'));
                        r.next()?;
                    }
                }
                _ if c.is_ascii_alphabetic() => {
                    let mut word = vec![c];
                    while let Some(c) = r.peek()?.filter(u8::is_ascii_alphanumeric) {
                        if word.len() < 32 {
                            word.push(c);
                        }
                        r.next()?;
                    }
                    let begin = word.starts_with(b"begin");
                    if m.define(&word, &mut args) || begin {
                        if begin {
                            m.declared = MOST.min(m.declared + number);
                        }
                        args.clear();
                        (list, number) = (None, 0);
                    }
                }
                _ => {}
            }
        }
        Ok(m)
    }

    /// Applies an operator to its operands; false for others.
    fn define(&mut self, op: &[u8], args: &mut Vec<Arg>) -> bool {
        match op {
            b"endcodespacerange" => {
                for a in args.chunks_exact(2) {
                    let (lo, hi) = (&a[0].s, &a[1].s);
                    self.entries += 1;
                    if lo.is_empty() || lo.len() > self.spaces.len() || lo.len() != hi.len() {
                        continue;
                    }
                    self.space_n += 1;
                    if self.space_n > MAX_SPACES {
                        self.over = true;
                        break;
                    }
                    self.spaces[lo.len() - 1].add(lo, hi, 0);
                }
            }
            b"endbfchar" => {
                for a in args.chunks_exact_mut(2) {
                    self.entries += 1;
                    let (code, dst) = (std::mem::take(&mut a[0].s), std::mem::take(&mut a[1].s));
                    self.chars.entry(code).or_insert(dst);
                }
            }
            b"endbfrange" => {
                for a in args.chunks_exact_mut(3) {
                    self.entries += 1;
                    if self.ranges.len() >= MAX_RANGES {
                        self.over = true;
                        break;
                    }
                    let lo = std::mem::take(&mut a[0].s);
                    if (1..=self.spans.len()).contains(&lo.len()) {
                        self.spans[lo.len() - 1].add(&lo, &a[1].s, self.ranges.len());
                    }
                    self.ranges.push(Range {
                        lo,
                        dst: std::mem::take(&mut a[2]),
                    });
                }
            }
            _ => return false,
        }
        true
    }

    /// It maps nothing.
    pub fn is_empty(&self) -> bool {
        self.chars.is_empty() && self.ranges.is_empty()
    }

    /// What the map holds, or claims to.
    pub fn size(&self) -> usize {
        self.entries + self.declared
    }

    /// The length of the code `raw` starts with.
    pub fn code_len(&mut self, raw: &[u8]) -> usize {
        (1..=raw.len().min(4))
            .find(|&n| self.spaces[n - 1].find(&raw[..n]).is_some())
            .unwrap_or(1)
    }

    /// The text of a code of 1 to 4 bytes.
    pub fn lookup(&mut self, code: &[u8]) -> Option<String> {
        if let Some(s) = self.memo.get(code) {
            return s.clone();
        }
        let s = self.find(code).filter(|s| !s.is_empty());
        if self.memo.len() < MAX_MEMO {
            self.memo.insert(code.to_vec(), s.clone());
        }
        s
    }

    fn find(&mut self, code: &[u8]) -> Option<String> {
        if let Some(c) = self.chars.get(code) {
            return Some(utf16(c, 0));
        }
        let r = &self.ranges[self.spans[code.len() - 1].find(code)?];
        let d = (code.iter().zip(&r.lo))
            .fold(0, |d: i64, (&c, &l)| (d << 8) + i64::from(c) - i64::from(l));
        match &r.dst.each {
            None => Some(utf16(&r.dst.s, d)),
            Some(each) => Some(utf16(each.get(usize::try_from(d).ok()?)?, 0)),
        }
    }
}

/// Decodes UTF-16BE with `add` added to the last unit.
fn utf16(s: &[u8], add: i64) -> String {
    if let [c] = s {
        let c = u32::try_from(i64::from(*c) + add).ok();
        return c.and_then(char::from_u32).unwrap_or('\u{FFFD}').into();
    }
    let mut u: Vec<u16> = (s.chunks_exact(2))
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .collect();
    if let Some(l) = u.last_mut() {
        *l = l.wrapping_add(add as u16);
    }
    String::from_utf16_lossy(&u)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};

    #[test]
    fn spans_find_the_first_range() {
        let mut rnd = rand::rngs::StdRng::seed_from_u64(1);
        let mut code = |n: usize| -> Bytes { (0..n).map(|_| rnd.gen_range(0..7)).collect() };
        for round in 0..300 {
            let mut s = Spans::default();
            let ranges: Vec<_> = (0..round % 20)
                .map(|i| (code(2), code(1 + i % 2)))
                .collect();
            for (i, (lo, hi)) in ranges.iter().enumerate() {
                s.add(lo, hi, i);
            }
            for _ in 0..50 {
                let v = code(2);
                let want = ranges.iter().position(|(lo, hi)| *lo <= v && v <= *hi);
                assert_eq!(s.find(&v), want, "{v:?} in {ranges:?}");
            }
        }
    }

    /// 100,000 code space ranges and as many characters took minutes.
    #[test]
    fn large_maps_are_fast() {
        let codes: Vec<Bytes> = (0..100_000u32)
            .map(|i| (0xf000_0000 + i).to_be_bytes().to_vec())
            .collect();
        let arg = |s: &Bytes| Arg {
            s: s.clone(),
            each: None,
        };
        let mut m = CMap::default();
        let mut args: Vec<Arg> = codes.iter().flat_map(|c| [arg(c), arg(c)]).collect();
        assert!(m.define(b"endcodespacerange", &mut args));
        assert!(m.over);
        let mut args: Vec<Arg> = (codes.iter())
            .flat_map(|c| [arg(c), arg(c), arg(&vec![0, 65])])
            .collect();
        assert!(m.define(b"endbfrange", &mut args));
        let start = std::time::Instant::now();
        for c in &codes {
            assert_eq!(m.lookup(c).as_deref(), Some("A"));
            assert_eq!(m.code_len(b"AB"), 1);
        }
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }
}
