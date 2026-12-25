//! A bzip2 reader, after Go's compress/bzip2 (BSD licence, The Go Authors).
//! The alternatives are a C library or a translation of it that is unsafe
//! throughout.

use std::io::{self, Read};

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("bzip2: {why}"))
}

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const FINAL_MAGIC: u64 = 0x1772_4538_5090;
/// Symbols decoded with one Huffman tree.
const GROUP: usize = 50;
const MAX_CODE: usize = 20;

struct Bits<'a> {
    b: &'a [u8],
    at: usize,
    have: u32,
    bits: u64,
    /// More was read than there is.
    over: bool,
}

impl Bits<'_> {
    fn read(&mut self, n: u32) -> u64 {
        while self.have < n {
            let c = self.b.get(self.at).copied().unwrap_or_else(|| {
                self.over = true;
                0
            });
            self.at += 1;
            self.bits = self.bits << 8 | u64::from(c);
            self.have += 8;
        }
        self.have -= n;
        self.bits >> self.have & ((1 << n) - 1)
    }
}

/// Canonical Huffman codes of up to [`MAX_CODE`] bits.
struct Tree {
    /// By length: the first code, and the index of its symbol.
    first: [u32; MAX_CODE + 2],
    index: [u32; MAX_CODE + 2],
    count: [u32; MAX_CODE + 2],
    symbols: Vec<u16>,
}

impl Tree {
    fn new(lengths: &[u8]) -> Tree {
        let mut t = Tree {
            first: [0; MAX_CODE + 2],
            index: [0; MAX_CODE + 2],
            count: [0; MAX_CODE + 2],
            symbols: Vec::with_capacity(lengths.len()),
        };
        for &l in lengths {
            t.count[usize::from(l)] += 1;
        }
        let (mut code, mut index) = (0u32, 0);
        for l in 1..=MAX_CODE {
            (t.first[l], t.index[l]) = (code, index);
            code = (code + t.count[l]) << 1;
            index += t.count[l];
            t.symbols.extend(
                lengths
                    .iter()
                    .enumerate()
                    .filter(|&(_, &x)| usize::from(x) == l)
                    .map(|(i, _)| i as u16),
            );
        }
        t
    }

    fn decode(&self, r: &mut Bits<'_>) -> Option<u16> {
        let mut code = 0u32;
        for l in 1..=MAX_CODE {
            code = code << 1 | r.read(1) as u32;
            let i = code.wrapping_sub(self.first[l]);
            if code >= self.first[l] && i < self.count[l] {
                return self.symbols.get((self.index[l] + i) as usize).copied();
            }
        }
        None
    }
}

const CRC: [u32; 256] = {
    let mut t = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 << 31 != 0 {
                c << 1 ^ 0x04c1_1db7
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// Decompresses bzip2 data (several files after one another too).
pub(super) struct Bunzip<'a> {
    r: Bits<'a>,
    started: bool,
    done: bool,
    failed: bool,
    size: usize,
    file_crc: u32,
    crc: u32,
    want_crc: u32,
    /// The block: the next index in the upper 24 bits, the byte in the lower.
    tt: Vec<u32>,
    pos: u32,
    used: usize,
    last: i32,
    same: u32,
    repeat: u32,
}

impl<'a> Bunzip<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Bunzip {
            r: Bits {
                b,
                at: 0,
                have: 0,
                bits: 0,
                over: false,
            },
            started: false,
            done: false,
            failed: false,
            size: 0,
            file_crc: 0,
            crc: !0,
            want_crc: 0,
            tt: Vec::new(),
            pos: 0,
            used: 0,
            last: -1,
            same: 0,
            repeat: 0,
        }
    }

    fn header(&mut self) -> io::Result<()> {
        if self.r.read(8) != u64::from(b'B')
            || self.r.read(8) != u64::from(b'Z')
            || self.r.read(8) != u64::from(b'h')
        {
            return Err(bad("bad magic value"));
        }
        let level = self.r.read(8) as u8;
        if !(b'1'..=b'9').contains(&level) {
            return Err(bad("invalid compression level"));
        }
        self.size = 100_000 * usize::from(level - b'0');
        self.file_crc = 0;
        Ok(())
    }

    /// Undoes the first run-length encoding: after four equal bytes comes
    /// how often the byte is repeated.
    fn drain(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0;
        while n < out.len() {
            if self.repeat > 0 {
                out[n] = self.last as u8;
                n += 1;
                self.repeat -= 1;
                if self.repeat == 0 {
                    self.last = -1;
                }
                continue;
            }
            if self.used == self.tt.len() {
                break;
            }
            let e = self.tt[self.pos as usize];
            let b = e as u8;
            self.pos = e >> 8;
            self.used += 1;
            if self.same == 3 {
                self.repeat = u32::from(b);
                self.same = 0;
                continue;
            }
            if self.last == i32::from(b) {
                self.same += 1;
            } else {
                self.same = 0;
            }
            self.last = i32::from(b);
            out[n] = b;
            n += 1;
        }
        n
    }

    fn block(&mut self) -> io::Result<()> {
        let r = &mut self.r;
        self.want_crc = r.read(32) as u32;
        self.crc = !0;
        self.file_crc = self.file_crc.rotate_left(1) ^ self.want_crc;
        if r.read(1) != 0 {
            return Err(bad("deprecated randomized files"));
        }
        let orig = r.read(24) as usize;
        let ranges = r.read(16);
        let mut mtf = Vec::with_capacity(256);
        for i in 0..16u32 {
            if ranges >> (15 - i) & 1 != 0 {
                let bits = r.read(16);
                mtf.extend(
                    (0..16u32)
                        .filter(|k| bits >> (15 - k) & 1 != 0)
                        .map(|k| (16 * i + k) as u8),
                );
            }
        }
        if mtf.is_empty() {
            return Err(bad("no symbols in input"));
        }
        let trees = r.read(3) as usize;
        if !(2..=6).contains(&trees) {
            return Err(bad("invalid number of Huffman trees"));
        }
        let selectors = r.read(15) as usize;
        let mut order: Vec<u8> = (0..trees as u8).collect();
        let mut chosen = Vec::with_capacity(selectors);
        for _ in 0..selectors {
            let mut c = 0;
            while r.read(1) != 0 {
                c += 1;
                if c >= trees {
                    return Err(bad("tree index too large"));
                }
            }
            order[..=c].rotate_right(1);
            chosen.push(order[0]);
        }
        let symbols = mtf.len() + 2;
        let mut tables = Vec::with_capacity(trees);
        for _ in 0..trees {
            let mut l = r.read(5) as i32;
            let mut lengths = Vec::with_capacity(symbols);
            for _ in 0..symbols {
                loop {
                    if !(1..=MAX_CODE as i32).contains(&l) {
                        return Err(bad("Huffman length out of range"));
                    }
                    if r.read(1) == 0 {
                        break;
                    }
                    l += if r.read(1) != 0 { -1 } else { 1 };
                }
                lengths.push(l as u8);
            }
            tables.push(Tree::new(&lengths));
        }
        self.tt.clear();
        let mut counts = [0u32; 256];
        let (mut run, mut power) = (0usize, 1usize);
        let mut chosen = chosen.into_iter();
        let mut left = 0;
        let mut tree = &tables[0];
        loop {
            if left == 0 {
                let i = chosen
                    .next()
                    .ok_or_else(|| bad("insufficient selector indices"))?;
                (tree, left) = (&tables[usize::from(i)], GROUP);
            }
            left -= 1;
            let v = usize::from(tree.decode(r).ok_or_else(|| bad("invalid code"))?);
            if r.over {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if v < 2 {
                if run == 0 {
                    power = 1;
                }
                run += power << v;
                power <<= 1;
                if run > 2 << 20 {
                    return Err(bad("repeat count too large"));
                }
                continue;
            }
            if run > self.size - self.tt.len() {
                return Err(bad("repeats past end of block"));
            }
            if run > 0 {
                counts[usize::from(mtf[0])] += run as u32;
                self.tt.resize(self.tt.len() + run, u32::from(mtf[0]));
                run = 0;
            }
            if v == symbols - 1 {
                break;
            }
            if self.tt.len() >= self.size {
                return Err(bad("data exceeds block size"));
            }
            mtf[..v].rotate_right(1);
            counts[usize::from(mtf[0])] += 1;
            self.tt.push(u32::from(mtf[0]));
        }
        if orig >= self.tt.len() {
            return Err(bad("pointer out of bounds"));
        }
        // The inverse Burrows-Wheeler transform.
        let mut sum = 0;
        for c in &mut counts {
            (sum, *c) = (sum + *c, sum);
        }
        for i in 0..self.tt.len() {
            let c = &mut counts[(self.tt[i] & 0xff) as usize];
            self.tt[*c as usize] |= (i as u32) << 8;
            *c += 1;
        }
        self.pos = self.tt[orig] >> 8;
        (self.used, self.last, self.same, self.repeat) = (0, -1, 0, 0);
        Ok(())
    }

    fn next(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.started {
            self.header()?;
            self.started = true;
        }
        loop {
            let n = self.drain(out);
            if n > 0 {
                for &b in &out[..n] {
                    self.crc = self.crc << 8 ^ CRC[(self.crc >> 24) as usize ^ usize::from(b)];
                }
                return Ok(n);
            }
            if !self.tt.is_empty() && !self.crc != self.want_crc {
                return Err(bad("block checksum mismatch"));
            }
            self.tt.clear();
            self.used = 0;
            match self.r.read(48) {
                _ if self.r.over => return Err(io::ErrorKind::UnexpectedEof.into()),
                BLOCK_MAGIC => self.block()?,
                FINAL_MAGIC => {
                    if self.r.read(32) as u32 != self.file_crc {
                        return Err(bad("file checksum mismatch"));
                    }
                    self.r.have = 0; // to the next byte
                    if self
                        .r
                        .b
                        .get(self.r.at..)
                        .is_none_or(|b| b.iter().all(|&c| c == 0))
                    {
                        self.done = true;
                        return Ok(0);
                    }
                    self.header()?;
                }
                _ => return Err(bad("bad magic value found")),
            }
            if self.r.over {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

impl Read for Bunzip<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.done || out.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(bad("invalid data"));
        }
        let res = self.next(out);
        self.failed = res.is_err();
        res
    }
}
