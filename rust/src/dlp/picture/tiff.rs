//! TIFF pictures (each page of a file), after golang.org/x/image/tiff (BSD
//! licence, The Go Authors): fax, LZW, Deflate and PackBits data in strips or
//! tiles, 1, 8 and 16 bits.

use std::collections::{HashMap, HashSet};
use std::io::Read;

use super::fax::{self, Group};
use super::{Pixels, Raster};
use crate::dlp::inflate::Zlib;

// Tags.
const WIDTH: u16 = 256;
const HEIGHT: u16 = 257;
const BITS: u16 = 258;
const COMPRESSION: u16 = 259;
const PHOTOMETRIC: u16 = 262;
const FILL_ORDER: u16 = 266;
const STRIP_OFFSETS: u16 = 273;
const ORIENTATION: u16 = 274;
const ROWS_PER_STRIP: u16 = 278;
const STRIP_SIZES: u16 = 279;
const T4_OPTIONS: u16 = 292;
const T6_OPTIONS: u16 = 293;
const PREDICTOR: u16 = 317;
const COLOUR_MAP: u16 = 320;
const TILE_WIDTH: u16 = 322;
const TILE_HEIGHT: u16 = 323;
const TILE_OFFSETS: u16 = 324;
const TILE_SIZES: u16 = 325;
const EXTRA_SAMPLES: u16 = 338;
const SAMPLE_FORMAT: u16 = 339;

/// Pages looked at in one file, and entries of their directories.
const MAX_PAGES: usize = 1000;
const MAX_ENTRIES: usize = 200_000;

/// Numbers read of an entry that does not depend on the size of the picture.
const SMALL: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Gray,
    GrayInverted,
    Palette,
    Rgb,
    /// Colours are multiplied with the opacity.
    Rgba,
    Nrgba,
}

pub(super) struct Tiff<'a> {
    b: &'a [u8],
    big: bool,
    pub width: usize,
    pub height: usize,
    mode: Mode,
    /// Bits of a sample.
    bits: usize,
    values: HashMap<u16, Vec<usize>>,
    /// The entries for where the data is, which are read later.
    places: HashMap<u16, &'a [u8]>,
    palette: Vec<[u16; 3]>,
}

fn int(b: &[u8], big: bool) -> usize {
    let add = |n: usize, c: &u8| n << 8 | usize::from(*c);
    if big {
        b.iter().fold(0, add)
    } else {
        b.iter().rev().fold(0, add)
    }
}

/// The numbers of a directory entry, at most `most`.
fn numbers(b: &[u8], big: bool, entry: &[u8], most: usize) -> Option<Vec<usize>> {
    // (The other types are none that is needed.)
    let size = match int(&entry[2..4], big) {
        1 => 1,
        3 => 2,
        4 => 4,
        _ => return None,
    };
    let count = int(&entry[4..8], big);
    if count > 0x7fff_ffff / size {
        return None;
    }
    let len = count.min(most) * size;
    let data = if size * count > 4 {
        let at = int(&entry[8..12], big);
        b.get(at..at + len)?
    } else {
        &entry[8..8 + len]
    };
    Some(data.chunks_exact(size).map(|c| int(c, big)).collect())
}

/// The entries of the directory at `at`.
fn directory(b: &[u8], at: usize) -> Option<&[u8]> {
    let n = int(b.get(at..at + 2)?, b.starts_with(b"MM"));
    b.get(at + 2..at + 2 + 12 * n)
}

/// The first directory.
fn start(b: &[u8]) -> Option<usize> {
    Some(int(b.get(4..8)?, b.starts_with(b"MM")))
}

/// Where the directory of each page is, and whether there are more pages than
/// are looked at. A chain that comes back to a page ends there.
pub(super) fn pages(b: &[u8]) -> (Vec<usize>, bool) {
    let (mut out, mut entries) = (Vec::new(), 0);
    let mut seen = HashSet::new();
    let mut next = start(b);
    while let Some(at) = next.filter(|&at| at != 0 && seen.insert(at)) {
        if out.len() == MAX_PAGES || entries > MAX_ENTRIES {
            return (out, true);
        }
        // (One that is not there is a page that cannot be read.)
        out.push(at);
        let dir = directory(b, at);
        entries += dir.map_or(0, |d| d.len() / 12);
        next = dir.and_then(|d| {
            let end = at + 2 + d.len();
            Some(int(b.get(end..end + 4)?, b.starts_with(b"MM")))
        });
    }
    (out, false)
}

/// The orientation in the first directory, which is all that Exif data needs
/// to have.
pub(super) fn orientation(b: &[u8]) -> Option<usize> {
    let big = b.starts_with(b"MM");
    if !big && !b.starts_with(b"II") {
        return None;
    }
    let mut dir = directory(b, start(b)?)?.chunks_exact(12);
    let e = dir.find(|e| int(&e[..2], big) == usize::from(ORIENTATION))?;
    let o = *numbers(b, big, e, 1)?.first()?;
    (1..=8).contains(&o).then_some(o)
}

impl<'a> Tiff<'a> {
    /// The first page.
    pub fn open(b: &'a [u8]) -> Option<Tiff<'a>> {
        Tiff::page(b, start(b)?)
    }

    /// The page whose directory is at `at`.
    pub fn page(b: &'a [u8], at: usize) -> Option<Tiff<'a>> {
        let big = b.starts_with(b"MM");
        let dir = directory(b, at)?;
        let mut t = Tiff {
            b,
            big,
            width: 0,
            height: 0,
            mode: Mode::Gray,
            bits: 0,
            values: HashMap::new(),
            places: HashMap::new(),
            palette: Vec::new(),
        };
        // (Tags that are not needed count as 0.)
        let mut last = None;
        for e in dir.chunks_exact(12) {
            let tag = int(&e[..2], big) as u16;
            match tag {
                WIDTH | HEIGHT | BITS | COMPRESSION | PHOTOMETRIC | FILL_ORDER | ROWS_PER_STRIP
                | T4_OPTIONS | T6_OPTIONS | PREDICTOR | TILE_WIDTH | TILE_HEIGHT
                | EXTRA_SAMPLES => {
                    t.values.insert(tag, numbers(b, big, e, SMALL)?);
                }
                STRIP_OFFSETS | STRIP_SIZES | TILE_OFFSETS | TILE_SIZES => {
                    t.places.insert(tag, e);
                }
                COLOUR_MAP => {
                    let v = numbers(b, big, e, 3 * 256 + 1)?;
                    let n = v.len() / 3;
                    if v.len() % 3 != 0 || !(1..=256).contains(&n) {
                        return None;
                    }
                    let c = |i: usize| v[i] as u16;
                    t.palette = (0..n).map(|i| [c(i), c(i + n), c(i + 2 * n)]).collect();
                }
                SAMPLE_FORMAT if numbers(b, big, e, SMALL)?.iter().any(|&n| n != 1) => {
                    return None;
                }
                // (Wrong, it is none.)
                ORIENTATION => {
                    let v = numbers(b, big, e, 1).unwrap_or_default();
                    t.values.insert(tag, v);
                }
                _ => {}
            }
            if last.is_some_and(|l| tag <= l) {
                return None;
            }
            last = Some(tag);
        }
        (t.width, t.height) = (t.first(WIDTH), t.first(HEIGHT));
        if t.width == 0 || t.height == 0 || t.width.checked_mul(t.height)? > usize::MAX >> 4 {
            return None;
        }
        t.values.entry(BITS).or_insert_with(|| vec![1]);
        t.bits = t.first(BITS);
        if !matches!(t.bits, 1 | 8 | 16) {
            return None;
        }
        let samples = t.values[&BITS].len();
        t.mode = match t.first(PHOTOMETRIC) {
            2 => {
                let want = if t.bits == 16 { 16 } else { 8 };
                if t.values[&BITS].iter().any(|&b| b != want) {
                    return None;
                }
                match (samples, t.first(EXTRA_SAMPLES)) {
                    (3, _) => Mode::Rgb,
                    (4, 1) => Mode::Rgba,
                    (4, 2) => Mode::Nrgba,
                    _ => return None,
                }
            }
            _ if samples != 1 => return None,
            0 => Mode::GrayInverted,
            1 => Mode::Gray,
            3 if t.bits < 16 => Mode::Palette,
            _ => return None,
        };
        Some(t)
    }

    fn first(&self, tag: u16) -> usize {
        let v = self.values.get(&tag).and_then(|v| v.first());
        v.copied().unwrap_or(0)
    }

    fn channels(&self) -> usize {
        match self.mode {
            Mode::Rgb => 3,
            Mode::Rgba | Mode::Nrgba => 4,
            _ => 1,
        }
    }

    /// Which way up it is (see [`super::exif::turn`]).
    pub fn orientation(&self) -> usize {
        self.first(ORIENTATION)
    }

    pub fn decode(&self) -> Option<Raster> {
        let (w, h) = (self.width, self.height);
        let (mut bw, mut bh) = (w, h);
        let tiled = self.first(TILE_WIDTH) != 0;
        let (offsets, sizes) = if tiled {
            (bw, bh) = (self.first(TILE_WIDTH), self.first(TILE_HEIGHT));
            // Padding needs no more than 16; a tile much larger than the
            // picture is no honest one.
            let larger = bw > w + 16 || bh > h + 16;
            if bw < 8 || bh < 8 || larger && (bw > 1024 || bh > 1024) {
                return None;
            }
            if bw.checked_mul(bh)? > usize::MAX >> 4 {
                return None;
            }
            (TILE_OFFSETS, TILE_SIZES)
        } else {
            match self.first(ROWS_PER_STRIP) {
                0 => {}
                n => bh = bh.min(n),
            }
            (STRIP_OFFSETS, STRIP_SIZES)
        };
        let (across, down) = (w.div_ceil(bw), h.div_ceil(bh));
        let n = across.checked_mul(down)?;
        let place = |tag| {
            let v = numbers(self.b, self.big, self.places.get(&tag)?, n)?;
            Some(v).filter(|v| v.len() >= n)
        };
        let (offsets, sizes) = (place(offsets)?, place(sizes)?);

        // Samples of 16 bits stay so, others become 8.
        let channels = self.channels();
        let len = w * h * channels;
        let mut out8 = Vec::new();
        let mut out16 = Vec::new();
        if self.bits == 16 {
            out16.resize(len, 0u16);
        } else {
            out8.resize(len, 0u8);
        }
        for i in 0..n {
            let (x, y) = (i % across * bw, i / across * bh);
            let (pw, ph) = if tiled {
                (bw, bh)
            } else {
                (bw.min(w - x), bh.min(h - y))
            };
            let data = self.b.get(offsets[i].min(self.b.len())..)?;
            let raw = data.get(..sizes[i]);
            let data = &data[..data.len().min(sizes[i])];
            let mut buf = self.unpack(raw, data, pw, ph)?;
            if self.first(PREDICTOR) == 2 {
                self.undo_predictor(&mut buf, pw, ph)?;
            }
            let row = (pw * channels * self.bits).div_ceil(8);
            let cols = pw.min(w - x) * channels;
            for r in 0..ph.min(h - y) {
                let at = ((y + r) * w + x) * channels;
                let line = buf.get(r * row..)?;
                if self.bits == 16 {
                    let line = line.get(..2 * cols)?;
                    for (o, s) in out16[at..][..cols].iter_mut().zip(line.chunks_exact(2)) {
                        let v = int(s, self.big) as u16;
                        *o = if self.mode == Mode::GrayInverted {
                            !v
                        } else {
                            v
                        };
                    }
                    continue;
                }
                let line = line.get(..(cols * self.bits).div_ceil(8))?;
                for (c, o) in out8[at..][..cols].iter_mut().enumerate() {
                    let v = if self.bits == 1 {
                        let bit = line[c / 8] >> (7 - c % 8) & 1;
                        // (An index stays one.)
                        bit * if self.mode == Mode::Palette { 1 } else { 0xff }
                    } else {
                        line[c]
                    };
                    *o = if self.mode == Mode::GrayInverted {
                        !v
                    } else {
                        v
                    };
                }
            }
        }
        let pixels = match self.mode {
            Mode::Palette => {
                let c = |&i: &u8| self.palette.get(usize::from(i)).copied();
                let v = out8.iter().map(c).collect::<Option<Vec<_>>>()?;
                Pixels::Rgb16(v.into_iter().flatten().collect())
            }
            Mode::Gray | Mode::GrayInverted if self.bits == 16 => Pixels::Gray16(out16),
            Mode::Gray | Mode::GrayInverted => Pixels::Gray8(out8),
            Mode::Rgb if self.bits == 16 => Pixels::Rgb16(out16),
            Mode::Rgb => Pixels::Rgb8(out8),
            Mode::Nrgba if self.bits == 16 => Pixels::Rgba16(out16),
            Mode::Nrgba => Pixels::Rgba8(out8),
            Mode::Rgba if self.bits == 16 => Pixels::Premultiplied16(out16),
            Mode::Rgba => Pixels::Premultiplied8(out8),
        };
        Some(Raster {
            width: w,
            height: h,
            pixels,
        })
    }

    /// The data of a strip or tile of w x h: `raw` is all of it, `data` what
    /// there is.
    fn unpack(&self, raw: Option<&[u8]>, data: &[u8], w: usize, h: usize) -> Option<Vec<u8>> {
        // At most 8 bytes for a pixel.
        let most = w.checked_mul(h)?.checked_mul(8)?;
        let mut out = Vec::new();
        match self.first(COMPRESSION) {
            0 | 1 => out = raw.filter(|r| r.len() <= most)?.to_vec(),
            c @ (3 | 4) => {
                let o = fax::Options {
                    group: if c == 3 { Group::G3 } else { Group::G4 },
                    lsb: self.first(FILL_ORDER) == 2,
                    align: false,
                };
                let page = fax::decode(data, w, h, &o)?;
                // Packed, black being what the picture says it is.
                let white = self.first(PHOTOMETRIC) != 0;
                for row in page.chunks_exact(w) {
                    let byte = |p: &[u8]| {
                        let bit =
                            |n, (i, &c): (usize, &u8)| n | u8::from((c != 0) == white) << (7 - i);
                        p.iter().enumerate().fold(0, bit)
                    };
                    out.extend(row.chunks(8).map(byte));
                }
            }
            5 => {
                let order = weezl::BitOrder::Msb;
                let mut d = weezl::decode::Decoder::with_tiff_size_switch(order, 8);
                let mut data = data;
                let mut buf = [0; 4096];
                while out.len() < most {
                    let r = d.decode_bytes(data, &mut buf);
                    data = &data[r.consumed_in..];
                    let n = r.consumed_out;
                    out.extend(&buf[..n.min(most - out.len())]);
                    match r.status.ok()? {
                        weezl::LzwStatus::Ok => {}
                        weezl::LzwStatus::Done => break,
                        // The end mark is missing.
                        weezl::LzwStatus::NoProgress => return None,
                    }
                }
            }
            8 | 32946 => {
                let z = Zlib::new(data).ok()?;
                z.take(most as u64).read_to_end(&mut out).ok()?;
            }
            32773 => {
                let mut rest = data;
                while let Some((&c, more)) = rest.split_first() {
                    rest = more;
                    let n = usize::from(c);
                    if n < 128 {
                        out.extend(rest.get(..n + 1)?);
                        rest = &rest[n + 1..];
                    } else if n > 128 {
                        out.resize(out.len() + 257 - n, *rest.first()?);
                        rest = &rest[1..];
                    }
                    if out.len() > most {
                        return None;
                    }
                }
            }
            _ => return None,
        }
        Some(out)
    }

    /// Adds up the differences between neighbouring pixels of a row.
    fn undo_predictor(&self, b: &mut [u8], w: usize, h: usize) -> Option<()> {
        let samples = self.values[&BITS].len();
        let row = (w * samples * self.bits).div_ceil(8);
        for y in 0..h {
            let line = b.get_mut(y * row..)?.get_mut(..row)?;
            match self.bits {
                8 => {
                    for x in samples..row {
                        line[x] = line[x].wrapping_add(line[x - samples]);
                    }
                }
                16 => {
                    for x in (2 * samples..row).step_by(2) {
                        let v = |i: usize| int(&line[i..i + 2], self.big) as u16;
                        let v = v(x).wrapping_add(v(x - 2 * samples));
                        let v = if self.big {
                            v.to_be_bytes()
                        } else {
                            v.to_le_bytes()
                        };
                        line[x..x + 2].copy_from_slice(&v);
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }
}
