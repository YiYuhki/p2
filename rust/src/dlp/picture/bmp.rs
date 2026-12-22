//! BMP pictures without compression, after golang.org/x/image/bmp (BSD
//! licence, The Go Authors).

use super::{Pixels, Raster};

pub(super) struct Bmp<'a> {
    pub width: usize,
    pub height: usize,
    top_down: bool,
    bits: usize,
    /// The fourth byte of a pixel is its opacity.
    alpha: bool,
    palette: Vec<[u8; 3]>,
    data: &'a [u8],
}

impl<'a> Bmp<'a> {
    pub fn open(b: &'a [u8]) -> Option<Bmp<'a>> {
        let le16 = |i: usize| Some(usize::from(*b.get(i)?) | usize::from(*b.get(i + 1)?) << 8);
        let le32 = |i: usize| Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?));
        let (offset, info) = (le32(10)? as usize, le32(14)? as usize);
        if !matches!(info, 40 | 108 | 124) {
            return None;
        }
        let head = 14 + info;
        b.get(..head)?;
        let (w, h) = (le32(18)? as i32, le32(22)? as i32);
        let width = usize::try_from(w).ok()?;
        let height = h.unsigned_abs() as usize;
        if (width == 0) != (height == 0) || h == i32::MIN {
            return None;
        }
        // (That these are the masks of "no compression".)
        let masks = [0xff_0000, 0xff00, 0xff, 0xff00_0000];
        let compression = le32(30)?;
        let plain = compression == 0
            || compression == 3 && info > 40 && (0..4).all(|i| le32(54 + 4 * i) == Some(masks[i]));
        if le16(26)? != 1 || !plain {
            return None;
        }
        let bits = le16(28)?;
        let colours = match bits {
            1 | 2 | 4 | 8 => match le32(46)? as usize {
                0 => 1 << bits,
                n if n > 1 << bits => return None,
                n => n,
            },
            24 | 32 => 0,
            _ => return None,
        };
        if offset != head + 4 * colours {
            return None;
        }
        let palette = b.get(head..offset)?;
        Some(Bmp {
            width,
            height,
            top_down: h < 0,
            bits,
            alpha: bits == 32 && info > 40,
            palette: palette
                .chunks_exact(4)
                .map(|c| [c[2], c[1], c[0]])
                .collect(),
            data: &b[offset..],
        })
    }

    pub fn decode(&self) -> Option<Raster> {
        let (w, h) = (self.width, self.height);
        let row = (w.checked_mul(self.bits)?.div_ceil(8)).next_multiple_of(4);
        // (Before anything is allocated for it.)
        let data = self.data.get(..row.checked_mul(h)?)?;
        let channels = if self.bits == 32 { 4 } else { 3 };
        let mut out = Vec::with_capacity(w * h * channels);
        for y in 0..h {
            let y = if self.top_down { y } else { h - 1 - y };
            let line = &data[y * row..][..row];
            match self.bits {
                24 => out.extend(
                    line.chunks_exact(3)
                        .take(w)
                        .flat_map(|p| [p[2], p[1], p[0]]),
                ),
                32 => out.extend(line.chunks_exact(4).take(w).flat_map(|p| {
                    let a = if self.alpha { p[3] } else { 0xff };
                    [p[2], p[1], p[0], a]
                })),
                bits => {
                    for x in 0..w {
                        let shift = 8 - bits - x * bits % 8;
                        let i = line[x * bits / 8] >> shift & (0xff >> (8 - bits));
                        out.extend(self.palette.get(usize::from(i))?);
                    }
                }
            }
        }
        let pixels = if channels == 4 {
            Pixels::Rgba8(out)
        } else {
            Pixels::Rgb8(out)
        };
        Some(Raster {
            width: w,
            height: h,
            pixels,
        })
    }
}
