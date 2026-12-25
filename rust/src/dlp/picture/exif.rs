//! Which way up a picture is. Cameras store what the sensor saw and note in
//! the Exif data how it is to be turned; programs that show pictures do so.

use super::scale::Gray;
use super::tiff;

/// The orientation a file asks for: 1 (as it is) to 8, see [`turn`]. That of
/// a TIFF file is its page's.
pub(super) fn orientation(b: &[u8]) -> usize {
    let exif = if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        png_exif(b)
    } else if b.starts_with(b"\xff\xd8") {
        jpeg_exif(b)
    } else if b.starts_with(b"RIFF") {
        webp_exif(b)
    } else {
        None
    };
    // (Some writers of WebP and PNG keep the mark that JPEG needs.)
    let exif = exif.map(|e| e.strip_prefix(b"Exif\0\0").unwrap_or(e));
    exif.and_then(tiff::orientation).unwrap_or(1)
}

fn jpeg_exif(b: &[u8]) -> Option<&[u8]> {
    let mut at = 2;
    loop {
        while *b.get(at)? != 0xff {
            at += 1;
        }
        while *b.get(at)? == 0xff {
            at += 1;
        }
        let marker = b[at];
        at += 1;
        match marker {
            0 | 0xd0..=0xd7 => continue,
            0xd9 | 0xda => return None,
            _ => {}
        }
        let n = usize::from(*b.get(at)?) << 8 | usize::from(*b.get(at + 1)?);
        let body = b.get(at + 2..at + n.max(2))?;
        if marker == 0xe1 && body.starts_with(b"Exif\0") {
            return Some(body);
        }
        at += n.max(2);
    }
}

/// The chunks of a PNG file: where each starts and ends, its kind and data.
fn chunks(b: &[u8]) -> impl Iterator<Item = (std::ops::Range<usize>, &[u8], &[u8])> {
    let mut at = 8;
    std::iter::from_fn(move || {
        let head = b.get(at..at + 8)?;
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let body = b.get(at + 8..at + 8 + len)?;
        let from = at;
        at += 12 + len;
        Some((from..at.min(b.len()), &head[4..8], body))
    })
}

fn png_exif(b: &[u8]) -> Option<&[u8]> {
    chunks(b).find(|c| c.1 == b"eXIf").map(|c| c.2)
}

/// A PNG that is the right way up already, whatever it notes of the picture
/// it was made from.
pub(in crate::dlp) fn upright(b: Vec<u8>) -> Vec<u8> {
    if !b.starts_with(b"\x89PNG") || png_exif(&b).is_none() {
        return b;
    }
    let (mut out, mut at) = (Vec::with_capacity(b.len()), 0);
    for (r, ..) in chunks(&b).filter(|c| c.1 == b"eXIf") {
        out.extend(&b[at..r.start]);
        at = r.end;
    }
    out.extend(&b[at..]);
    out
}

fn webp_exif(b: &[u8]) -> Option<&[u8]> {
    let mut at = 12;
    loop {
        let head = b.get(at..at + 8)?;
        let len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let body = b.get(at + 8..at + 8 + len)?;
        if &head[..4] == b"EXIF" {
            return Some(body);
        }
        at += 8 + len + len % 2;
    }
}

/// Turns a picture as its orientation says.
pub(super) fn turn(g: Gray, orientation: usize) -> Gray {
    let (w, h) = (g.width, g.height);
    // Where a pixel of the new picture comes from.
    let from: fn(usize, usize, usize, usize) -> (usize, usize) = match orientation {
        2 => |x, y, w, _| (w - 1 - x, y),
        3 => |x, y, w, h| (w - 1 - x, h - 1 - y),
        4 => |x, y, _, h| (x, h - 1 - y),
        5 => |x, y, _, _| (y, x),
        6 => |x, y, _, h| (y, h - 1 - x),
        7 => |x, y, w, h| (w - 1 - y, h - 1 - x),
        8 => |x, y, w, _| (w - 1 - y, x),
        _ => return g,
    };
    let (width, height) = if orientation < 5 { (w, h) } else { (h, w) };
    let mut pixels = Vec::with_capacity(w * h);
    for y in 0..height {
        pixels.extend((0..width).map(|x| {
            let (sx, sy) = from(x, y, w, h);
            g.pixels[sy * w + sx]
        }));
    }
    Gray {
        width,
        height,
        pixels,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An Exif block with this orientation, in either byte order.
    fn exif(o: u16, big: bool) -> Vec<u8> {
        let n16 = |v: u16| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let n32 = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut b = if big { b"MM".to_vec() } else { b"II".to_vec() };
        b.extend(n16(42));
        b.extend(n32(8));
        b.extend(n16(1));
        b.extend([n16(274), n16(3)].concat());
        b.extend(n32(1));
        b.extend([n16(o), n16(0)].concat());
        b.extend(n32(0));
        b
    }

    #[test]
    fn orientation_of_each_format() {
        for (o, big) in [(6, false), (3, true), (8, true), (1, false)] {
            let e = exif(o, big);
            let mut jpeg = b"\xff\xd8\xff\xe0\0\x04ab\xff\xe1".to_vec();
            jpeg.extend((e.len() as u16 + 8).to_be_bytes());
            jpeg.extend(b"Exif\0\0");
            jpeg.extend(&e);
            jpeg.extend(b"\xff\xda\0\x02");
            let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\0IDATcrc.".to_vec();
            png.extend((e.len() as u32).to_be_bytes());
            png.extend(b"eXIf");
            png.extend(&e);
            png.extend(b"crc.");
            let mut webp = b"RIFF\0\0\0\0WEBPVP8 \x01\0\0\0a\0EXIF".to_vec();
            webp.extend((e.len() as u32 + 6).to_le_bytes());
            webp.extend(b"Exif\0\0");
            webp.extend(&e);
            for b in [&jpeg, &png, &webp] {
                assert_eq!(orientation(b), usize::from(o));
                // Cut anywhere, it is as it is.
                for n in 0..b.len() {
                    assert!([1, usize::from(o)].contains(&orientation(&b[..n])));
                }
            }
            assert_eq!(orientation(&upright(png)), 1);
        }
        for o in [0, 9, 0xffff] {
            assert_eq!(tiff::orientation(&exif(o, false)), None);
        }
    }

    #[test]
    fn pictures_are_turned() {
        // 1 2 3
        // 4 5 6
        let g = || Gray {
            width: 3,
            height: 2,
            pixels: vec![1, 2, 3, 4, 5, 6],
        };
        for (o, want) in [
            (1, [1, 2, 3, 4, 5, 6]),
            (2, [3, 2, 1, 6, 5, 4]),
            (3, [6, 5, 4, 3, 2, 1]),
            (4, [4, 5, 6, 1, 2, 3]),
            (5, [1, 4, 2, 5, 3, 6]),
            (6, [4, 1, 5, 2, 6, 3]),
            (7, [6, 3, 5, 2, 4, 1]),
            (8, [3, 6, 2, 5, 1, 4]),
        ] {
            let t = turn(g(), o);
            assert_eq!(t.pixels, want, "{o}");
            assert_eq!(t.width, if o < 5 { 3 } else { 2 });
        }
    }
}
