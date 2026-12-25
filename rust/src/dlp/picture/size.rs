//! The size a picture says it has, and whether it is one: only the headers
//! are read, and nothing is allocated for what they claim, so the gateway does
//! this itself. A header is good when Go's decoders (image/..., x/image/...)
//! take it.

use super::tiff::Tiff;

/// Width and height; None when it is no picture with a sound header.
pub(in crate::dlp) fn size(b: &[u8]) -> Option<(usize, usize)> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        png(b)
    } else if b.starts_with(b"\xff\xd8") {
        jpeg(b)
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        gif(b)
    } else if b.starts_with(b"BM") {
        super::bmp::Bmp::open(b).map(|p| (p.width, p.height))
    } else if super::is_tiff(b) {
        Tiff::open(b).map(|t| (t.width, t.height))
    } else if b.starts_with(b"RIFF") && b.get(8..15) == Some(b"WEBPVP8") {
        webp(b)
    } else {
        None
    }
}

/// The pages of a picture.
pub(in crate::dlp) struct Pages {
    /// The size of each; None for one that cannot be read.
    pub sizes: Vec<Option<(usize, usize)>>,
    /// There are more than were looked at.
    pub more: bool,
}

/// The pages of a TIFF file; any other picture has one.
pub(in crate::dlp) fn pages(b: &[u8]) -> Pages {
    if !super::is_tiff(b) {
        return Pages {
            sizes: vec![size(b)],
            more: false,
        };
    }
    let (at, more) = super::tiff::pages(b);
    let size = |&at: &usize| Tiff::page(b, at).map(|t| (t.width, t.height));
    Pages {
        sizes: at.iter().map(size).collect(),
        more,
    }
}

fn be32(b: &[u8]) -> usize {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize
}

fn png(b: &[u8]) -> Option<(usize, usize)> {
    let mut rest = &b[8..];
    let mut size = None;
    // For pictures with a palette: its entries, once it was seen.
    let mut palette = false;
    let mut have_palette = false;
    let mut depth = 0;
    loop {
        let head = rest.get(..8)?;
        let (len, kind) = (be32(head), &head[4..8]);
        if kind == b"IDAT" && size.is_some() && (!palette || have_palette) {
            return size;
        }
        if len > 0x7fff_ffff {
            return None;
        }
        let body = rest.get(8..8 + len)?;
        let sum = be32(rest.get(8 + len..12 + len)?);
        let mut crc = flate2::Crc::new();
        crc.update(&rest[4..8 + len]);
        if crc.sum() as usize != sum {
            return None;
        }
        rest = &rest[12 + len..];
        match kind {
            b"IHDR" => {
                if size.is_some() || len != 13 {
                    return None;
                }
                let (w, h) = (be32(body), be32(&body[4..]));
                let limit = 1..=0x7fff_ffff;
                if !limit.contains(&w) || !limit.contains(&h) || w * h > usize::MAX >> 4 {
                    return None;
                }
                depth = body[8];
                let known = match body[9] {
                    0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
                    3 => matches!(depth, 1 | 2 | 4 | 8),
                    2 | 4 | 6 => matches!(depth, 8 | 16),
                    _ => false,
                };
                if !known || body[10] != 0 || body[11] != 0 || body[12] > 1 {
                    return None;
                }
                size = Some((w, h));
                palette = body[9] == 3;
                if !palette {
                    return size;
                }
            }
            b"PLTE" => {
                let n = len / 3;
                if size.is_none() || have_palette || len % 3 != 0 || n == 0 || n > 1 << depth {
                    return None;
                }
                have_palette = true;
            }
            b"tRNS" => {
                return size.filter(|_| have_palette && len <= 256);
            }
            b"IDAT" | b"IEND" => return None,
            _ => {}
        }
    }
}

/// The start of a frame.
fn jpeg_frame(b: &[u8]) -> Option<(usize, usize)> {
    let n = match b.len() {
        9 => 1,
        15 => 3,
        18 => 4,
        _ => return None,
    };
    if b[0] != 8 || usize::from(b[5]) != n {
        return None;
    }
    let mut first = (0, 0);
    let mut second = (0, 0);
    for (i, c) in b[6..].chunks_exact(3).enumerate() {
        let (h, v) = (c[1] >> 4, c[1] & 15);
        let known = |x| matches!(x, 1 | 2 | 4);
        if c[2] > 3
            || !known(h)
            || !known(v)
            || b[6..].chunks_exact(3).take(i).any(|o| o[0] == c[0])
        {
            return None;
        }
        let ok = match (n, i) {
            (3, 0) => v != 4,
            (3, 1) => first.0 % h == 0 && first.1 % v == 0,
            (3, _) => (h, v) == second,
            (4, 0) => matches!(c[1], 0x11 | 0x22),
            (4, 1 | 2) => c[1] == 0x11,
            (4, _) => (h, v) == first,
            _ => true,
        };
        if !ok {
            return None;
        }
        match i {
            0 => first = (h, v),
            1 => second = (h, v),
            _ => {}
        }
    }
    let be16 = |i: usize| usize::from(b[i]) << 8 | usize::from(b[i + 1]);
    Some((be16(3), be16(1)))
}

fn jpeg(b: &[u8]) -> Option<(usize, usize)> {
    let mut at = 2;
    let mut size = None;
    let mut jfif = false;
    loop {
        // (Up to the next marker, whatever stands before it.)
        while *b.get(at)? != 0xff {
            at += 1;
        }
        at += 1;
        while *b.get(at)? == 0xff {
            at += 1;
        }
        let marker = b[at];
        at += 1;
        match marker {
            0 | 0xd0..=0xd7 => continue,
            0xd9 => return size,
            _ => {}
        }
        let n = usize::from(*b.get(at)?) << 8 | usize::from(*b.get(at + 1)?);
        let body = at + 2..at + n.max(1);
        if n < 2 {
            return None;
        }
        if marker == 0xda {
            return size;
        }
        let body = b.get(body)?;
        at += n;
        match marker {
            0xc0..=0xc2 => {
                if size.is_some() {
                    return None;
                }
                size = Some(jpeg_frame(body)?);
                if jfif {
                    return size;
                }
            }
            0xe0 if body.len() >= 5 => jfif = body.starts_with(b"JFIF\0"),
            0xc4 | 0xdb | 0xdd | 0xe0..=0xef | 0xfe => {}
            _ => return None,
        }
    }
}

fn gif(b: &[u8]) -> Option<(usize, usize)> {
    let h = b.get(..13)?;
    let colours = if h[10] & 0x80 != 0 {
        3 << (1 + (h[10] & 7))
    } else {
        0
    };
    b.get(13..13 + colours)?;
    let le16 = |i: usize| usize::from(h[i]) | usize::from(h[i + 1]) << 8;
    Some((le16(6), le16(8)))
}

fn webp(b: &[u8]) -> Option<(usize, usize)> {
    let le32 = |i: usize| Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?) as usize);
    let end = 8 + le32(4)?;
    let mut at = 12;
    while at + 8 <= end {
        let (kind, len) = (b.get(at..at + 4)?, le32(at + 4)?);
        at += 8;
        if at + len > end {
            return None;
        }
        let d = b.get(at..).unwrap_or(&[]);
        let d = &d[..d.len().min(len)];
        match kind {
            b"VP8 " => {
                let head = d.get(..3)?;
                if len > 0x7fff_ffff {
                    return None;
                }
                if head[0] & 1 != 0 {
                    return Some((0, 0)); // no key frame
                }
                let h = d.get(3..10).filter(|h| h.starts_with(&[0x9d, 1, 0x2a]))?;
                let side = |i: usize| usize::from(h[i + 1] & 0x3f) << 8 | usize::from(h[i]);
                return Some((side(3), side(5)));
            }
            b"VP8L" => {
                let h = d.get(..5).filter(|h| h[0] == 0x2f && h[4] >> 5 == 0)?;
                let v = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
                return Some(((v & 0x3fff) + 1, (v >> 14 & 0x3fff) + 1));
            }
            b"VP8X" => {
                let h = d.get(..10).filter(|_| len == 10)?;
                let side = |i: usize| {
                    1 + (usize::from(h[i])
                        | usize::from(h[i + 1]) << 8
                        | usize::from(h[i + 2]) << 16)
                };
                let (w, h) = (side(4), side(7));
                return (w * h <= 0x7fff_ffff).then_some((w, h));
            }
            b"ALPH" => return None,
            _ => {}
        }
        if d.len() < len {
            return None;
        }
        at += len + len % 2;
    }
    None
}
