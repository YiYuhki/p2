//! Pictures: what they are, how large, and how they are prepared for text
//! recognition. PNG, JPEG, GIF and WebP are decoded by the crates the `image`
//! crate uses (no unsafe code, as they are built here); BMP, TIFF and fax data
//! by ports of what the Go gateway reads them with. Decoding runs in a parser
//! child ([`super::child`]); the gateway itself only reads headers ([`size`]).

mod bmp;
mod exif;
pub(super) mod fax;
mod fax_codes;
mod scale;
mod size;
mod tiff;

pub(super) use exif::upright;
pub(super) use size::{pages, size};

use std::io::Cursor;

use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;

/// The colours of a picture, row by row.
enum Pixels {
    Gray8(Vec<u8>),
    Gray16(Vec<u16>),
    Rgb8(Vec<u8>),
    Rgb16(Vec<u16>),
    /// With opacity.
    Rgba8(Vec<u8>),
    Rgba16(Vec<u16>),
    /// Colours multiplied with the opacity.
    Premultiplied8(Vec<u8>),
    Premultiplied16(Vec<u16>),
    YCbCr(Vec<u8>),
}

struct Raster {
    width: usize,
    height: usize,
    pixels: Pixels,
}

/// The start of a picture; text may start like some of them ("BM", "GIF8").
pub(super) fn magic(b: &[u8]) -> bool {
    b.starts_with(b"\x89PNG\r\n\x1a\n")
        || b.starts_with(&[0xff, 0xd8, 0xff])
        || b.starts_with(b"GIF8")
        || b.starts_with(b"BM") && b.len() > 26
        || is_tiff(b)
        || b.len() > 12 && b.starts_with(b"RIFF") && &b[8..12] == b"WEBP"
}

fn is_tiff(b: &[u8]) -> bool {
    b.starts_with(b"II*\0") || b.starts_with(b"MM\0*")
}

/// A picture: a known start, and a header that makes sense.
pub(super) fn is_picture(b: &[u8]) -> bool {
    magic(b) && size(b).is_some()
}

/// A HEIC or AVIF picture, which an external program converts.
pub(super) fn is_heif(b: &[u8]) -> bool {
    const BRANDS: [&[u8]; 8] = [
        b"heic", b"heix", b"hevc", b"heim", b"heis", b"mif1", b"msf1", b"avif",
    ];
    b.len() >= 12 && &b[4..8] == b"ftyp" && BRANDS.contains(&&b[8..12])
}

/// w * h > most, also where the product overflows.
pub(super) fn too_many_pixels(w: usize, h: usize, most: usize) -> bool {
    w.checked_mul(h).is_none_or(|n| n > most)
}

/// The picture has too many pixels.
pub(super) const TOO_LARGE: &str = "image too large";

/// Decodes a page of a picture (0 for the first) and returns it as a gray PNG
/// of a size text recognition likes: very small ones are enlarged, very large
/// ones reduced, those that lie on their side turned upright, faint ones get
/// more contrast, and tilted ones are straightened.
pub(super) fn prepare(b: &[u8], page: usize, max_pixels: usize) -> Result<Vec<u8>, String> {
    let too_large = |w, h| match too_many_pixels(w, h, max_pixels) {
        true => Err(TOO_LARGE.to_string()),
        false => Ok(()),
    };
    let (src, w, h, orientation) = if is_tiff(b) {
        let at = tiff::pages(b).0.get(page).copied();
        let t = at.and_then(|at| tiff::Tiff::page(b, at));
        let t = t.ok_or("unsupported TIFF page")?;
        too_large(t.width, t.height)?;
        let src = t.decode().ok_or("damaged or unsupported TIFF")?;
        (checked(src)?, t.width, t.height, t.orientation())
    } else {
        let (w, h) = size(b).ok_or("unknown format")?;
        too_large(w, h)?;
        let src = checked(decode(b, max_pixels)?)?;
        (src, w, h, exif::orientation(b))
    };
    let long = w.max(h) as f64;
    let factor = if long < 800.0 {
        2.0
    } else if long > 4000.0 {
        4000.0 / long
    } else {
        1.0
    };
    let (w, h) = ((w as f64 * factor) as usize, (h as f64 * factor) as usize);
    if w == 0 || h == 0 || src.width == 0 || src.height == 0 {
        return Err("empty picture".into());
    }
    let gray = scale::to_gray(&src, w, h);
    drop(src);
    let gray = scale::improve(exif::turn(gray, orientation));
    encode(
        &gray.pixels,
        gray.width,
        gray.height,
        png::ColorType::Grayscale,
    )
}

/// Writes 8-bit pixels as a PNG.
pub(super) fn encode(
    pixels: &[u8],
    width: usize,
    height: usize,
    color: png::ColorType,
) -> Result<Vec<u8>, String> {
    let side = |n: usize| u32::try_from(n).map_err(|e| e.to_string());
    let mut out = Vec::new();
    let mut e = png::Encoder::new(&mut out, side(width)?, side(height)?);
    e.set_color(color);
    e.set_depth(png::BitDepth::Eight);
    e.set_compression(png::Compression::Fast);
    let mut w = e.write_header().map_err(|e| e.to_string())?;
    w.write_image_data(pixels).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

fn decode(b: &[u8], max_pixels: usize) -> Result<Raster, String> {
    if b.starts_with(b"\x89PNG") {
        decode_png(b)
    } else if b.starts_with(b"\xff\xd8") {
        decode_jpeg(b)
    } else if b.starts_with(b"GIF8") {
        decode_gif(b)
    } else if b.starts_with(b"BM") {
        let p = bmp::Bmp::open(b).and_then(|p| p.decode());
        Ok(p.ok_or("damaged BMP")?)
    } else {
        decode_webp(b, max_pixels)
    }
}

/// A picture with all its pixels.
fn checked(r: Raster) -> Result<Raster, String> {
    let channels = match &r.pixels {
        Pixels::Gray8(_) | Pixels::Gray16(_) => 1,
        Pixels::Rgb8(_) | Pixels::Rgb16(_) | Pixels::YCbCr(_) => 3,
        _ => 4,
    };
    let len = match &r.pixels {
        Pixels::Gray16(v) | Pixels::Rgb16(v) | Pixels::Rgba16(v) | Pixels::Premultiplied16(v) => {
            v.len()
        }
        Pixels::Gray8(v)
        | Pixels::Rgb8(v)
        | Pixels::Rgba8(v)
        | Pixels::Premultiplied8(v)
        | Pixels::YCbCr(v) => v.len(),
    };
    if len != r.width * r.height * channels {
        return Err("not enough pixels".into());
    }
    Ok(r)
}

fn decode_png(b: &[u8]) -> Result<Raster, String> {
    // (The memory of the child is limited.)
    let limits = png::Limits { bytes: usize::MAX };
    let mut d = png::Decoder::new_with_limits(Cursor::new(b), limits);
    d.set_transformations(png::Transformations::EXPAND);
    let mut r = d.read_info().map_err(|e| e.to_string())?;
    let mut buf = vec![0; r.output_buffer_size().ok_or(TOO_LARGE)?];
    let info = r.next_frame(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(info.buffer_size());
    let wide = info.bit_depth == png::BitDepth::Sixteen;
    let as16 = |b: Vec<u8>| -> Vec<u16> {
        let c = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
        c.collect()
    };
    let pixels = match info.color_type {
        png::ColorType::Grayscale if wide => Pixels::Gray16(as16(buf)),
        png::ColorType::Grayscale => Pixels::Gray8(buf),
        png::ColorType::Rgb if wide => Pixels::Rgb16(as16(buf)),
        png::ColorType::Rgb => Pixels::Rgb8(buf),
        png::ColorType::Rgba if wide => Pixels::Rgba16(as16(buf)),
        png::ColorType::Rgba => Pixels::Rgba8(buf),
        png::ColorType::GrayscaleAlpha if wide => {
            let v = as16(buf);
            Pixels::Rgba16(
                v.chunks_exact(2)
                    .flat_map(|c| [c[0], c[0], c[0], c[1]])
                    .collect(),
            )
        }
        png::ColorType::GrayscaleAlpha => Pixels::Rgba8(
            buf.chunks_exact(2)
                .flat_map(|c| [c[0], c[0], c[0], c[1]])
                .collect(),
        ),
        png::ColorType::Indexed => return Err("palette not applied".into()),
    };
    Ok(Raster {
        width: info.width as usize,
        height: info.height as usize,
        pixels,
    })
}

fn decode_jpeg(b: &[u8]) -> Result<Raster, String> {
    let options = |c| {
        DecoderOptions::default()
            .set_max_width(1 << 16)
            .set_max_height(1 << 16)
            .jpeg_set_out_colorspace(c)
    };
    let mut d = zune_jpeg::JpegDecoder::new(ZCursor::new(b));
    d.set_options(options(ColorSpace::RGB));
    d.decode_headers().map_err(|e| e.to_string())?;
    let out = match d.input_colorspace() {
        Some(ColorSpace::YCbCr) => ColorSpace::YCbCr,
        Some(ColorSpace::Luma) => ColorSpace::Luma,
        _ => ColorSpace::RGB,
    };
    let mut d = zune_jpeg::JpegDecoder::new(ZCursor::new(b));
    d.set_options(options(out));
    let buf = d.decode().map_err(|e| e.to_string())?;
    let (width, height) = d.dimensions().ok_or("no dimensions")?;
    let pixels = match out {
        ColorSpace::YCbCr => Pixels::YCbCr(buf),
        ColorSpace::Luma => Pixels::Gray8(buf),
        _ => Pixels::Rgb8(buf),
    };
    Ok(Raster {
        width,
        height,
        pixels,
    })
}

/// The first frame.
fn decode_gif(b: &[u8]) -> Result<Raster, String> {
    let mut o = gif::DecodeOptions::new();
    o.set_color_output(gif::ColorOutput::Indexed);
    o.set_memory_limit(gif::MemoryLimit::Unlimited);
    // No frame is larger than the picture, whose size was checked.
    o.check_frame_consistency(true);
    let mut d = o.read_info(Cursor::new(b)).map_err(|e| e.to_string())?;
    let global = d.palette().ok().map(<[u8]>::to_vec);
    let frame = d.read_next_frame().map_err(|e| e.to_string())?;
    let frame = frame.ok_or("no frame")?;
    let palette = (frame.palette.as_ref().or(global.as_ref())).ok_or("no palette")?;
    let colour = |&i: &u8| {
        if frame.transparent == Some(i) {
            return Ok([0; 4]);
        }
        let c = palette.get(3 * usize::from(i)..3 * usize::from(i) + 3);
        let c = c.ok_or("invalid pixel value")?;
        Ok::<_, String>([c[0], c[1], c[2], 0xff])
    };
    let px = frame
        .buffer
        .iter()
        .map(colour)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Raster {
        width: frame.width.into(),
        height: frame.height.into(),
        pixels: Pixels::Rgba8(px.into_flattened()),
    })
}

fn decode_webp(b: &[u8], max_pixels: usize) -> Result<Raster, String> {
    let mut d = image_webp::WebPDecoder::new(Cursor::new(b)).map_err(|e| e.to_string())?;
    d.set_lossy_upsampling(image_webp::UpsamplingMethod::Simple);
    let (w, h) = d.dimensions();
    let (width, height) = (w as usize, h as usize);
    if too_many_pixels(width, height, max_pixels) {
        return Err(TOO_LARGE.into());
    }
    let mut buf = vec![0; d.output_buffer_size().ok_or(TOO_LARGE)?];
    d.read_image(&mut buf).map_err(|e| e.to_string())?;
    let pixels = if d.has_alpha() {
        Pixels::Rgba8(buf)
    } else {
        Pixels::Rgb8(buf)
    };
    Ok(Raster {
        width,
        height,
        pixels,
    })
}
