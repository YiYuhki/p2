//! Scales pictures and prepares them for text recognition, with the numbers the
//! Go gateway gets (golang.org/x/image/draw, BSD licence, The Go Authors): text
//! recognition is sensitive to them.

use super::{Pixels, Raster};

pub(super) struct Gray {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

/// The pixels of a row or column that make up one of the scaled picture.
struct Source {
    from: usize,
    weights: Vec<f64>,
    /// 1 over their sum.
    inverse: f64,
}

fn catmull_rom(t: f64) -> f64 {
    if t < 1.0 {
        (1.5 * t - 2.5) * t * t + 1.0
    } else {
        ((-0.5 * t + 2.5) * t - 4.0) * t + 2.0
    }
}

fn sources(to: usize, from: usize) -> Vec<Source> {
    const SUPPORT: f64 = 2.0;
    let scale = from as f64 / to as f64;
    // When shrinking, every source pixel still counts.
    let (half, arg) = if scale > 1.0 {
        (SUPPORT * scale, 1.0 / scale)
    } else {
        (SUPPORT, 1.0)
    };
    let source = |x: usize| {
        let center = (x as f64 + 0.5) * scale - 0.5;
        let first = (center - half).floor().max(0.0) as usize;
        let end = ((center + half).ceil() as usize).min(from).max(first);
        let weight = |c: usize| {
            let t = ((center - c as f64) * arg).abs();
            if t >= SUPPORT {
                0.0
            } else {
                catmull_rom(t)
            }
        };
        let weights: Vec<f64> = (first..end).map(weight).collect();
        // (Those at the edges may be 0 and need not be read.)
        let skip = weights.iter().take_while(|&&w| w == 0.0).count();
        let mut weights = weights[skip..].to_vec();
        while weights.last() == Some(&0.0) {
            weights.pop();
        }
        Source {
            from: first + skip,
            inverse: 1.0 / weights.iter().sum::<f64>(),
            weights,
        }
    };
    (0..to).map(source).collect()
}

fn to_u16(f: f64) -> u32 {
    ((0xffff as f64 * f + 0.5) as i32).clamp(0, 0xffff) as u32
}

impl Raster {
    fn channels(&self) -> usize {
        match self.pixels {
            Pixels::Gray8(_) | Pixels::Gray16(_) => 1,
            Pixels::Rgb8(_) | Pixels::Rgb16(_) | Pixels::YCbCr(_) => 3,
            _ => 4,
        }
    }

    /// The samples of a row as 16-bit numbers, colours multiplied with the
    /// opacity.
    fn row(&self, y: usize, out: &mut [f64]) {
        let at = y * out.len()..(y + 1) * out.len();
        let wide8 = |out: &mut [f64], v: &[u8]| {
            for (o, &v) in out.iter_mut().zip(v) {
                *o = f64::from(u32::from(v) * 0x101);
            }
        };
        let wide16 = |out: &mut [f64], v: &[u16]| {
            for (o, &v) in out.iter_mut().zip(v) {
                *o = v.into();
            }
        };
        match &self.pixels {
            Pixels::Gray8(v) | Pixels::Rgb8(v) | Pixels::Premultiplied8(v) => wide8(out, &v[at]),
            Pixels::Gray16(v) | Pixels::Rgb16(v) | Pixels::Premultiplied16(v) => {
                wide16(out, &v[at]);
            }
            Pixels::Rgba8(v) => {
                for (o, p) in out.chunks_exact_mut(4).zip(v[at].chunks_exact(4)) {
                    let a = u32::from(p[3]) * 0x101;
                    for i in 0..3 {
                        o[i] = (u32::from(p[i]) * a / 0xff).into();
                    }
                    o[3] = a.into();
                }
            }
            Pixels::Rgba16(v) => {
                for (o, p) in out.chunks_exact_mut(4).zip(v[at].chunks_exact(4)) {
                    let a = u32::from(p[3]);
                    for i in 0..3 {
                        o[i] = (u32::from(p[i]) * a / 0xffff).into();
                    }
                    o[3] = a.into();
                }
            }
            Pixels::YCbCr(v) => {
                for (o, p) in out.chunks_exact_mut(3).zip(v[at].chunks_exact(3)) {
                    let y = i32::from(p[0]) * 0x10101;
                    let (cb, cr) = (i32::from(p[1]) - 128, i32::from(p[2]) - 128);
                    let rgb = [
                        y + 91881 * cr,
                        y - 22554 * cb - 46802 * cr,
                        y + 116_130 * cb,
                    ];
                    for (o, c) in o.iter_mut().zip(rgb) {
                        *o = (c >> 8).clamp(0, 0xffff).into();
                    }
                }
            }
        }
    }
}

/// The picture in gray, w x h, on white where it is transparent.
pub(super) fn to_gray(src: &Raster, w: usize, h: usize) -> Gray {
    let n = src.channels();
    let columns = sources(w, src.width);
    let rows = sources(h, src.height);
    // The rows of the picture, scaled across. Only those that the next ones
    // need are kept.
    let mut line = vec![0.0; src.width * n];
    let mut scaled: std::collections::VecDeque<Vec<f64>> = Default::default();
    let mut first = 0;
    let mut sum = vec![0.0; w * n];
    let mut pixels = Vec::with_capacity(w * h);
    for r in &rows {
        while first < r.from && !scaled.is_empty() {
            scaled.pop_front();
            first += 1;
        }
        if scaled.is_empty() {
            first = r.from;
        }
        while first + scaled.len() < r.from + r.weights.len() {
            src.row(first + scaled.len(), &mut line);
            let mut out = Vec::with_capacity(w * n);
            for c in &columns {
                let from = c.from * n;
                for i in 0..n {
                    let samples = line[from + i..].iter().step_by(n);
                    let sum = samples.zip(&c.weights).fold(0.0, |s, (v, w)| s + v * w);
                    out.push(sum * (c.inverse / 0xffff as f64));
                }
            }
            scaled.push_back(out);
        }
        sum.fill(0.0);
        for (row, &weight) in scaled.iter().skip(r.from - first).zip(&r.weights) {
            for (s, v) in sum.iter_mut().zip(row) {
                *s += v * weight;
            }
        }
        let opaque: f64 = r.weights.iter().sum();
        pixels.extend(sum.chunks_exact(n).map(|p| {
            let a = if n == 4 { p[3] } else { opaque };
            let c = |i: usize| to_u16(p[i].min(a) * r.inverse);
            let mut rgb = match n {
                1 => [c(0); 3],
                _ => [c(0), c(1), c(2)],
            };
            if n == 4 {
                let white = 0xffff - to_u16(a * r.inverse);
                rgb = rgb.map(|c| (c + white) & 0xffff);
            }
            let [r, g, b] = rgb;
            ((19595 * r + 38470 * g + 7471 * b + (1 << 15)) >> 24) as u8
        }));
    }
    Gray {
        width: w,
        height: h,
        pixels,
    }
}

/// Stretches the contrast and corrects a small tilt (common in photos and
/// scans). A clean screenshot hardly changes.
pub(super) fn improve(g: Gray) -> Gray {
    let g = stretch(g);
    let angle = skew(&g);
    if angle.abs() >= 0.3 {
        return rotate(&g, angle);
    }
    g
}

fn histogram(g: &Gray) -> [usize; 256] {
    let mut h = [0; 256];
    for &v in &g.pixels {
        h[usize::from(v)] += 1;
    }
    h
}

/// Intensities closer than this are not paper and ink, but one of them with
/// its noise.
const MIN_CONTRAST: usize = 64;

/// Rescales intensities between the 2nd and 98th percentile to 0-255, lifting
/// faint photos without blowing up noise. Where the writing covers less than
/// that, both are the paper of a scan (or the dark background of a
/// screenshot), whose noise would become black and white: then everything but
/// a few pixels stays in range.
fn stretch(mut g: Gray) -> Gray {
    let hist = histogram(&g);
    let percentile = |p: f64| {
        let target = (g.pixels.len() as f64 * p) as usize;
        let mut acc = 0;
        let at = hist.iter().position(|c| {
            acc += c;
            acc >= target
        });
        at.unwrap_or(255)
    };
    let (mut lo, mut hi) = (percentile(0.02), percentile(0.98));
    if hi <= lo {
        return g;
    }
    if hi - lo < MIN_CONTRAST {
        (lo, hi) = (percentile(0.0002), percentile(0.9998));
    }
    let scale = 255.0 / (hi - lo) as f64;
    for v in &mut g.pixels {
        *v = match usize::from(*v) {
            i if i <= lo => 0,
            i if i >= hi => 255,
            i => ((i - lo) as f64 * scale) as u8,
        };
    }
    g
}

/// The small rotation (degrees, -8 to 8) that aligns the lines of text best:
/// the one for which the rows differ most in ink. Works on a small copy in
/// black and white.
fn skew(g: &Gray) -> f64 {
    let small = reduced(g);
    let g = small.as_ref().unwrap_or(g);
    let (w, h) = (g.width, g.height);
    if w < 16 || h < 16 {
        return 0.0;
    }
    let threshold = otsu(g);
    let mut ink = Vec::new();
    for (i, &v) in g.pixels.iter().enumerate() {
        if v < threshold {
            ink.push(((i % w) as i32 - (w / 2) as i32, (i / w) as i32));
        }
    }
    if ink.is_empty() {
        return 0.0;
    }
    let mut best = (-1.0, 0.0);
    let mut rows = vec![0u32; 2 * h + 1];
    for step in -16..=16 {
        let angle = f64::from(step) * 0.5;
        let tan = (angle * std::f64::consts::PI / 180.0).tan();
        rows.fill(0);
        for &(x, y) in &ink {
            let row = y + (f64::from(x) * tan) as i32 + h as i32;
            if let Some(r) = usize::try_from(row).ok().and_then(|r| rows.get_mut(r)) {
                *r += 1;
            }
        }
        let n = rows.len() as f64;
        let mean = rows.iter().map(|&c| f64::from(c)).sum::<f64>() / n;
        let square = |s, &c: &u32| s + (f64::from(c) - mean) * (f64::from(c) - mean);
        let score = rows.iter().fold(0.0, square);
        if score > best.0 {
            best = (score, angle);
        }
    }
    best.1
}

/// A copy with at most 1000 pixels on the long side.
fn reduced(g: &Gray) -> Option<Gray> {
    let long = g.width.max(g.height);
    if long <= 1000 {
        return None;
    }
    let s = 1000.0 / long as f64;
    let side = |n: usize| (n as f64 * s) as usize;
    let at = |i: usize| (i as f64 / s) as usize;
    let (width, height) = (side(g.width), side(g.height));
    let mut pixels = Vec::with_capacity(width * height);
    for y in 0..height {
        let row = &g.pixels[at(y) * g.width..][..g.width];
        pixels.extend((0..width).map(|x| row[at(x)]));
    }
    Some(Gray {
        width,
        height,
        pixels,
    })
}

/// The intensity that separates ink from paper.
fn otsu(g: &Gray) -> u8 {
    let hist = histogram(g);
    let total = g.pixels.len() as f64;
    let sum: f64 = (hist.iter().enumerate()).fold(0.0, |s, (i, c)| s + (i * c) as f64);
    let (mut sum_b, mut w_b, mut most, mut best) = (0.0, 0.0, 0.0, 128);
    for (i, &c) in hist.iter().enumerate() {
        w_b += c as f64;
        if w_b == 0.0 {
            continue;
        }
        let w_f = total - w_b;
        if w_f == 0.0 {
            break;
        }
        sum_b += (i * c) as f64;
        let d = sum_b / w_b - (sum - sum_b) / w_f;
        let between = w_b * w_f * d * d;
        if between > most {
            (most, best) = (between, i);
        }
    }
    best as u8
}

/// Rotates around the centre by a small angle; the corners become white.
fn rotate(g: &Gray, degrees: f64) -> Gray {
    let (w, h) = (g.width, g.height);
    let (sin, cos) = (degrees * std::f64::consts::PI / 180.0).sin_cos();
    let (cx, cy) = (w as f64 / 2.0, h as f64 / 2.0);
    let mut pixels = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            let (dx, dy) = (x as f64 - cx, y as f64 - cy);
            let (sx, sy) = (cx + dx * cos + dy * sin, cy - dx * sin + dy * cos);
            pixels.push(sample(g, sx, sy));
        }
    }
    Gray {
        width: w,
        height: h,
        pixels,
    }
}

fn sample(g: &Gray, x: f64, y: f64) -> u8 {
    let (w, h) = (g.width, g.height);
    if x < 0.0 || y < 0.0 || x > (w - 1) as f64 || y > (h - 1) as f64 {
        return 255;
    }
    let (x0, y0) = (x as usize, y as usize);
    let (x1, y1) = ((x0 + 1).min(w - 1), (y0 + 1).min(h - 1));
    let (ax, ay) = (x - x0 as f64, y - y0 as f64);
    let p = |x: usize, y: usize| f64::from(g.pixels[y * w + x]);
    let top = p(x0, y0) * (1.0 - ax) + p(x1, y0) * ax;
    let bottom = p(x0, y1) * (1.0 - ax) + p(x1, y1) * ax;
    (top * (1.0 - ay) + bottom * ay) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ink` on 1 pixel in `every`, on paper of `paper` give or take `noise`.
    fn page(paper: u8, noise: usize, ink: u8, every: usize) -> Vec<u8> {
        let g = Gray {
            width: 1000,
            height: 1000,
            pixels: (0..1_000_000)
                .map(|i| match i % every {
                    0 => ink,
                    _ => paper - noise as u8 + (i * 7919 % 1013 % (2 * noise + 1)) as u8,
                })
                .collect(),
        };
        stretch(g).pixels
    }

    #[test]
    fn paper_stays_paper_however_little_is_written() {
        for (paper, noise, ink) in [(248, 6, 30), (240, 14, 60), (245, 5, 190), (40, 6, 220)] {
            for every in [8, 40, 200, 1500] {
                let out = page(paper, noise, ink, every);
                let mut rest: Vec<u8> = Vec::new();
                rest.extend(out.iter().enumerate().filter_map(|(i, &v)| {
                    let paper = i % every != 0;
                    paper.then_some(v)
                }));
                let (min, max) = (*rest.iter().min().unwrap(), *rest.iter().max().unwrap());
                let far = if ink < paper {
                    i32::from(min) - i32::from(out[0])
                } else {
                    i32::from(out[0]) - i32::from(max)
                };
                let noise = i32::from(max - min);
                assert!(
                    far > 100 && far > 2 * noise,
                    "{paper} {ink} {every}: {far} {noise}"
                );
            }
        }
        // Nothing but paper, and a clean screenshot.
        assert_eq!(page(255, 0, 0, 100)[..2], [0, 255]);
        assert_eq!(page(200, 0, 200, 100)[..2], [200, 200]);
    }
}
