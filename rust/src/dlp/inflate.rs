//! Deflate, zlib and gzip readers that hand on everything they decompress
//! before the point where the data is broken (the readers of the `flate2`
//! crate drop what they had of the last block), and then the error.

use std::io::{self, BufRead, Read};

use flate2::{Decompress, FlushDecompress, Status};

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

fn short() -> io::Error {
    io::ErrorKind::UnexpectedEof.into()
}

/// A raw deflate stream. What follows it stays unread in `r`.
pub(super) struct Inflate<R> {
    r: R,
    d: Decompress,
    done: bool,
    err: Option<io::Error>,
}

impl<R: BufRead> Inflate<R> {
    pub fn new(r: R) -> Self {
        Inflate {
            r,
            d: Decompress::new(false),
            done: false,
            err: None,
        }
    }
}

impl<R: BufRead> Read for Inflate<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(e) = self.err.take() {
                return Err(e);
            }
            if self.done {
                return Ok(0);
            }
            let input = self.r.fill_buf()?;
            let end = input.is_empty();
            let (was_in, was_out) = (self.d.total_in(), self.d.total_out());
            let res = self.d.decompress(input, out, FlushDecompress::None);
            let used = (self.d.total_in() - was_in) as usize;
            let n = (self.d.total_out() - was_out) as usize;
            self.r.consume(used);
            match res {
                Ok(Status::StreamEnd) => self.done = true,
                Ok(_) if used == 0 && n == 0 && end => self.err = Some(short()),
                Ok(_) if used == 0 && n == 0 => self.err = Some(bad("deflate: no progress")),
                Ok(_) => {}
                Err(_) => self.err = Some(bad("corrupt deflate stream")),
            }
            if n > 0 {
                return Ok(n);
            }
        }
    }
}

/// The checksum of zlib.
struct Adler(u32, u32);

impl Adler {
    fn update(&mut self, b: &[u8]) {
        for part in b.chunks(5552) {
            for &c in part {
                self.0 += u32::from(c);
                self.1 += self.0;
            }
            self.0 %= 65521;
            self.1 %= 65521;
        }
    }

    fn sum(&self) -> u32 {
        self.1 << 16 | self.0
    }
}

/// A zlib stream.
pub(super) struct Zlib<R> {
    d: Inflate<R>,
    sum: Adler,
    checked: bool,
}

impl<R: BufRead> Zlib<R> {
    /// Reads the header.
    pub fn new(mut r: R) -> io::Result<Self> {
        let mut h = [0; 2];
        r.read_exact(&mut h)?;
        if h[0] & 15 != 8 || h[0] >> 4 > 7 || (u32::from(h[0]) << 8 | u32::from(h[1])) % 31 != 0 {
            return Err(bad("zlib: invalid header"));
        }
        if h[1] & 0x20 != 0 {
            return Err(bad("zlib: invalid dictionary"));
        }
        Ok(Zlib {
            d: Inflate::new(r),
            sum: Adler(1, 0),
            checked: false,
        })
    }
}

impl<R: BufRead> Read for Zlib<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.d.read(out)?;
        self.sum.update(&out[..n]);
        if n == 0 && !out.is_empty() && !self.checked {
            self.checked = true;
            let mut want = [0; 4];
            self.d.r.read_exact(&mut want)?;
            if u32::from_be_bytes(want) != self.sum.sum() {
                return Err(bad("zlib: invalid checksum"));
            }
        }
        Ok(n)
    }
}

/// A gzip file: all its members, one after the other.
pub(super) struct Gzip<'a> {
    d: Inflate<&'a [u8]>,
    crc: flate2::Crc,
    end: bool,
}

/// The longest name in the header of a member.
const MAX_NAME: usize = 512;

/// Reads the header of a member: its name (Latin-1), and what follows it.
fn gzip_header(b: &[u8]) -> io::Result<(String, &[u8])> {
    if b.len() < 10 {
        return Err(short());
    }
    if !b.starts_with(&[0x1f, 0x8b, 8]) {
        return Err(bad("gzip: invalid header"));
    }
    let flags = b[3];
    let mut at = 10;
    let take = |at: &mut usize, n: usize| {
        let part = b.get(*at..*at + n).ok_or_else(short)?;
        *at += n;
        Ok::<_, io::Error>(part)
    };
    if flags & 4 != 0 {
        let n = take(&mut at, 2)?;
        take(&mut at, usize::from(n[0]) | usize::from(n[1]) << 8)?;
    }
    let mut name = String::new();
    for flag in [8, 16] {
        if flags & flag == 0 {
            continue;
        }
        let rest = &b[at..];
        let n = match rest.iter().take(MAX_NAME).position(|&c| c == 0) {
            Some(n) => n,
            None if rest.len() < MAX_NAME => return Err(short()),
            None => return Err(bad("gzip: invalid header")),
        };
        if flag == 8 {
            name = rest[..n].iter().map(|&c| c as char).collect();
        }
        at += n + 1;
    }
    if flags & 2 != 0 {
        let head = at;
        let sum = take(&mut at, 2)?;
        let mut crc = flate2::Crc::new();
        crc.update(&b[..head]);
        if crc.sum() as u16 != u16::from_le_bytes([sum[0], sum[1]]) {
            return Err(bad("gzip: invalid header"));
        }
    }
    Ok((name, &b[at..]))
}

impl<'a> Gzip<'a> {
    /// Opens a file; the name is that of the first member.
    pub fn new(b: &'a [u8]) -> io::Result<(Self, String)> {
        let (name, body) = gzip_header(b)?;
        let z = Gzip {
            d: Inflate::new(body),
            crc: flate2::Crc::new(),
            end: false,
        };
        Ok((z, name))
    }
}

impl Read for Gzip<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while !self.end && !out.is_empty() {
            let n = self.d.read(out)?;
            self.crc.update(&out[..n]);
            if n > 0 {
                return Ok(n);
            }
            let rest = self.d.r;
            if rest.len() < 8 {
                self.end = true;
                return Err(short());
            }
            let le = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if le(rest) != self.crc.sum() || le(&rest[4..]) != self.crc.amount() {
                self.end = true;
                return Err(bad("gzip: invalid checksum"));
            }
            // (Some programs fill up the last block of a tape with zeros.)
            if rest[8..].iter().all(|&b| b == 0) {
                self.end = true;
                break;
            }
            self.end = true; // unless there is another member
            let (_, body) = gzip_header(&rest[8..])?;
            self.end = false;
            self.d = Inflate::new(body);
            self.crc.reset();
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn gz(b: &[u8]) -> Vec<u8> {
        let mut w = flate2::GzBuilder::new()
            .filename("a.txt")
            .write(Vec::new(), flate2::Compression::default());
        w.write_all(b).unwrap();
        w.finish().unwrap()
    }

    fn all(mut r: impl Read) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let ok = r.read_to_end(&mut out).is_ok();
        (out, ok)
    }

    #[test]
    fn broken_data_is_read_up_to_the_error() {
        let text: Vec<u8> = (0..50_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let whole = gz(&text);
        assert_eq!(Gzip::new(&whole).unwrap().1, "a.txt");
        assert_eq!(all(Gzip::new(&whole).unwrap().0), (text.clone(), true));
        let two = [whole.clone(), whole.clone()].concat();
        assert_eq!(all(Gzip::new(&two).unwrap().0).0.len(), 2 * text.len());
        let mut junk = whole.clone();
        junk.extend(b"junk after the data");
        assert_eq!(all(Gzip::new(&junk).unwrap().0), (text.clone(), false));
        let (part, ok) = all(Gzip::new(&whole[..whole.len() / 2]).unwrap().0);
        assert!(!ok && part.len() > text.len() / 3 && text.starts_with(&part));
        let mut sum = whole.clone();
        let n = sum.len();
        sum[n - 8] ^= 1;
        assert_eq!(all(Gzip::new(&sum).unwrap().0), (text.clone(), false));

        let mut w = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
        w.write_all(&text).unwrap();
        let mut z = w.finish().unwrap();
        assert_eq!(all(Zlib::new(&z[..]).unwrap()), (text.clone(), true));
        assert_eq!(all(Zlib::new(&z[..z.len() - 1]).unwrap()), (text, false));
        z[0] = 0;
        assert!(Zlib::new(&z[..]).is_err());
    }
}
