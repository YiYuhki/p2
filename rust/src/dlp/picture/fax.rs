//! CCITT fax data (Group 3 1-D and Group 4), after golang.org/x/image/ccitt
//! (BSD licence, The Go Authors): what the Go gateway reads scanned pages
//! with.

use super::fax_codes::{BLACK, MODES, WHITE};

#[derive(Clone, Copy, PartialEq)]
pub(in crate::dlp) enum Group {
    G3,
    G4,
}

pub(in crate::dlp) struct Options {
    pub group: Group,
    /// The least significant bit comes first.
    pub lsb: bool,
    /// Rows start at byte boundaries.
    pub align: bool,
}

/// The longest row.
const MAX_WIDTH: usize = 1 << 20;

struct Bits<'a> {
    b: &'a [u8],
    lsb: bool,
    /// The next bit.
    at: usize,
}

/// What was read is no fax data.
#[derive(Debug, PartialEq)]
enum Bad {
    Data,
    /// No end of line here (the position stays).
    NoEol,
}

impl Bits<'_> {
    fn next(&mut self) -> Option<usize> {
        let c = *self.b.get(self.at / 8)?;
        let c = if self.lsb { c.reverse_bits() } else { c };
        let bit = c >> (7 - self.at % 8) & 1;
        self.at += 1;
        Some(bit.into())
    }

    fn code(&mut self, tree: &[[i16; 2]]) -> Result<usize, Bad> {
        let mut state = 1;
        loop {
            let bit = self.next().ok_or(Bad::Data)?;
            match tree[state][bit] {
                0 => return Err(Bad::Data),
                n if n < 0 => return Ok(!n as usize),
                n => state = n as usize,
            }
        }
    }

    /// The end of a line: 11 zeros and a one.
    fn eol(&mut self) -> Result<(), Bad> {
        let start = self.at;
        for i in 0..12 {
            if self.next() != Some(usize::from(i == 11)) {
                self.at = start;
                return Err(Bad::NoEol);
            }
        }
        Ok(())
    }
}

struct Page<'a, 'p> {
    bits: Bits<'a>,
    o: &'a Options,
    /// The row before, and this one: a byte for each pixel, 0xff is white.
    prev: Option<&'p [u8]>,
    curr: &'p mut [u8],
    /// How much of `curr` is done.
    at: usize,
    start: bool,
    white: bool,
    /// The end marks are missing after the last row (some programs leave them
    /// out).
    truncated: bool,
}

impl Page<'_, '_> {
    fn pen(&self) -> u8 {
        if self.white {
            0xff
        } else {
            0
        }
    }

    fn fill(&mut self, to: usize) -> Result<(), Bad> {
        let pen = self.pen();
        let run = self.curr.get_mut(self.at..to).ok_or(Bad::Data)?;
        run.fill(pen);
        self.at = to;
        Ok(())
    }

    fn run(&mut self) -> Result<(), Bad> {
        let tree = if self.white { WHITE } else { BLACK };
        let mut total = 0;
        loop {
            let n = self.bits.code(tree)?;
            total += n;
            if total > MAX_WIDTH {
                return Err(Bad::Data);
            }
            if n < 64 {
                break;
            }
        }
        self.fill(self.at + total)?;
        self.white = !self.white;
        Ok(())
    }

    /// The first pixel of the row before, right of the current one, that
    /// begins a run of the other colour (b1), or the one after that run (b2).
    fn change(&self, second: bool) -> usize {
        let width = self.curr.len();
        let Some(prev) = self.prev else {
            return width;
        };
        let skip = |from: usize, colour: u8| {
            let run = prev[from..].iter().take_while(|&&c| c == colour).count();
            from + run
        };
        let pen = self.pen();
        let mut i = self.at;
        if self.start {
            i = skip(i, 0xff);
            return if second { skip(i, 0) } else { i };
        }
        i = skip(skip(i, !pen), pen);
        if second {
            skip(i, !pen)
        } else {
            i
        }
    }

    fn row(&mut self, last: bool) -> Result<(), Bad> {
        (self.at, self.start, self.white) = (0, true, true);
        if self.o.align {
            self.bits.at = self.bits.at.next_multiple_of(8);
        }
        while self.at < self.curr.len() {
            if self.o.group == Group::G3 {
                self.run()?;
            } else {
                match self.bits.code(MODES)? {
                    0 => self.fill(self.change(true))?,
                    1 => {
                        self.run()?;
                        self.run()?;
                    }
                    m @ 2..=8 => {
                        // The change above, or up to three to the side.
                        let by = [0, 1, 2, 3, -1, -2, -3][m - 2];
                        let to = self.change(false).checked_add_signed(by);
                        self.fill(to.ok_or(Bad::Data)?)?;
                        self.white = !self.white;
                    }
                    _ => return Err(Bad::Data),
                }
            }
            self.start = false;
        }
        if self.o.group == Group::G3 {
            let eol = self.bits.eol();
            if last && eol.is_err() {
                self.truncated = true;
                return Ok(());
            }
            return eol;
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), Bad> {
        let mut left = 5; // one was read with the last row
        if self.o.group == Group::G3 {
            if self.truncated {
                return Ok(());
            }
        } else {
            if self.o.align {
                self.bits.at = self.bits.at.next_multiple_of(8);
            }
            if self.bits.eol().is_err() {
                return Ok(());
            }
            left = 1;
        }
        for _ in 0..left {
            self.bits.eol()?;
        }
        Ok(())
    }
}

/// Decodes a page of a known size: a byte for each pixel, 0xff is white.
pub(in crate::dlp) fn decode(
    b: &[u8],
    width: usize,
    height: usize,
    o: &Options,
) -> Option<Vec<u8>> {
    if width == 0 || width > MAX_WIDTH {
        return None;
    }
    let mut out = vec![0; width.checked_mul(height)?];
    let mut p = Page {
        bits: Bits {
            b,
            lsb: o.lsb,
            at: 0,
        },
        o,
        prev: None,
        curr: &mut [],
        at: 0,
        start: true,
        white: true,
        truncated: false,
    };
    if o.group == Group::G3 {
        p.bits.eol().ok()?;
    }
    for (y, row) in out.chunks_exact_mut(width).enumerate() {
        p.curr = row;
        p.row(y + 1 == height).ok()?;
        let done: &mut [u8] = std::mem::take(&mut p.curr);
        p.prev = Some(done);
    }
    p.finish().ok()?;
    Some(out)
}
