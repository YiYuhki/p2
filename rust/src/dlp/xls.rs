//! The cells of an old Excel workbook (.xls, BIFF 5 and 8), row by row as they
//! are displayed: [`super::ole::strings`] finds the text in it, but numbers
//! are stored in binary, and the headings of a table are apart from its cells.
//! ([MS-XLS], https://learn.microsoft.com/openspecs/office_file_formats/ms-xls)

use super::extract::{MAX_PAD_CELLS, MAX_SHARED_CELL, XML_CHUNK};
use super::scan::{CELL, TABLE};

const FORMULA: u16 = 0x0006;
const EOF: u16 = 0x000A;
const FILE_PASS: u16 = 0x002F;
const CONTINUE: u16 = 0x003C;
const CODE_PAGE: u16 = 0x0042;
const MUL_RK: u16 = 0x00BD;
const RICH_LABEL: u16 = 0x00D6;
const STRING_TABLE: u16 = 0x00FC;
const SHARED_LABEL: u16 = 0x00FD;
const NUMBER: u16 = 0x0203;
const LABEL: u16 = 0x0204;
const FORMULA_STRING: u16 = 0x0207;
const RK: u16 = 0x027E;
const START: u16 = 0x0809;

/// A stream of a compound file that holds a workbook.
pub(super) fn is_workbook(key: &str) -> bool {
    let name = key.rsplit('/').next().unwrap_or(key);
    name.eq_ignore_ascii_case("Workbook") || name.eq_ignore_ascii_case("Book")
}

/// The records of a stream: their kind, data, and where the next one is.
fn record(b: &[u8], at: usize) -> Option<(u16, &[u8], usize)> {
    let h = b.get(at..at + 4)?;
    let end = at + 4 + usize::from(le16(h, 2));
    // (The last one may be cut short.)
    let data = &b[at + 4..end.min(b.len())];
    Some((le16(h, 0), data, end))
}

fn le16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

/// The workbook needs a password.
pub(super) fn is_encrypted(b: &[u8]) -> bool {
    let mut at = 0;
    while let Some((kind, _, next)) = record(b, at) {
        match kind {
            FILE_PASS => return true,
            // (It stands before the first of these.)
            EOF | CODE_PAGE => return false,
            _ => at = next,
        }
    }
    false
}

/// Takes the text of a workbook.
pub(super) struct Out<'a> {
    /// Receives it in pieces; false ends the reading.
    pub emit: &'a mut dyn FnMut(&str) -> bool,
    /// Whether so many bytes may be added that are not in the file.
    pub expand: &'a mut dyn FnMut(usize) -> bool,
}

struct Writer<'a, 'o> {
    out: &'o mut Out<'a>,
    buf: String,
    /// Where the next cell is written.
    row: u16,
    col: u16,
    /// A formula waits for its string.
    waits: bool,
}

/// Writes every cell of the sheets, with a boundary after it. Long strings are
/// written once.
pub(super) fn read(b: &[u8], out: &mut Out<'_>) {
    let mut w = Writer {
        out,
        buf: String::new(),
        row: 0,
        col: 0,
        waits: false,
    };
    let mut table = Strings::default();
    let (mut wide, mut page) = (true, encoding_rs::WINDOWS_1252);
    let mut at = 0;
    while let Some((kind, d, next)) = record(b, at) {
        let here = at;
        at = next;
        let cell = || (d.len() >= 6).then(|| (le16(d, 0), le16(d, 2)));
        match kind {
            START if d.len() >= 2 => {
                wide = le16(d, 0) >= 0x0600;
                w.settle();
                w.buf.push('\n');
                w.buf.push(TABLE);
                (w.row, w.col) = (0, 0);
            }
            CODE_PAGE if d.len() >= 2 => {
                page = match le16(d, 0) {
                    932 => encoding_rs::SHIFT_JIS,
                    936 => encoding_rs::GBK,
                    949 => encoding_rs::EUC_KR,
                    950 => encoding_rs::BIG5,
                    1250 => encoding_rs::WINDOWS_1250,
                    1251 => encoding_rs::WINDOWS_1251,
                    _ => encoding_rs::WINDOWS_1252,
                };
            }
            STRING_TABLE => at = table.read(b, here),
            SHARED_LABEL => {
                let (Some((row, col)), Some(i)) = (cell(), d.get(6..10)) else {
                    continue;
                };
                w.at(row, col);
                let i = u32::from_le_bytes([i[0], i[1], i[2], i[3]]) as usize;
                if let Some(s) = table.take(i) {
                    if (w.out.expand)(s.len()) {
                        w.buf.push_str(s);
                    }
                }
                w.end();
            }
            NUMBER | FORMULA => {
                let (Some((row, col)), Some(v)) = (cell(), d.get(6..14)) else {
                    continue;
                };
                w.at(row, col);
                let v = <[u8; 8]>::try_from(v).unwrap_or_default();
                if kind == FORMULA && v[6..] == [0xff, 0xff] {
                    // Text (which follows), a truth value, an error or none.
                    w.waits = v[0] == 0;
                } else {
                    w.number(f64::from_le_bytes(v));
                }
                if !w.waits {
                    w.end();
                }
            }
            RK | MUL_RK => {
                let Some((row, first)) = cell() else {
                    continue;
                };
                // (One, or several with the last column behind them.)
                for (i, c) in d[4..].chunks_exact(6).enumerate() {
                    w.at(row, first.saturating_add(i as u16));
                    w.number(rk([c[2], c[3], c[4], c[5]]));
                    w.end();
                }
            }
            LABEL | RICH_LABEL => {
                if let Some((row, col)) = cell() {
                    w.at(row, col);
                    clean(&mut w.buf, &text(&d[6..], wide, page));
                    w.end();
                }
            }
            FORMULA_STRING if std::mem::take(&mut w.waits) => {
                clean(&mut w.buf, &text(d, wide, page));
                w.end();
            }
            _ => {}
        }
        if w.buf.len() >= XML_CHUNK && !w.waits && !w.flush() {
            return;
        }
    }
    w.settle();
    w.flush();
}

impl Writer<'_, '_> {
    /// Goes to a cell.
    fn at(&mut self, row: u16, col: u16) {
        self.settle();
        if row != self.row || col < self.col {
            self.buf.push('\n');
            (self.row, self.col) = (row, 0);
        }
        let gap = usize::from(col - self.col);
        if gap > 0 && gap <= MAX_PAD_CELLS && (self.out.expand)(gap) {
            self.buf.extend(std::iter::repeat_n(CELL, gap));
        }
        self.col = col;
    }

    fn end(&mut self) {
        self.buf.push(CELL);
        self.col = self.col.saturating_add(1);
    }

    /// Ends the cell of a formula whose string is not there.
    fn settle(&mut self) {
        if std::mem::take(&mut self.waits) {
            self.end();
        }
    }

    /// As a sheet of .xlsx has it: all digits, without a format.
    fn number(&mut self, v: f64) {
        use std::fmt::Write;
        let _ = match v.abs() {
            0.0 | 1e-9..1e17 => write!(self.buf, "{v}"),
            _ => write!(self.buf, "{v:e}"),
        };
    }

    fn flush(&mut self) -> bool {
        let more = self.buf.is_empty() || (self.out.emit)(&self.buf);
        self.buf.clear();
        more
    }
}

/// A number in 30 bits: whole or the upper half of a float, and maybe
/// hundredths.
fn rk(b: [u8; 4]) -> f64 {
    let n = u32::from_le_bytes(b);
    let v = if n & 2 != 0 {
        f64::from(n as i32 >> 2)
    } else {
        f64::from_bits(u64::from(n & !3) << 32)
    };
    if n & 1 != 0 {
        v / 100.0
    } else {
        v
    }
}

/// A string with its length before it: of a record of BIFF 8 (`wide`), in
/// UTF-16 or Latin-1, or of BIFF 5, in the code page of the file.
fn text(d: &[u8], wide: bool, page: &'static encoding_rs::Encoding) -> String {
    if d.len() < 3 {
        return String::new();
    }
    let n = usize::from(le16(d, 0));
    let cut = |b: &[u8], n: usize| b.len().min(n);
    if !wide {
        let b = &d[2..];
        return page
            .decode_without_bom_handling(&b[..cut(b, n)])
            .0
            .into_owned();
    }
    let mut out = String::new();
    let b = &d[3..];
    let size = if d[2] & 1 != 0 { 2 * n } else { n };
    characters(&mut out, &b[..cut(b, size)], d[2] & 1 != 0);
    out
}

fn characters(out: &mut String, b: &[u8], utf16: bool) {
    if utf16 {
        let units = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
        out.extend(char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')));
    } else {
        out.extend(b.iter().map(|&c| char::from(c)));
    }
}

/// Appends the text of a cell; nothing in it ends the cell or the row.
fn clean(out: &mut String, s: &str) {
    out.extend(s.chars().map(|c| match c {
        '\n' | '\r' | '\t' => '\u{0B}',
        '\0'..='\x1f' | '\u{FDD0}'..='\u{FDEF}' => ' ',
        c => c,
    }));
}

/// The string table of a workbook, in one buffer.
#[derive(Default)]
struct Strings {
    data: String,
    /// The end of each string in `data`, and that a long one was used.
    ends: Vec<(u32, bool)>,
}

impl Strings {
    /// The text for a cell: long strings only the first time.
    fn take(&mut self, i: usize) -> Option<&str> {
        let start = i
            .checked_sub(1)
            .map_or(Some(0), |p| self.ends.get(p).map(|e| e.0 as usize))?;
        let (end, used) = self.ends.get_mut(i)?;
        let s = &self.data[start..*end as usize];
        if s.len() > MAX_SHARED_CELL && std::mem::replace(used, true) {
            return None;
        }
        Some(s)
    }

    /// Reads the table at `at` and what continues it. Returns where the next
    /// record is.
    fn read(&mut self, b: &[u8], at: usize) -> usize {
        let Some((_, d, next)) = record(b, at) else {
            return b.len();
        };
        // (How many there are is in the first 8 bytes.)
        let mut p = Parts {
            b,
            left: d.get(8..).unwrap_or(&[]),
            next,
        };
        let mut s = String::new();
        while let Some(n) = p.le16() {
            let Some(flags) = p.byte() else { break };
            let runs = if flags & 8 != 0 { p.le16() } else { Some(0) };
            let extra = if flags & 4 != 0 {
                p.le16().zip(p.le16())
            } else {
                Some((0, 0))
            };
            let (Some(runs), Some((low, high))) = (runs, extra) else {
                break;
            };
            let (mut n, mut utf16) = (usize::from(n), flags & 1 != 0);
            s.clear();
            while n > 0 {
                let size = if utf16 { 2 } else { 1 };
                let b = &p.left[..p.left.len().min(n * size)];
                characters(&mut s, b, utf16);
                n -= b.len().div_ceil(size);
                p.left = &p.left[b.len()..];
                if n > 0 {
                    // What continues it says again how it is stored.
                    let more = p.part() && !p.left.is_empty();
                    if !more {
                        break;
                    }
                    utf16 = p.left[0] & 1 != 0;
                    p.left = &p.left[1..];
                }
            }
            clean(&mut self.data, &s);
            self.ends.push((self.data.len() as u32, false));
            p.skip(4 * usize::from(runs) + (usize::from(high) << 16 | usize::from(low)));
        }
        while p.part() {}
        p.next
    }
}

/// Reads across the records that continue one.
struct Parts<'a> {
    b: &'a [u8],
    left: &'a [u8],
    next: usize,
}

impl Parts<'_> {
    /// Goes on in the next record, if it continues this one.
    fn part(&mut self) -> bool {
        match record(self.b, self.next) {
            Some((CONTINUE, d, next)) => {
                (self.left, self.next) = (d, next);
                true
            }
            _ => false,
        }
    }

    fn byte(&mut self) -> Option<u8> {
        while self.left.is_empty() {
            if !self.part() {
                return None;
            }
        }
        let (&c, rest) = self.left.split_first()?;
        self.left = rest;
        Some(c)
    }

    fn le16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([self.byte()?, self.byte()?]))
    }

    fn skip(&mut self, mut n: usize) {
        while n > self.left.len() {
            n -= self.left.len();
            self.left = &[];
            if !self.part() {
                return;
            }
        }
        self.left = &self.left[n..];
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn record(kind: u16, data: &[u8]) -> Vec<u8> {
        [
            &kind.to_le_bytes(),
            &(data.len() as u16).to_le_bytes(),
            data,
        ]
        .concat()
    }

    /// A record of the cell at `row` and `col`.
    pub(crate) fn cell(kind: u16, row: u16, col: u16, data: &[u8]) -> Vec<u8> {
        let head = [row.to_le_bytes(), col.to_le_bytes(), [0; 2]].concat();
        record(kind, &[&head, data].concat())
    }

    fn utf16(s: &str) -> Vec<u8> {
        let u: Vec<u16> = s.encode_utf16().collect();
        let mut b = (u.len() as u16).to_le_bytes().to_vec();
        b.push(1);
        b.extend(u.iter().flat_map(|c| c.to_le_bytes()));
        b
    }

    pub(crate) fn start() -> Vec<u8> {
        record(START, &[0, 6, 5, 0])
    }

    /// The table of strings.
    pub(crate) fn strings(s: &[&str]) -> Vec<u8> {
        let all: Vec<u8> = s.iter().flat_map(|s| utf16(s)).collect();
        record(STRING_TABLE, &[&[0; 8][..], &all].concat())
    }

    pub(crate) fn shared(row: u16, col: u16, i: u32) -> Vec<u8> {
        cell(SHARED_LABEL, row, col, &i.to_le_bytes())
    }

    pub(crate) fn number(row: u16, col: u16, v: f64) -> Vec<u8> {
        cell(NUMBER, row, col, &v.to_le_bytes())
    }

    /// The text, with | for the end of a cell and # for that of a table.
    fn text(b: &[u8]) -> String {
        let mut out = String::new();
        read(
            b,
            &mut Out {
                emit: &mut |t| {
                    out.push_str(t);
                    true
                },
                expand: &mut |_| true,
            },
        );
        out.replace(CELL, "|").replace(TABLE, "#")
    }

    #[test]
    fn cells_are_read_as_displayed() {
        let long = "가".repeat(40);
        let formula = |row, col, v: [u8; 8]| cell(FORMULA, row, col, &[&v[..], &[0; 8]].concat());
        let b = [
            start(),
            strings(&["성명", "주민\n번호", &long]),
            record(EOF, &[]),
            start(),
            shared(0, 0, 0),
            shared(0, 1, 1),
            shared(0, 2, 9),
            // A gap, and each way to store a number.
            number(1, 1, 9001011234568.0),
            cell(RK, 1, 2, &(1234 << 2 | 3u32).to_le_bytes()),
            cell(
                MUL_RK,
                2,
                0,
                &[
                    &(7 << 2 | 2u32).to_le_bytes()[..],
                    &[0, 0],
                    &((1.5f64.to_bits() >> 32) as u32).to_le_bytes(),
                    &[1, 0],
                ]
                .concat(),
            ),
            formula(3, 0, 0.25f64.to_le_bytes()),
            formula(3, 1, [0, 0, 0, 0, 0, 0, 0xff, 0xff]),
            record(0x04BC, &[0; 8]),
            record(FORMULA_STRING, &utf16("ab")),
            // (One without its string, and a truth value.)
            formula(3, 2, [0, 0, 0, 0, 0, 0, 0xff, 0xff]),
            formula(3, 3, [1, 0, 1, 0, 0, 0, 0xff, 0xff]),
            number(3, 4, 1e300),
            shared(4, 0, 2),
            shared(5, 0, 2),
            cell(LABEL, 5, 1, &[2, 0, 0, b'x', b'y']),
        ]
        .concat();
        assert_eq!(
            text(&b),
            format!(
                "\n#\n#성명|주민\u{0B}번호||\n|9001011234568|12.34|\n7|1.5|\n0.25|ab|||1e300|\n{long}|\n|xy|"
            )
        );
        // Cut anywhere, it is read up to there.
        for n in 0..b.len() {
            text(&b[..n]);
        }
    }

    #[test]
    fn strings_go_on_in_the_next_record() {
        // In UTF-16 up to here, then in Latin-1; with runs and extra data.
        let mut first = vec![0; 8];
        first.extend([14, 0, 1 | 8 | 4, 1, 0, 3, 0, 0, 0]);
        first.extend("900101".encode_utf16().flat_map(u16::to_le_bytes));
        let b = [
            start(),
            record(STRING_TABLE, &first),
            record(CONTINUE, b"\0-1234568\x01\x02"),
            record(CONTINUE, b"\x03\x04abc\x02\0\0zz"),
            shared(0, 0, 0),
            shared(0, 1, 1),
        ]
        .concat();
        assert_eq!(text(&b), "\n#900101-1234568|zz|");
    }

    #[test]
    fn older_files_have_a_code_page() {
        let b = [
            record(START, &[0, 5, 5, 0]),
            record(CODE_PAGE, &949u16.to_le_bytes()),
            cell(LABEL, 0, 0, b"\x04\0\xb0\xa1\xb3\xaa"),
        ]
        .concat();
        assert_eq!(text(&b), "\n#가나|");
        assert!(!is_encrypted(&b));
        let locked = [start(), record(FILE_PASS, &[0; 6])].concat();
        assert!(is_encrypted(&locked) && !is_encrypted(&start()));
    }
}
