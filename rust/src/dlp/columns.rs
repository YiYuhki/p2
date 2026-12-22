//! Reads a location's text as tables, line by line, to use what a column's
//! header says about the values far below it: mobile numbers that a
//! spreadsheet stripped of their leading 0 ("1020003000"), accounts and
//! licence numbers, and reference numbers that only look like accounts. The
//! Go `internal/dlp/columns.go` is the same.

use std::collections::HashSet;

use super::context::{is_ref_label, split_label};
use super::scan::CELL;

const SEP: u8 = CELL as u8;
const MAX_LINE: usize = 4096;
const MAX_COLS: usize = 64;
const MAX_HEADER_CELL: usize = 60;
/// Consecutive rows holding exactly one 10-digit mobile number, in the same
/// column, that count without a phone header.
const MIN_BARE_RUN: usize = 10;
/// Digits from which a cell is data, not a header.
const LONG_NUMBER: usize = 7;
/// Values remembered per kind of column.
const MAX_VALUES: usize = 1 << 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Header {
    Phone,
    /// An account or licence number.
    Number,
    Ref,
    /// Rules the others out.
    Other,
    None,
}

#[derive(Clone, Copy, Default)]
struct TableHead {
    active: bool,
    rows: bool,
    /// 0: a single column.
    delim: u8,
    phone: u64,
    number: u64,
    refs: u64,
}

/// Fed the text in order, each byte once; keeps one line.
#[derive(Default)]
pub(super) struct ColumnScan {
    /// Mobile numbers found, without their leading 0 (each at most once).
    pub phones: HashSet<String>,
    /// Values (as written) of account and licence columns.
    pub headed: HashSet<String>,
    /// Values of reference columns.
    pub refs: HashSet<String>,

    line: Vec<u8>,
    /// The line is over [`MAX_LINE`]: not a table row.
    long: bool,
    pending_nl: bool,
    head: TableHead,
    /// Lines in another layout since the last row.
    misses: usize,
    /// The last line without long numbers, and its delimiter.
    label: Vec<u8>,
    label_delim: u8,
    /// Reused for the cells of a line.
    cells: Vec<(usize, usize)>,
    /// Headerless candidates not reported yet.
    run: Vec<String>,
    run_n: usize,
    run_col: usize,
    run_delim: u8,
    run_reject: bool,
}

impl ColumnScan {
    pub fn feed(&mut self, s: &str) {
        let mut b = s.as_bytes();
        while let Some(&c) = b.first() {
            if self.pending_nl {
                // A paragraph end inside a table cell ("x\n" + CELL) does
                // not end the row; one after a cell does.
                self.pending_nl = false;
                if c != SEP || self.line.last().map_or(true, |&l| l == SEP) {
                    self.end_line();
                }
            }
            if c == b'\n' {
                self.pending_nl = true;
                b = &b[1..];
                continue;
            }
            let j = b.iter().position(|&x| x == b'\n').unwrap_or(b.len());
            if self.line.len() + j <= MAX_LINE {
                self.line.extend_from_slice(&b[..j]);
            } else {
                self.long = true;
            }
            b = &b[j..];
        }
    }

    pub fn finish(&mut self) {
        self.end_line();
    }

    fn end_line(&mut self) {
        let mut line = std::mem::take(&mut self.line);
        let mut cells = std::mem::take(&mut self.cells);
        self.table_line(&line, &mut cells);
        self.cells = cells;
        line.clear();
        self.line = line;
        self.long = false;
    }

    fn reset_run(&mut self) {
        self.run_n = 0;
        self.run.clear();
    }

    fn table_line(&mut self, line: &[u8], cells: &mut Vec<(usize, usize)>) {
        if self.long {
            return self.reset_run();
        }
        let end = line.iter().rposition(|&c| c != b'\r').map_or(0, |i| i + 1);
        let line = &line[..end];
        if line.iter().all(|c| b" \t\r\x1f".contains(c)) {
            return;
        }
        let delim = self.delimiter(line);
        split(line, delim, cells);
        if self.head.active && delim != self.head.delim {
            self.misses += 1;
            if self.misses > 3 {
                self.head = TableHead::default();
            }
        }
        if !cells
            .iter()
            .any(|&(a, b)| digit_count(&line[a..b]) >= LONG_NUMBER)
        {
            self.header(line, cells, delim);
            return self.reset_run();
        }
        let head = if self.head.active && delim == self.head.delim {
            self.misses = 0;
            self.head.rows = true;
            self.head
        } else {
            TableHead::default()
        };
        let mut bare = None;
        let (mut bare_n, mut used) = (0, false);
        for (i, &(a, b)) in cells.iter().enumerate() {
            let cell = &line[a..b];
            let bit = 1u64 << i;
            if is_bare_mobile(cell) {
                if head.phone & bit != 0 {
                    self.phone(&text(cell));
                    used = true;
                } else if (head.refs | head.number) & bit == 0 && cell[2] >= b'2' {
                    // 010-0... and 010-1... are not assigned; ids are often
                    // 1000000001.
                    bare = Some(i);
                    bare_n += 1;
                }
            } else if is_dashed_number(cell) {
                if head.refs & bit != 0 {
                    if self.refs.len() < MAX_VALUES {
                        self.refs.insert(text(cell));
                    }
                } else if head.number & bit != 0 && self.headed.len() < MAX_VALUES {
                    self.headed.insert(text(cell));
                }
            }
        }
        let col = match bare {
            Some(i) if !used && bare_n == 1 => i,
            _ => return self.reset_run(),
        };
        if self.run_n == 0 || self.run_col != col || self.run_delim != delim {
            self.reset_run();
            self.run_col = col;
            self.run_delim = delim;
            self.run_reject = self.label_rejects(col, delim);
        }
        self.run_n += 1;
        if self.run_reject {
            return;
        }
        let (a, b) = cells[col];
        self.run.push(text(&line[a..b]));
        if self.run_n >= MIN_BARE_RUN {
            for v in std::mem::take(&mut self.run) {
                self.phone(&v);
            }
        }
    }

    fn phone(&mut self, v: &str) {
        if self.phones.len() < MAX_VALUES {
            self.phones.insert(v.to_string());
        }
    }

    /// Records the columns a line without long numbers names.
    fn header(&mut self, line: &[u8], cells: &[(usize, usize)], delim: u8) {
        self.label.clear();
        self.label.extend_from_slice(line);
        self.label_delim = delim;
        let mut next = TableHead {
            active: true,
            delim,
            ..Default::default()
        };
        if self.head.active && self.head.rows && delim == self.head.delim {
            next = self.head; // a row without numbers, or a header further down
        }
        let mut named = false;
        for (i, &(a, b)) in cells.iter().enumerate() {
            let k = header_kind(&line[a..b]);
            if k == Header::None {
                continue;
            }
            let bit = 1u64 << i;
            next.phone &= !bit;
            next.number &= !bit;
            next.refs &= !bit;
            named |= k != Header::Other;
            match k {
                Header::Phone => next.phone |= bit,
                Header::Number => next.number |= bit,
                Header::Ref => next.refs |= bit,
                Header::Other | Header::None => {}
            }
        }
        if named || next.rows {
            self.head = next;
            self.misses = 0;
        }
    }

    fn label_rejects(&self, col: usize, delim: u8) -> bool {
        if self.label.is_empty() || self.label_delim != delim {
            return false;
        }
        let mut cells = Vec::new();
        split(&self.label, delim, &mut cells);
        cells.get(col).is_some_and(|&(a, b)| {
            !matches!(header_kind(&self.label[a..b]), Header::None | Header::Phone)
        })
    }

    fn delimiter(&self, line: &[u8]) -> u8 {
        for d in [SEP, b'\t'] {
            if line.contains(&d) {
                return d;
            }
        }
        let h = &self.head;
        if h.active && (h.delim == 0 || line.contains(&h.delim)) {
            return h.delim;
        }
        let (mut best, mut best_n) = (0, 0);
        for d in *b",;|" {
            let n = line.iter().filter(|&&c| c == d).count();
            if n > best_n {
                (best, best_n) = (d, n);
            }
        }
        best
    }
}

fn text(cell: &[u8]) -> String {
    String::from_utf8_lossy(cell).into_owned()
}

/// Sets `cells` to the ranges of the trimmed cells of a line, without their
/// quotes (a delimiter inside "..." does not split).
fn split(line: &[u8], delim: u8, cells: &mut Vec<(usize, usize)>) {
    const SET: &[u8] = b" \r\"'";
    cells.clear();
    let mut add = |mut a: usize, mut b: usize| {
        while a < b && SET.contains(&line[a]) {
            a += 1;
        }
        while a < b && SET.contains(&line[b - 1]) {
            b -= 1;
        }
        cells.push((a, b));
        cells.len() == MAX_COLS
    };
    let mut start = 0;
    if delim != 0 {
        let quotes = delim == b',' || delim == b';';
        let mut quoted = false;
        for (i, &b) in line.iter().enumerate() {
            if quotes && b == b'"' {
                quoted = !quoted && line[start..i].iter().all(|&c| c == b' ');
            } else if b == delim && !quoted {
                if add(start, i) {
                    return;
                }
                start = i + 1;
            }
        }
    }
    add(start, line.len());
}

fn digit_count(b: &[u8]) -> usize {
    b.iter().filter(|c| c.is_ascii_digit()).count()
}

/// A mobile number without its leading 0.
fn is_bare_mobile(b: &[u8]) -> bool {
    b.len() == 10 && b.starts_with(b"10") && digit_count(b) == 10
}

fn is_dashed_number(b: &[u8]) -> bool {
    let n = digit_count(b);
    n >= 10 && b.len() <= 24 && n < b.len() && b.iter().all(|&c| c == b'-' || c.is_ascii_digit())
}

const PHONE_HEADERS: &[&str] = &[
    "전화",
    "휴대폰",
    "핸드폰",
    "연락처",
    "연락 처",
    "모바일",
    "폰번호",
    "손전화",
    "phone",
    "mobile",
];
const PHONE_WORDS: &[&str] = &["tel", "telno", "hp", "hpno", "cell", "cellular", "contact"];
/// Columns of ids and amounts.
const OTHER_HEADERS: &[&str] = &[
    "요금",
    "비용",
    "통신비",
    "금액",
    "합계",
    "매출",
    "잔액",
    "단가",
    "가격",
    "수량",
    "건수",
    "모델",
    "기종",
    "코드",
    "사번",
    "주문",
    "송장",
    "상품",
    "제품",
    "품목",
    "자재",
    "거래",
    "고객번호",
    "회원번호",
    "관리번호",
    "문서번호",
    "접수번호",
    "일련",
    "사업자",
    "headphone",
    "earphone",
    "microphone",
];
const OTHER_WORDS: &[&str] = &[
    "id",
    "ids",
    "order",
    "invoice",
    "amount",
    "total",
    "price",
    "code",
    "sku",
    "item",
    "ref",
    "reference",
    "serial",
    "tracking",
    "cost",
    "costs",
    "charge",
    "charges",
    "fee",
    "fees",
    "sales",
    "revenue",
    "count",
    "qty",
    "quantity",
    "balance",
    "model",
    "sum",
];
const NUMBER_HEADERS: &[&str] = &[
    "계좌",
    "통장",
    "면허",
    "account no",
    "account number",
    "bank account",
    "acct",
    "licence",
    "license",
];

/// What a header cell announces.
fn header_kind(cell: &[u8]) -> Header {
    if cell.is_empty()
        || cell.len() > MAX_HEADER_CELL
        || digit_count(cell) > 2
        || cell.contains(&b'@')
    {
        return Header::None;
    }
    let mut s = text(cell);
    s.make_ascii_lowercase();
    let has = |subs: &[&str], words: &[&str]| {
        subs.iter().any(|w| s.contains(w))
            // "H.P." is one word, "order_id" two.
            || (!words.is_empty()
                && s.replace('.', "")
                    .split(|c: char| !c.is_ascii_lowercase())
                    .any(|f| words.contains(&f)))
    };
    let (label, numbered) = split_label(&s);
    if has(NUMBER_HEADERS, &[]) {
        Header::Number
    } else if is_ref_label(label, numbered) {
        Header::Ref
    } else if has(OTHER_HEADERS, OTHER_WORDS) {
        Header::Other
    } else if has(PHONE_HEADERS, PHONE_WORDS) {
        Header::Phone
    } else {
        Header::None
    }
}
