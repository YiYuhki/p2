//! Reads a location's text as tables, line by line, to use what a column's
//! header says about the values far below it: mobile numbers that a
//! spreadsheet stripped of their leading 0 ("1020003000"), accounts (also
//! written without hyphens) and licence numbers, resident numbers that could
//! be barcodes, and reference numbers that only look like accounts. The Go `internal/dlp/columns.go` is the same.
//!
//! A line with a single cell is a header only for the bare values right below
//! it (see [`ColumnScan::end_single`]): it may as well be a sentence or a
//! title.

use std::collections::HashSet;

use super::context::{ends_with_any, is_id_key, is_ref_label, mobile_key, split_ref_label};
use super::detectors::digits;
use super::scan::{CELL, JOINED};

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
    /// A resident number or birth date.
    Resident,
    Card,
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
    resident: u64,
    /// The `resident` columns that only name a birth date.
    birth: u64,
    card: u64,
    /// The `number` columns whose values may lack hyphens.
    account: u64,
    /// The `refs` columns named by a word like 계약서 or 참조 without
    /// "number".
    weak_refs: u64,
    /// The `weak_refs` columns that had a 13-digit value.
    valued: u64,
    /// Cells of the header.
    n: usize,
    /// The header line had one cell with text, and only bare values have
    /// followed it.
    single: bool,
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
    /// Accounts without hyphens, as written.
    pub accounts: HashSet<String>,
    /// Values of reference columns that are shaped like mobile numbers.
    pub ref_mobiles: HashSet<String>,
    /// 13-digit values (digits only) of resident number columns.
    pub residents: HashSet<String>,
    /// Card numbers (digits only) of card number columns.
    pub cards: HashSet<String>,
    /// 13-digit values (digits only) of reference columns.
    pub ref_residents: HashSet<String>,
    /// 13-19 digits without separators of columns of references and ids.
    pub ids: HashSet<String>,

    line: Vec<u8>,
    /// The line is over [`MAX_LINE`]: not a table row.
    long: bool,
    pending_nl: bool,
    head: TableHead,
    /// The columns whose header is the key of an id or a time ("order_id",
    /// "created_at"), and the delimiter of their table.
    id_cols: u64,
    id_delim: u8,
    /// A table starts, or a line without text came before.
    fresh: bool,
    blank: bool,
    /// Tables are marked, so blank lines separate none.
    marked: bool,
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

    /// A table or worksheet starts or ends here. What the headers of the last
    /// one exclude does not hold any more. What they find does until there is
    /// another header (some mails are a table for each row).
    pub fn table(&mut self) {
        self.pending_nl = false;
        self.end_line();
        self.end_exclusions();
        self.label.clear();
        if self.run_reject {
            self.reset_run();
        }
        (self.fresh, self.marked) = (true, true);
    }

    fn end_exclusions(&mut self) {
        (self.head.refs, self.head.weak_refs, self.id_cols) = (0, 0, 0);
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
            if self.head.single {
                self.head = TableHead::default();
            }
            return self.reset_run();
        }
        let end = line.iter().rposition(|&c| c != b'\r').map_or(0, |i| i + 1);
        let line = &line[..end];
        if line.iter().all(|c| b" \t\r\x1f".contains(c)) {
            self.blank |= !self.marked;
            return;
        }
        let delim = self.delimiter(line);
        split(line, delim, cells);
        let filled = filled(cells);
        let bare_line = filled == 1
            && cells
                .iter()
                .all(|&(a, b)| a == b || is_bare_value(&line[a..b]));
        if filled > 0 {
            self.end_single(delim, filled, bare_line);
        }
        let fresh = std::mem::take(&mut self.fresh);
        let blank = std::mem::take(&mut self.blank);
        if delim != self.id_delim {
            self.id_cols = 0;
        }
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
            if fresh && !bare_line {
                self.head = TableHead::default();
            } else if filled > 1 && (blank || self.heads_values(line, cells, delim)) {
                // Another table without a mark in between.
                self.end_exclusions();
            }
            if bare_line && delim == 0 {
                self.set_label(line, delim);
            } else {
                self.header(line, cells, delim, filled);
            }
            return self.reset_run();
        }
        if delim == 0 && !bare_line {
            self.label.clear(); // prose: the next lines have another heading
        }
        self.labelled_residents(line);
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
            let mut is_ref = head.refs & bit != 0;
            if head.weak_refs & bit != 0 {
                self.end_weak_ref(line, cells, i);
                is_ref = is_bare_value(cell) && !labelled_cell(line, &cells[..i]);
            }
            if is_ref {
                self.ref_numbers(cell);
            }
            if (is_ref || self.id_cols & bit != 0)
                && (13..=19).contains(&cell.len())
                && digit_count(cell) == cell.len()
            {
                add(&mut self.ids, text(cell));
            }
            if head.card & bit != 0 && (13..=19).contains(&digit_count(cell)) {
                add(&mut self.cards, digits(&text(cell)));
            }
            if head.account & bit != 0 && is_plain_account(cell) {
                add(&mut self.accounts, text(cell));
            } else if digit_count(cell) == 13
                && if cell.contains(&(JOINED as u8)) {
                    joined_resident(&head, i, cells.len())
                } else {
                    head.resident & bit != 0
                }
            {
                add(&mut self.residents, digits(&text(cell)));
            } else if is_bare_mobile(cell) {
                if head.phone & bit != 0 {
                    self.phone(&text(cell));
                    used = true;
                } else if !is_ref && head.number & bit == 0 && cell[2] >= b'2' {
                    // 010-0... and 010-1... are not assigned; ids are often
                    // 1000000001.
                    bare = Some(i);
                    bare_n += 1;
                }
            } else if is_ref && is_mobile_digits(cell) {
                add(&mut self.ref_mobiles, mobile_key(&text(cell)));
            } else if head.phone & bit != 0 && is_mobile_digits(cell) {
                self.phone(&text(cell)); // also when a reference column has it
            } else if is_dashed_number(cell) {
                if is_ref {
                    add(&mut self.refs, text(cell));
                } else if head.number & bit != 0 {
                    add(&mut self.headed, text(cell));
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

    /// Ends what a header of a single cell says once a line follows that is no
    /// bare value: the header was a sentence or a title ("붙임: 근로계약서"),
    /// or its values are over. `filled` is the number of cells with text. A
    /// row of several cells below a single header cell of a real table keeps
    /// what the header finds, not what it excludes.
    fn end_single(&mut self, delim: u8, filled: usize, bare: bool) {
        let h = &mut self.head;
        if !h.active || !h.single || bare && delim == h.delim {
            return;
        }
        if filled == 1 || h.delim == 0 || delim != h.delim {
            *h = TableHead::default();
        } else {
            (h.refs, h.weak_refs, h.single) = (0, 0, false);
        }
    }

    /// Ends a reference column at a cell of words: the columns of a form
    /// ("제출서류 | 근로계약서", "부서 | 영업팀") hold no references. A state in
    /// place of a number ("취소", "합계", "N/A") does not end it, except in what
    /// looks like a form: a word and the state, and no reference number yet.
    fn end_weak_ref(&mut self, line: &[u8], cells: &[(usize, usize)], i: usize) {
        let cell = |i: usize| &line[cells[i].0..cells[i].1];
        let bit = 1u64 << i;
        if self.head.weak_refs & bit == 0 {
            return;
        }
        if digit_count(cell(i)) == 13 && is_bare_value(cell(i)) {
            self.head.valued |= bit;
        }
        let form =
            self.head.valued & bit == 0 && i > 0 && filled(cells) == 2 && is_words(cell(i - 1));
        if is_words(cell(i)) && (form || !is_state(cell(i))) {
            self.head.refs &= !bit;
            self.head.weak_refs &= !bit;
        }
    }

    /// Records the resident numbers without a hyphen of a line that names
    /// them ("주민등록번호: 9001011234568"): the label wins over any
    /// reference column.
    fn labelled_residents(&mut self, line: &[u8]) {
        let run = |mut i: usize| {
            while line.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            i
        };
        let mut labelled = false;
        let mut i = 0;
        while i < line.len() {
            let a = i;
            i = run(a);
            if i == a {
                i += 1;
                continue;
            }
            let mut n = i - a;
            if n == 6 {
                let spaces = line[i..].iter().take(2).take_while(|&&c| c == b' ').count();
                let e = run(i + spaces);
                if spaces > 0 && e - i - spaces == 7 {
                    (n, i) = (13, e);
                }
            }
            if n != 13 {
                continue;
            }
            if !labelled && !names_resident_number(line) {
                return;
            }
            labelled = true;
            add(&mut self.residents, digits(&text(&line[a..i])));
        }
    }

    /// Records the 13-digit numbers of a reference cell ("2605123250001",
    /// "260512 3250001", "2605123250001-01").
    fn ref_numbers(&mut self, cell: &[u8]) {
        if digit_count(cell) == 13 {
            return add(&mut self.ref_residents, digits(&text(cell)));
        }
        for run in cell.split(|c| !c.is_ascii_digit()) {
            if run.len() == 13 {
                add(&mut self.ref_residents, text(run));
            }
        }
    }

    fn phone(&mut self, v: &str) {
        add(&mut self.phones, v.to_string());
    }

    fn set_label(&mut self, line: &[u8], delim: u8) {
        self.label.clear();
        self.label.extend_from_slice(line);
        self.label_delim = delim;
    }

    /// A line of words only, which announce personal data or are more or fewer
    /// than the header before: the header of another table.
    fn heads_values(&self, line: &[u8], cells: &[(usize, usize)], delim: u8) -> bool {
        self.head.rows
            && delim == self.head.delim
            && cells.iter().all(|&(a, b)| is_words(&line[a..b]))
            && (cells.len() != self.head.n
                || cells.iter().any(|&(a, b)| {
                    matches!(
                        header_kind(&line[a..b], true),
                        Header::Phone | Header::Number | Header::Resident | Header::Card
                    )
                }))
    }

    /// Records the columns a line without long numbers names.
    fn header(&mut self, line: &[u8], cells: &[(usize, usize)], delim: u8, filled: usize) {
        self.set_label(line, delim);
        if delim == self.head.delim {
            for i in 0..cells.len() {
                self.end_weak_ref(line, cells, i);
            }
        }
        self.id_header(line, cells, delim, filled);
        let mut next = TableHead {
            active: true,
            delim,
            single: filled == 1,
            n: cells.len(),
            ..Default::default()
        };
        if self.head.active && self.head.rows && delim == self.head.delim {
            next = self.head; // a row without numbers, or a header further down
        }
        let mut named = false;
        let strict = strict_header(delim, filled);
        for (i, &(a, b)) in cells.iter().enumerate() {
            let k = header_kind(&line[a..b], strict);
            if k == Header::None {
                continue;
            }
            if filled == 1 && next.rows && !next.single && matches!(k, Header::Ref | Header::Other)
            {
                continue; // a title or sentence within a table
            }
            let bit = 1u64 << i;
            if next.rows && next.refs & bit != 0 && is_state(&line[a..b]) {
                continue; // "합계" in place of a number
            }
            next.phone &= !bit;
            next.number &= !bit;
            next.refs &= !bit;
            next.resident &= !bit;
            next.birth &= !bit;
            next.card &= !bit;
            next.account &= !bit;
            next.weak_refs &= !bit;
            next.valued &= !bit;
            named |= k != Header::Other;
            match k {
                Header::Phone => next.phone |= bit,
                Header::Card => next.card |= bit,
                Header::Number => {
                    next.number |= bit;
                    if names_accounts(&line[a..b], delim) {
                        next.account |= bit;
                    }
                }
                Header::Ref => {
                    next.refs |= bit;
                    if header_kind(&line[a..b], true) != Header::Ref {
                        next.weak_refs |= bit;
                    }
                }
                Header::Resident => {
                    next.resident |= bit;
                    if !names_residents(&line[a..b]) {
                        next.birth |= bit;
                    }
                }
                Header::Other | Header::None => {}
            }
        }
        if named || next.rows {
            self.head = next;
            self.misses = 0;
        }
        if !named && delim == 0 {
            // Prose after the word: a number further down is not its value.
            self.head.account = 0;
        }
    }

    /// Records the columns of ids and times a line without long numbers names.
    fn id_header(&mut self, line: &[u8], cells: &[(usize, usize)], delim: u8, filled: usize) {
        let mut cols = 0;
        if filled > 1 {
            for (i, &(a, b)) in cells.iter().enumerate() {
                if a < b && is_id_key(&line[a..b]) {
                    cols |= 1u64 << i;
                }
            }
        }
        let strict = strict_header(delim, filled);
        let named = || {
            cells
                .iter()
                .any(|&(a, b)| header_kind(&line[a..b], strict) != Header::None)
        };
        if cols != 0 || self.id_cols != 0 && named() {
            (self.id_cols, self.id_delim) = (cols, delim);
        }
    }

    fn label_rejects(&self, col: usize, delim: u8) -> bool {
        if self.label.is_empty() || self.label_delim != delim {
            return false;
        }
        let mut cells = Vec::new();
        split(&self.label, delim, &mut cells);
        let filled = filled(&cells);
        cells.get(col).is_some_and(|&(a, b)| {
            let cell = &self.label[a..b];
            match header_kind(cell, strict_header(delim, filled)) {
                Header::None | Header::Phone | Header::Resident | Header::Card => false,
                Header::Other => filled > 1 || !is_sentence(&text(cell)),
                Header::Number | Header::Ref => true,
            }
        })
    }

    fn delimiter(&self, line: &[u8]) -> u8 {
        for d in [SEP, b'\t'] {
            if line.contains(&d) {
                return d;
            }
        }
        let h = &self.head;
        if h.active && h.delim != 0 && line.contains(&h.delim) {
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

fn add(set: &mut HashSet<String>, v: String) {
    if set.len() < MAX_VALUES {
        set.insert(v);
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
        // blank: only spaces since the start of the cell.
        let (mut quoted, mut blank) = (false, true);
        for (i, &b) in line.iter().enumerate() {
            if b == delim && !quoted {
                if add(start, i) {
                    return;
                }
                start = i + 1;
                blank = true;
                continue;
            }
            if quotes && b == b'"' {
                quoted = !quoted && blank;
            }
            blank &= b == b' ';
        }
    }
    add(start, line.len());
}

/// The number of cells with text.
fn filled(cells: &[(usize, usize)]) -> usize {
    cells.iter().filter(|(a, b)| a < b).count()
}

/// Whether the last of these cells with text says what the cell after them
/// is: a phone, an account, a licence or a resident number.
fn labelled_cell(line: &[u8], before: &[(usize, usize)]) -> bool {
    before.iter().rfind(|(a, b)| a < b).is_some_and(|&(a, b)| {
        matches!(
            header_kind(&line[a..b], true),
            Header::Phone | Header::Number | Header::Resident | Header::Card
        )
    })
}

/// Labels of a resident number, unlike 주민세 or 주민센터.
const RESIDENT_LABELS: &[&str] = &[
    "주민등록번호",
    "주민등록 번호",
    "주민번호",
    "주민 번호",
    "주민no",
    "외국인등록번호",
    "외국인 등록번호",
    "외국인등록 번호",
    "resident registration n",
    "alien registration n",
    "jumin",
];

fn names_resident_number(line: &[u8]) -> bool {
    let mut s = text(line);
    s.make_ascii_lowercase();
    RESIDENT_LABELS.iter().any(|w| s.contains(w))
        || s.split(|c: char| !c.is_ascii_lowercase())
            .any(|w| w == "rrn")
}

/// A header line that may as well be a sentence or a title: one cell, or
/// cells that only punctuation separates ("붙임: 이력서, 근로계약서"). There a
/// reference column needs a word for "number".
fn strict_header(delim: u8, filled: usize) -> bool {
    filled <= 1 || delim != SEP && delim != b'\t'
}

/// A line that is no header of a column of amounts or ids: over 3 words,
/// words after a colon ("RE: Order"), the end of a sentence or a word for a
/// document ("송장").
fn is_sentence(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let (label, numbered) = split_ref_label(&lower);
    if !numbered && is_ref_label(label, false) {
        return true;
    }
    let s = s.trim_end_matches([' ', ':', '：']);
    s.split_whitespace().count() > 3
        || s.contains(": ")
        || s.contains('：')
        || [".", "!", "?", "니다", "세요"]
            .iter()
            .any(|e| s.ends_with(e))
}

/// Whether cell `i` of a row of `cells`, a number joined across two cells of a
/// PDF ([`JOINED`]), is below a resident number header. The row lacks the cell
/// it was joined with, and those the PDF draws elsewhere, so the header may be
/// as many cells further on.
fn joined_resident(head: &TableHead, i: usize, cells: usize) -> bool {
    let last = (i + head.n.saturating_sub(cells)).min(MAX_COLS - 1);
    (i..=last).any(|k| head.resident & !head.birth & 1 << k != 0)
}

/// A resident number header that names more than a birth date.
fn names_residents(cell: &[u8]) -> bool {
    let mut s = text(cell).replace("생년월일", "");
    s.make_ascii_lowercase();
    header_kind(s.as_bytes(), false) == Header::Resident
}

/// A cell of digits, spaces and hyphens only (and [`JOINED`], a space between
/// two cells of a PDF).
fn is_bare_value(b: &[u8]) -> bool {
    digit_count(b) > 0
        && b.iter()
            .all(|c| c.is_ascii_digit() || [b' ', b'-', JOINED as u8].contains(c))
}

/// A cell with text but no digit.
fn is_words(b: &[u8]) -> bool {
    digit_count(b) == 0 && b.iter().any(|c| *c >= 0x80 || c.is_ascii_alphabetic())
}

/// What stands in a column of numbers for a missing one, or for their sum.
const STATES: &[&str] = &[
    "취소",
    "취소됨",
    "취소건",
    "합계",
    "총계",
    "소계",
    "누계",
    "총합계",
    "계",
    "미정",
    "보류",
    "완료",
    "대기",
    "대기중",
    "진행",
    "진행중",
    "처리중",
    "반려",
    "승인",
    "미승인",
    "발행",
    "미발행",
    "폐기",
    "삭제",
    "없음",
    "해당없음",
    "n/a",
    "na",
    "none",
    "null",
    "nil",
    "tbd",
    "total",
    "subtotal",
    "cancelled",
    "canceled",
    "cancel",
    "void",
    "pending",
    "done",
    "hold",
];

fn is_state(cell: &[u8]) -> bool {
    if cell.len() > 24 {
        return false;
    }
    let s = text(cell).to_ascii_lowercase();
    let s = s.replace(' ', "");
    let s = s.trim_matches(['(', ')', '[', ']', '.', ':', '*', '-']);
    STATES.contains(&s)
}

fn digit_count(b: &[u8]) -> usize {
    b.iter().filter(|c| c.is_ascii_digit()).count()
}

/// A mobile number without its leading 0.
fn is_bare_mobile(b: &[u8]) -> bool {
    b.len() == 10 && b.starts_with(b"10") && digit_count(b) == 10
}

/// A mobile number, digits only, with its leading 0.
fn is_mobile_digits(b: &[u8]) -> bool {
    let n = if b.starts_with(b"010") { 11 } else { 10 };
    (n..=11).contains(&b.len()) && b.starts_with(b"01") && digit_count(b) == b.len()
}

/// 10-16 digits, or groups of them joined by single spaces.
fn is_plain_account(b: &[u8]) -> bool {
    (10..=16).contains(&digit_count(b))
        && b.iter().all(|&c| c == b' ' || c.is_ascii_digit())
        && !b.windows(2).any(|w| w == b"  ")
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
/// Columns of resident numbers.
const RESIDENT_HEADERS: &[&str] = &[
    "주민",
    "외국인등록",
    "생년월일",
    "resident registration",
    "alien registration",
];
const RESIDENT_WORDS: &[&str] = &["rrn", "jumin"];
/// Columns of ids and amounts, unless they also name a phone ("customer
/// phone").
const ID_HEADERS: &[&str] = &[
    "자산", "증번", "예산", "실적", "품번", "부품", "설비", "도면",
];
const ID_WORDS: &[&str] = &[
    "material",
    "customer",
    "vendor",
    "supplier",
    "part",
    "product",
    "asset",
    "equipment",
    "budget",
    "actual",
    "lot",
    "batch",
];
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

/// Headers of accounts whose values may lack hyphens ("account no" may be
/// any customer's account).
const ACCOUNT_HEADERS: &[&str] = &["계좌", "통장", "bank account"];
/// What such a column holds instead of accounts, with these words.
const ACCOUNT_AMOUNTS: &[&str] = &[
    "금액",
    "잔액",
    "잔고",
    "합계",
    "한도",
    "수수료",
    "건수",
    "일시",
    "amount",
    "balance",
    "total",
    "limit",
    "fee",
    "date",
];
/// The words with a particle: a sentence, not a header.
const ACCOUNT_PROSE: &[&str] = &[
    "계좌로",
    "계좌를",
    "계좌에",
    "계좌가",
    "계좌는",
    "계좌와",
    "계좌번호를",
    "계좌번호로",
    "계좌번호가",
    "계좌번호는",
    "계좌번호와",
    "통장으로",
    "통장을",
    "통장에",
    "통장과",
];

/// An account header whose values may lack hyphens. A line of its own (no
/// delimiter) must end with the word.
fn names_accounts(cell: &[u8], delim: u8) -> bool {
    let mut s = text(cell);
    s.make_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| s.contains(w));
    let (label, numbered) = split_ref_label(&s);
    has(ACCOUNT_HEADERS)
        && !has(ACCOUNT_AMOUNTS)
        && !has(ACCOUNT_PROSE)
        && !is_ref_label(label, numbered)
        && (delim != 0 || ends_with_any(label, ACCOUNT_HEADERS))
}

/// A header of card numbers ("카드번호", "신용카드", "card_number", "PAN"), not of
/// what else there is about cards ("카드사", "카드 승인번호").
fn names_cards(s: &str) -> bool {
    let s = s.replace([' ', '_', '-', '.'], "");
    let number = |w: &str| {
        s.match_indices(w).any(|(i, _)| {
            let r = &s[i + w.len()..];
            ["번호", "넘버", "num"].iter().any(|n| r.starts_with(n))
                || r.strip_prefix("no")
                    .is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphabetic()))
        })
    };
    let s = s.trim_end_matches([':', '：', '*', ')']);
    number("카드") || number("card") || s.ends_with("카드") || s.ends_with("card") || s == "pan"
}

/// Words that name a reference number without a word for "number".
const STRONG_REF_WORDS: &[&str] = &["refno", "orderno", "invoiceno", "isbn"];

/// What a header cell announces. With `strict`, words that only name a
/// document ("계약서", "참조") announce no reference numbers.
fn header_kind(cell: &[u8], strict: bool) -> Header {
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
    let (label, numbered) = split_ref_label(&s);
    if has(NUMBER_HEADERS, &[]) {
        Header::Number
    } else if names_cards(&s) {
        Header::Card
    } else if is_ref_label(label, numbered)
        && (!strict || numbered || ends_with_any(label, STRONG_REF_WORDS))
    {
        Header::Ref
    } else if has(OTHER_HEADERS, OTHER_WORDS) {
        Header::Other
    } else if has(PHONE_HEADERS, PHONE_WORDS) {
        Header::Phone
    } else if has(RESIDENT_HEADERS, RESIDENT_WORDS) {
        Header::Resident
    } else if has(ID_HEADERS, ID_WORDS) {
        Header::Other
    } else {
        Header::None
    }
}

/// The first line of `text` is a bare value that a heading `line` would be
/// the header of.
#[cfg(test)]
pub(crate) fn heads_bare_values(line: &str, text: &str) -> bool {
    let first = text.lines().next().unwrap_or("").trim_end_matches(CELL);
    is_bare_value(first.as_bytes())
        && matches!(
            header_kind(line.as_bytes(), true),
            Header::Ref | Header::Number
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The quotes of a CSV line are read in one pass: lines of spaces and
    /// then quotes take no longer than others.
    #[test]
    fn quoted_cells_are_split_in_linear_time() {
        let mut cells = Vec::new();
        for (line, want) in [
            ("\"a,b\",c", 2),
            ("  \"a,b\",c", 2),
            ("a\"b,c\"", 2),
            ("\"a\"\"b,c\",d", 3),
            ("\"a\" \"b,c\"", 2),
            (",\"", 2),
        ] {
            split(line.as_bytes(), b',', &mut cells);
            assert_eq!(cells.len(), want, "{line}");
        }
        let mut scan = |line: String| {
            let t = std::time::Instant::now();
            for _ in 0..200 {
                split(line.as_bytes(), b',', &mut cells);
            }
            t.elapsed()
        };
        let plain = scan("a".repeat(4000));
        let quotes = scan(" ".repeat(2000) + &"\"".repeat(2000));
        let limit = plain * 20 + std::time::Duration::from_millis(20);
        assert!(quotes < limit, "{quotes:?}, plain text {plain:?}");
    }
}
