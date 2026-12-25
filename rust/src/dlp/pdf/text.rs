//! The text of a PDF.
//!
//! A PDF says where text is drawn, not what separates it: most producers
//! write a table as one text object that moves between cells. The text is
//! therefore read by position ([`Sep`]), as poppler and browsers do.
//!
//! Positions can mislead the other way: a value drawn digit by digit in the
//! boxes of a form, or in a font whose widths are missing or wrong, falls
//! apart. A second reading ([`Readings::join`]) joins what looks like the
//! pieces of one value (see [`Piece::joins`]). It is scanned under the same
//! location, where equal values count once, and only when it differs from the
//! first.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::rc::Rc;
use std::sync::OnceLock;

use super::font::Font;
use super::object::{interpret, Doc, Fail, Kind, Ptr, Res, Value};
use super::{Meter, Output};
use crate::dlp::detectors::{builtin, valid_iban, Detector};
use crate::dlp::scan::{card_spans, normalize_text, number_spans, CELL};

/// [`crate::dlp::scan::JOINED`].
const JOINED: &str = "\u{1E}";

/// Text with one U+FFFD for each run of bytes that are none.
fn valid(b: &[u8]) -> String {
    let mut out = String::new();
    let mut bad = false;
    for c in b.utf8_chunks() {
        if !c.valid().is_empty() {
            bad = false;
        }
        out.push_str(c.valid());
        if !c.invalid().is_empty() && !std::mem::replace(&mut bad, true) {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }
    out
}

/// What the positions of two consecutive strings put between them.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Sep {
    /// The same word.
    None,
    Space,
    /// Another column.
    Cell,
    /// The next line of the same table cell.
    Wrap,
    Line,
}

impl Sep {
    fn as_str(self) -> &'static str {
        match self {
            Sep::None => "",
            Sep::Space => " ",
            Sep::Cell => "\u{1F}",
            Sep::Wrap => "\u{0B}",
            Sep::Line => "\n",
        }
    }
}

// Distances, in units of the font size (em), that make a separator. A word
// space is 0.2-0.35 em (LaTeX writes it as a movement, not a character),
// kerning stays below 0.15 em. The least column gap of a LaTeX table is
// 1.2 em.
const SPACE_GAP: f64 = 0.17;
const CELL_GAP: f64 = 0.9;
const LINE_GAP: f64 = 0.5;
/// Bounds the gap over which the groups of one number ("900101" "-"
/// "1234567") are joined: columns are further apart.
const NEAR_GAP: f64 = 3.0;
/// Less than most word spaces and column gaps.
const TIGHT_GAP: f64 = 0.3;
/// Lines of a wrapped cell are at most this far apart, and the cell after it
/// starts at most [`ROW_HEIGHT`] above its last line.
const WRAP_GAP: f64 = 2.0;
const ROW_HEIGHT: f64 = 12.0;

/// The length of the longest written number (a card number with separators).
const MAX_NUMBER: usize = 19;

/// Bounds the text held to decide about a joint. Longer pieces are never
/// joined.
const MAX_PIECE: usize = 4 << 10;
/// Bounds the joined pieces looked at together.
const MAX_RUN: usize = 256;
/// Bound the text tested for whole values ([`holds_value`]) to a multiple of
/// the text of the document.
const TEST_FACTOR: usize = 4;
const TEST_FLOOR: usize = 64 << 10;
/// Word spaces remembered in [`Reading::guessed`].
const MAX_GUESSED: usize = 1 << 12;
/// Text is handed on in pieces of about this many bytes.
const CHUNK: usize = 1 << 20;

/// The boundary between two pieces of text.
#[derive(Clone, Copy)]
struct Joint {
    sep: Sep,
    /// In em, along the line.
    gap: f64,
    /// Glyph widths needed to place the end of the first piece are unknown,
    /// so the pieces may touch.
    unsure: bool,
}

/// The previous piece, and the run of joined pieces it ends.
#[derive(Default)]
struct Piece {
    text: String,
    chars: usize,
    /// White space follows `text`.
    space: bool,
    run: String,
    pieces: usize,
    /// The widest gap inside `run`.
    max_gap: f64,
}

/// One reading of the text, as far as it was not handed on.
#[derive(Default)]
struct Reading {
    buf: Vec<u8>,
    /// Where word spaces are that may be column gaps (see
    /// [`Readings::spaced`]).
    guessed: Vec<usize>,
}

impl Reading {
    fn take(&mut self) -> String {
        self.guessed.clear();
        let b = std::mem::take(&mut self.buf);
        String::from_utf8(b).unwrap_or_else(|e| valid(e.as_bytes()))
    }

    fn guess(&mut self, sep: &str, spaced: bool) {
        if sep == " " && !spaced && !self.buf.is_empty() && self.guessed.len() < MAX_GUESSED {
            self.guessed.push(self.buf.len() - 1);
        }
    }
}

/// Collects the text of one PDF: `pos` is the reading by position, `join` the
/// one with split values joined.
struct Readings<'o> {
    out: &'o mut dyn Output,
    pos: Reading,
    join: Reading,
    /// `join` holds something `pos` does not.
    joined: bool,

    /// The document writes the spaces between words as characters. Then a
    /// movement without one is no word space but a column gap, however small
    /// (tables without padding).
    spaced: bool,

    /// `cur` is being written.
    open: bool,
    /// `cur` outgrew [`MAX_PIECE`] and was passed on.
    long: bool,
    joint: Joint,
    cur: String,
    prev: Piece,
    /// The last byte of `pos`.
    last: u8,
    /// Bytes left to test with [`holds_value`].
    tests: usize,
}

impl<'o> Readings<'o> {
    fn new(out: &'o mut dyn Output) -> Self {
        Readings {
            out,
            pos: Reading::default(),
            join: Reading::default(),
            joined: false,
            spaced: false,
            open: false,
            long: false,
            joint: Joint {
                sep: Sep::Line,
                gap: 0.0,
                unsure: false,
            },
            cur: String::new(),
            prev: Piece::default(),
            last: 0,
            tests: TEST_FLOOR,
        }
    }

    /// Hands what is left of both readings on.
    fn close(&mut self) {
        self.end_piece();
        for i in 0..2 {
            self.flush(i);
        }
    }

    fn flush(&mut self, reading: usize) {
        let text = [&mut self.pos, &mut self.join][reading].take();
        if !text.is_empty() && (reading == 0 || self.joined) {
            self.out.text(reading == 1, &text);
        }
    }

    /// The readings hold the same text, so only the first is charged.
    fn write_pos(&mut self, m: &mut Meter, s: &str) -> Res<()> {
        if !m.charge(s.len() as i64) {
            return Err(Fail::Stop);
        }
        self.pos.buf.extend(s.as_bytes());
        if self.pos.buf.len() >= CHUNK {
            self.flush(0);
        }
        Ok(())
    }

    fn write_join(&mut self, s: &str) {
        self.join.buf.extend(s.as_bytes());
        if self.join.buf.len() >= CHUNK {
            self.flush(1);
        }
    }

    /// Makes the word spaces written so far column gaps.
    fn set_spaced(&mut self) {
        self.spaced = true;
        if self.open && self.joint.sep == Sep::Space {
            self.joint.sep = Sep::Cell;
        }
        for r in [&mut self.pos, &mut self.join] {
            for at in std::mem::take(&mut r.guessed) {
                r.buf[at] = CELL as u8;
            }
        }
    }

    /// Appends text that follows the previous one across `j`.
    fn show(&mut self, m: &mut Meter, text: &str, mut j: Joint) -> Res<()> {
        let b = text.as_bytes();
        if j.sep == Sep::Space && self.open && !self.long && at_hyphen(self.cur.as_bytes(), b) {
            j.sep = Sep::None;
        }
        if j.sep != Sep::None || !self.open {
            self.end_piece();
            let mut sep = j.sep.as_str();
            if sep == " " && (self.last == b' ' || b[0] == b' ') {
                sep = "";
            }
            self.write_pos(m, sep)?;
            self.pos.guess(sep, self.spaced);
            (self.open, self.joint) = (true, j);
        }
        self.last = b[b.len() - 1];
        self.write_pos(m, text)?;
        if self.long {
            self.write_join(text);
            return Ok(());
        }
        self.cur.push_str(text);
        if self.cur.len() > MAX_PIECE {
            self.long = true;
            let cur = std::mem::take(&mut self.cur);
            self.write_join(self.joint.sep.as_str());
            self.write_join(&cur);
            self.prev = Piece::default();
        }
        Ok(())
    }

    /// Decides whether the current piece continues the previous one and
    /// writes it to the joined reading.
    fn end_piece(&mut self) {
        let (open, long) = (self.open, self.long);
        (self.open, self.long) = (false, false);
        if !open || long {
            return;
        }
        let text = std::mem::take(&mut self.cur);
        let trimmed = text.trim();
        let mut next = Piece {
            text: trimmed.to_string(),
            chars: trimmed.chars().count(),
            space: text.ends_with(' '),
            run: trimmed.to_string(),
            pieces: 1,
            max_gap: 0.0,
        };
        self.tests += TEST_FACTOR * text.len();
        let tests = &mut self.tests;
        let mut test = |s: &str| {
            *tests >= s.len() && {
                *tests -= s.len();
                holds_value(s)
            }
        };
        let prev = std::mem::take(&mut self.prev);
        let with = prev.joins(&next, self.joint, &mut test);
        if let Some(with) = with {
            self.joined = true;
            let space = if prev.space { " " } else { "" };
            let run = format!("{}{space}{with}{}", prev.run, next.text);
            if run.len() <= MAX_RUN {
                next.run = run;
            }
            next.pieces = prev.pieces + 1;
            next.max_gap = prev.max_gap.max(self.joint.gap.abs());
        }
        self.prev = next;
        let sep = with.unwrap_or(self.joint.sep.as_str());
        self.write_join(sep);
        if with.is_none() {
            self.join.guess(sep, self.spaced);
        }
        self.write_join(&text);
    }

    /// Writes text that is on no page, in lines of its own.
    fn note(&mut self, m: &mut Meter, text: &str) -> Res<()> {
        self.break_text();
        let text = format!("\n{text}\n");
        self.write_pos(m, &text)?;
        self.write_join(&text);
        self.last = b'\n';
        Ok(())
    }

    /// Ends the line where the document says nothing about positions (the
    /// edges of pages and forms).
    fn break_text(&mut self) {
        self.end_piece();
        self.prev = Piece::default();
    }
}

fn digit(c: Option<&u8>) -> bool {
    c.is_some_and(u8::is_ascii_digit)
}

impl Piece {
    /// Whether `next` may continue the value this one ends with although `j`
    /// separates them, and what to write between them. Pieces that hold a
    /// whole value stay apart: joined to their neighbours they would count
    /// twice, as two values.
    fn joins(
        &self,
        next: &Piece,
        j: Joint,
        holds: &mut dyn FnMut(&str) -> bool,
    ) -> Option<&'static str> {
        let (a, b) = (self.text.as_bytes(), next.text.as_bytes());
        let (Some(&l), Some(&f)) = (a.last(), b.first()) else {
            return None;
        };
        if j.sep == Sep::None {
            return None;
        }
        let gap = j.gap.abs();
        let sep = match j.sep {
            Sep::Wrap => Sep::Line,
            Sep::Cell if gap <= CELL_GAP => Sep::Space,
            s => s,
        };
        let digits = l.is_ascii_digit() && f.is_ascii_digit();
        let mut with = "";
        let ok = if self.chars == 1 && next.chars == 1 || j.unsure {
            // Glyph by glyph: the boxes of a form, wide tracking.
            true
        } else if at_hyphen(a, b) && (sep != Sep::Cell || gap <= NEAR_GAP) {
            // Wrapped at the hyphen, or its groups placed apart.
            if sep == Sep::Space {
                return Some(""); // "4111-1111-1111" is no whole value here
            }
            true
        } else if digits && sep != Sep::Line && gap <= NEAR_GAP {
            // The first reading writes a space between the groups of a number,
            // which the detectors accept; as another spelling it would count
            // again.
            let number = |c: &u8| c.is_ascii_digit() || *c == b'-';
            let run = self.run.as_bytes();
            if number_groups(a, b) {
                j.sep != Sep::Space
            } else {
                gap <= CELL_GAP
                    && (gap < TIGHT_GAP || self.chars <= 2 || next.chars <= 2)
                    && run.iter().rev().take_while(|c| number(c)).count()
                        + b.iter().take_while(|c| number(c)).count()
                        <= MAX_NUMBER
            }
        } else if j.sep == Sep::Wrap && digits && number_groups(a, b) {
            // A card number wrapped at a space.
            if !self.space {
                with = " ";
            }
            true
        } else if sep == Sep::Line {
            is_wrapped_token(&self.text, f)
        } else if j.sep == Sep::Cell && self.text.ends_with([':', '=', '：']) {
            with = " "; // a label and its value
            true
        } else {
            false
        };
        if !ok {
            return None;
        }
        if self.pieces > 2 && gap > 1.8 * self.max_gap + 0.1 {
            return None; // clearly wider than inside the run: another field
        }
        if j.sep != Sep::Space && digits_at_end(self.run.as_bytes()) == 6 && digits_at_start(b) == 7
        {
            with = JOINED;
        }
        let whole = self.chars > 1 && holds(&self.run) || next.chars > 1 && holds(&next.text);
        (!whole).then_some(with)
    }
}

/// `a` and `b` meet at the hyphen of a number.
fn at_hyphen(a: &[u8], b: &[u8]) -> bool {
    let (Some(&l), Some(&f)) = (a.last(), b.first()) else {
        return false;
    };
    l == b'-' && f.is_ascii_digit() && (a.len() == 1 || digit(a.get(a.len() - 2)))
        || f == b'-' && l.is_ascii_digit() && (b.len() == 1 || digit(b.get(1)))
}

fn digits_at_end(s: &[u8]) -> usize {
    s.iter().rev().take_while(|c| c.is_ascii_digit()).count()
}

fn digits_at_start(s: &[u8]) -> usize {
    s.iter().take_while(|c| c.is_ascii_digit()).count()
}

/// Digits split where identity numbers, mobile and card numbers are written
/// in groups.
fn number_groups(a: &[u8], b: &[u8]) -> bool {
    match (digits_at_end(a), digits_at_start(b)) {
        (6, 7) | (4, 4) | (4, 6) | (6, 4 | 5) => true,
        (3, 3 | 4) => a[a.len() - 3..].starts_with(b"01"),
        _ => false,
    }
}

/// A line ending in a long word that is no ordinary one (keys, tokens,
/// addresses) and may go on with `f` on the next.
fn is_wrapped_token(s: &str, f: u8) -> bool {
    if !f.is_ascii_alphanumeric() && !b"_-./+=@".contains(&f) {
        return false;
    }
    let w = s.rsplit(' ').next().unwrap_or("");
    w.len() >= 12
        && w.is_ascii()
        && w.bytes()
            .any(|c| c.is_ascii_digit() || c == b'@' || c == b'_')
}

/// `s` holds a value some detector would report, whatever surrounds it.
fn holds_value(s: &str) -> bool {
    static DETECTORS: OnceLock<Vec<Detector>> = OnceLock::new();
    let detectors = DETECTORS.get_or_init(|| {
        let mut ds = builtin();
        for d in &mut ds {
            // Written with one hyphen, a space or none, and without spaces:
            // anything else only counts near a label.
            let (re, validate): (_, fn(&str) -> bool) = match d.id.as_str() {
                "kr_rrn" => (
                    r"(?:^|[^0-9])(\d{6}(?: ?| ?\x1e ?| {0,2}- {0,2})[1-8]\d{6})(?:[^0-9]|$)",
                    crate::dlp::detectors::valid_rrn,
                ),
                "iban" => (
                    r"(?:^|[^A-Za-z0-9_])([A-Z]{2}\d{2}[A-Z0-9]{11,30})(?:[^A-Za-z0-9_]|$)",
                    valid_iban,
                ),
                _ => continue,
            };
            if let Ok(re) = regex::Regex::new(re) {
                (d.re, d.validate) = (re, Some(validate));
            }
        }
        ds
    });
    let lower = s.to_ascii_lowercase();
    let digits = s.bytes().filter(u8::is_ascii_digit).count();
    detectors.iter().any(|d| {
        if d.digits && digits < 9 {
            return false;
        }
        if !(d.hints.is_empty() && d.hints_fold.is_empty())
            && !d.hints.iter().any(|h| s.contains(h.as_str()))
            && !d.hints_fold.iter().any(|h| lower.contains(h.as_str()))
        {
            return false;
        }
        let spans = match d.id.as_str() {
            "credit_card" => card_spans(s).iter().map(|c| (c.0, c.1)).collect(),
            "kr_mobile" => crate::dlp::context::mobile_spans(s),
            _ if d.digits => number_spans(&d.re, s),
            _ => {
                let value = |c: regex::Captures<'_>| {
                    let m = c.get(1).or(c.get(0))?;
                    Some((m.start(), m.end()))
                };
                d.re.captures_iter(s).filter_map(value).collect()
            }
        };
        let valid = |&(a, b): &(usize, usize)| d.validate.is_none_or(|v| v(&s[a..b]));
        spans.iter().any(valid)
    })
}

/// The dashes and spaces of `s` as ASCII ones. A soft hyphen is a visible one
/// here: fonts share the glyph and its code (0xAD).
fn plain_hyphens(s: String) -> String {
    if s.is_ascii() {
        return s;
    }
    s.chars()
        .map(|c| match c {
            '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}' => ' ',
            '\u{ad}'
            | '\u{2010}'..='\u{2015}'
            | '\u{2043}'
            | '\u{2212}'
            | '\u{fe58}'
            | '\u{fe63}'
            | '\u{ff0d}' => '-',
            c => c,
        })
        .collect()
}

/// `b` as UTF-8, each run of invalid bytes as one U+FFFD.
fn valid_utf8(b: Vec<u8>) -> String {
    match String::from_utf8(b) {
        Ok(s) => s,
        Err(e) => {
            let mut out = String::new();
            let mut broken = false;
            for c in e.as_bytes().utf8_chunks() {
                if !c.valid().is_empty() {
                    out.push_str(c.valid());
                    broken = false;
                }
                if !c.invalid().is_empty() && !std::mem::replace(&mut broken, true) {
                    out.push('\u{FFFD}');
                }
            }
            out
        }
    }
}

// ---- positions ----

/// A transformation matrix [a b c d e f].
#[derive(Clone, Copy)]
struct Matrix([f64; 6]);

const IDENTITY: Matrix = Matrix([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]);

impl Matrix {
    /// `self` followed by `n`.
    fn mul(self, n: Matrix) -> Matrix {
        let (m, n) = (self.0, n.0);
        Matrix([
            m[0] * n[0] + m[1] * n[2],
            m[0] * n[1] + m[1] * n[3],
            m[2] * n[0] + m[3] * n[2],
            m[2] * n[1] + m[3] * n[3],
            m[4] * n[0] + m[5] * n[2] + n[4],
            m[4] * n[1] + m[5] * n[3] + n[5],
        ])
    }

    /// `self` with its origin moved by (x, y) in its own space.
    fn shifted(self, x: f64, y: f64) -> Matrix {
        Matrix([1.0, 0.0, 0.0, 1.0, x, y]).mul(self)
    }
}

type FontRef<'d> = Rc<RefCell<Font<'d>>>;

/// The part of the graphics state that places text.
#[derive(Clone)]
struct State<'d> {
    ctm: Matrix,
    font: Option<FontRef<'d>>,
    size: f64,
    char_sp: f64,
    word_sp: f64,
    /// Horizontal scaling (Tz).
    scale: f64,
    leading: f64,
    text_mat: Matrix,
    line_mat: Matrix,
}

/// Saved graphics states of one content stream.
const MAX_STATES: usize = 512;

/// Follows the text position of one content stream.
struct Place<'d> {
    s: State<'d>,
    saved: Vec<State<'d>>,
    /// q beyond [`MAX_STATES`].
    skipped: usize,
    /// A text object or line began since the last string.
    brk: bool,

    // The end of the last string shown.
    shown: bool,
    x: f64,
    y: f64,
    /// Writing direction.
    dx: f64,
    dy: f64,
    /// The em along it, and across.
    along: f64,
    across: f64,
    /// Lines go up in this space, not down.
    flipped: bool,
    /// It was one character.
    single: bool,
    /// The width of its glyphs without a known width.
    slack: f64,
    /// See [`Readings::spaced`].
    spaced: bool,
    ends_space: bool,
    // The table cell being written: where its first line starts, and whether
    // it follows another cell.
    cell_x: f64,
    cell_y: f64,
    in_row: bool,
}

impl<'d> Place<'d> {
    fn new(spaced: bool) -> Self {
        Place {
            s: State {
                ctm: IDENTITY,
                font: None,
                size: 0.0,
                char_sp: 0.0,
                word_sp: 0.0,
                scale: 1.0,
                leading: 0.0,
                text_mat: IDENTITY,
                line_mat: IDENTITY,
            },
            saved: Vec::new(),
            skipped: 0,
            brk: false,
            shown: false,
            x: 0.0,
            y: 0.0,
            dx: 0.0,
            dy: 0.0,
            along: 0.0,
            across: 0.0,
            flipped: false,
            single: false,
            slack: 0.0,
            spaced,
            ends_space: false,
            cell_x: 0.0,
            cell_y: 0.0,
            in_row: false,
        }
    }

    /// Applies an operator that only changes the state. Operators with the
    /// wrong operands are ignored.
    fn op(&mut self, op: &[u8], args: &[Value<'_>]) {
        match op {
            b"q" => {
                if self.saved.len() >= MAX_STATES {
                    self.skipped += 1;
                } else {
                    self.saved.push(self.s.clone());
                }
                return;
            }
            b"Q" => {
                if self.skipped > 0 {
                    self.skipped -= 1;
                } else if let Some(s) = self.saved.pop() {
                    // The text matrices are not part of the graphics state.
                    let (t, l) = (self.s.text_mat, self.s.line_mat);
                    self.s = s;
                    (self.s.text_mat, self.s.line_mat) = (t, l);
                }
                return;
            }
            b"BT" => {
                (self.s.text_mat, self.s.line_mat) = (IDENTITY, IDENTITY);
                self.brk = true;
                return;
            }
            b"T*" => return self.next_line(),
            _ => {}
        }
        let want = match op {
            b"cm" | b"Tm" => 6,
            b"Td" | b"TD" => 2,
            b"TL" | b"Tc" | b"Tw" | b"Tz" => 1,
            _ => return,
        };
        if args.len() != want {
            return;
        }
        let num = |i: usize| args[i].float();
        let s = &mut self.s;
        match op {
            b"cm" => s.ctm = Matrix(std::array::from_fn(num)).mul(s.ctm),
            b"Tm" => {
                s.line_mat = Matrix(std::array::from_fn(num));
                s.text_mat = s.line_mat;
            }
            b"Td" | b"TD" => {
                if op == b"TD" {
                    s.leading = -num(1);
                }
                s.line_mat = s.line_mat.shifted(num(0), num(1));
                s.text_mat = s.line_mat;
            }
            b"TL" => s.leading = num(0),
            b"Tc" => s.char_sp = num(0),
            b"Tw" => s.word_sp = num(0),
            _ => s.scale = num(0) / 100.0,
        }
    }

    fn next_line(&mut self) {
        self.s.line_mat = self.s.line_mat.shifted(0.0, -self.s.leading);
        self.s.text_mat = self.s.line_mat;
        self.brk = true;
    }

    /// The nominal glyph height of the font, and whether it runs down.
    fn font(&self) -> Option<(f64, bool)> {
        let f = self.s.font.as_ref()?.borrow();
        Some((f.em, f.vertical))
    }

    /// Advances the text position along the line by `d` (text space).
    fn advance_by(&mut self, d: f64) {
        self.s.text_mat = if self.font().is_some_and(|f| f.1) {
            self.s.text_mat.shifted(0.0, d)
        } else {
            self.s.text_mat.shifted(d * self.s.scale, 0.0)
        };
    }

    /// Applies a number of a TJ array.
    fn kern(&mut self, n: f64) {
        self.advance_by(-n / 1000.0 * self.s.size);
    }

    /// Compares where the next string (of `chars` characters) starts with
    /// where the last one ended.
    fn joint(&mut self, chars: usize) -> Joint {
        let brk = std::mem::take(&mut self.brk);
        let m = self.s.text_mat.mul(self.s.ctm);
        let j = if self.shown {
            self.compare(m, brk, chars)
        } else {
            Joint {
                sep: Sep::Line,
                gap: 0.0,
                unsure: false,
            }
        };
        if matches!(j.sep, Sep::Cell | Sep::Line) {
            (self.cell_x, self.cell_y) = (m.0[4], m.0[5]);
            self.in_row = j.sep == Sep::Cell;
        }
        j
    }

    fn compare(&mut self, m: Matrix, brk: bool, chars: usize) -> Joint {
        let mut line = Joint {
            sep: Sep::Line,
            gap: f64::INFINITY,
            unsure: false,
        };
        let (dx, dy, along, across) = self.axes(m);
        let same = dx * self.dx + dy * self.dy > 0.9;
        if !same {
            return line; // also for NaN
        }
        // (min gives the number when one is NaN: then the gap is not.)
        let nan = along.is_nan() || across.is_nan() || self.along.is_nan() || self.across.is_nan();
        let (along, across) = (along.min(self.along), across.min(self.across));
        let (x, y) = (m.0[4] - self.x, m.0[5] - self.y);
        let gap = (x * self.dx + y * self.dy) / along;
        let mut up = (y * self.dx - x * self.dy) / across;
        if self.flipped {
            up = -up;
        }
        if nan || gap.is_nan() || up.is_nan() {
            return line;
        }
        let mut j = Joint {
            sep: Sep::None,
            gap,
            unsure: false,
        };
        if up.abs() > LINE_GAP {
            let start =
                ((m.0[4] - self.cell_x) * self.dx + (m.0[5] - self.cell_y) * self.dy) / along;
            if up > 0.0 && up <= ROW_HEIGHT && gap > SPACE_GAP {
                line.sep = Sep::Cell; // back up to the row, past a wrapped cell
            } else if self.in_row && (-WRAP_GAP..0.0).contains(&up) && start.abs() < LINE_GAP {
                line.sep = Sep::Wrap;
            }
            return line;
        } else if !(-CELL_GAP..=CELL_GAP).contains(&gap) {
            j.sep = Sep::Cell;
        } else if gap <= SPACE_GAP {
            // Zero to a little: the same word, or a new one after a space
            // character.
            self.spaced = self.spaced || self.ends_space && !brk;
        } else if self.spaced && !self.ends_space {
            j.sep = Sep::Cell;
        } else {
            j.sep = Sep::Space;
        }
        let slack = self.slack / along;
        if slack > 0.0 && gap - slack < SPACE_GAP && gap + slack > -CELL_GAP {
            j.unsure = true;
        }
        if brk && j.sep != Sep::Cell && !(j.sep == Sep::None && self.single && chars == 1) {
            j.sep = Sep::Cell; // text objects are kept apart even when they touch
        }
        j
    }

    /// The writing direction of matrix `m` and the font size along and across
    /// it, in the space positions are compared in.
    fn axes(&self, m: Matrix) -> (f64, f64, f64, f64) {
        let font = self.font();
        let em = self.s.size * font.map_or(1.0, |f| f.0);
        let [a, b, c, d, ..] = m.0;
        let (mut ax, mut ay, mut h) = (a, b, self.s.scale * em);
        let (mut bx, mut by, mut v) = (c, d, em);
        if font.is_some_and(|f| f.1) {
            (ax, ay, h, bx, by, v) = (-bx, -by, em, ax, ay, self.s.scale * em);
        }
        let n = ax.hypot(ay);
        if h < 0.0 {
            (ax, ay) = (-ax, -ay);
        }
        // (Text of size 0. NaN stays NaN.)
        let least = |x: f64| if x < 1e-9 { 1e-9 } else { x };
        let across = least(bx.hypot(by) * v.abs());
        (ax / n, ay / n, least(n * h.abs()), across)
    }

    /// Moves past the glyphs of `raw` and remembers where they end.
    fn advance(&mut self, raw: &[u8], text: &str, chars: usize) {
        thread_local! {
            // For text shown without a known font.
            static NO_FONT: Font<'static> = Font::new(None);
        }
        // Widths, in units of the font size.
        let (mut glyphs, mut spaces, mut unknown, mut n) = (0.0, 0.0, 0.0, 0.0);
        let mut measure = |f: &Font<'_>| {
            let mut rest = raw;
            while !rest.is_empty() {
                let (code, size) = f.next(rest);
                rest = &rest[size..];
                let (w, known) = f.width(code);
                glyphs += w;
                if !known {
                    unknown += w;
                }
                if size == 1 && code == usize::from(b' ') {
                    spaces += 1.0;
                }
                n += 1.0;
            }
            (f.em, f.vertical)
        };
        let (em, vertical) = match &self.s.font {
            Some(f) => measure(&f.borrow()),
            None => NO_FONT.with(|f| measure(f)),
        };
        let s = &self.s;
        let spacing = n * s.char_sp + spaces * s.word_sp;
        if vertical {
            unknown = 0.0;
            self.advance_by(-n * s.size + spacing);
        } else {
            self.advance_by(glyphs * s.size + spacing);
        }
        if chars == 0 {
            return;
        }
        let m = self.s.text_mat.mul(self.s.ctm);
        (self.dx, self.dy, self.along, self.across) = self.axes(m);
        let m = m.0;
        (self.x, self.y) = (m[4], m[5]);
        self.flipped = m[0] * m[3] - m[1] * m[2] < 0.0;
        (self.shown, self.single) = (true, chars == 1);
        self.spaced = self.spaced || text.trim().contains(' ');
        self.ends_space = text.ends_with(' ');
        self.slack = if unknown > 0.0 {
            unknown / em * self.along
        } else {
            0.0
        };
    }
}

/// A text string outside of the pages: UTF-16 or UTF-8 if it says so,
/// PDFDocEncoding (which is ASCII but for a few signs), or what a program
/// wrote instead.
fn text_string(b: &[u8]) -> String {
    let (utf8, utf16le, utf16be) = (
        encoding_rs::UTF_8,
        encoding_rs::UTF_16LE,
        encoding_rs::UTF_16BE,
    );
    let text = if let Some(b) = b.strip_prefix(b"\xfe\xff") {
        utf16be.decode_without_bom_handling(b).0
    } else if let Some(b) = b.strip_prefix(b"\xff\xfe") {
        utf16le.decode_without_bom_handling(b).0
    } else {
        let read = |e: &'static encoding_rs::Encoding| {
            e.decode_without_bom_handling_and_without_replacement(b)
        };
        read(utf8)
            .or_else(|| read(encoding_rs::EUC_KR))
            .unwrap_or_else(|| {
                let char = |&c: &u8| match c {
                    0x84 | 0x85 | 0x8a | 0xad => '-',
                    c => char::from(c),
                };
                b.iter().map(char).collect::<String>().into()
            })
    };
    let text = text.replace('\r', "\n");
    plain_hyphens(text.replace([CELL, '\u{1E}', '\u{FEFF}'], " "))
}

/// The text between the tags of XML, each piece in a line of its own.
fn between_tags(xml: &str) -> String {
    let mut out = String::new();
    for piece in xml.split('<') {
        let text = piece.split_once('>').map_or("", |p| p.1);
        if !text.trim().is_empty() {
            out.push_str(text);
            out.push('\n');
        }
    }
    normalize_text(&out, true)
}

// ---- the document ----

// Bounds on the PDF structures walked.
/// Page tree levels, /Parent steps.
const MAX_TREE_DEPTH: usize = 64;
/// Page tree nodes.
const MAX_NODES: usize = 1 << 17;
/// Fields of a form.
const MAX_FIELDS: usize = 1 << 20;
/// Form XObjects drawn inside each other.
const MAX_FORM_DEPTH: usize = 12;
/// See [`Font::cost`].
const MAX_STEPS: i64 = 1 << 32;

/// Reads the text of a file into `out`: every page, in order. The page tree
/// is walked with a set of visited objects and limits on its depth and nodes;
/// inherited resources follow /Parent with a visited set. Fonts are read once
/// per object, so pages that use one resource name for different fonts decode
/// each with its own. Form XObjects drawn with Do are read too (once per form
/// and resources). Inflated content streams and character maps are measured
/// against the inflate budget before they are interpreted, and the text is
/// charged as it is produced: one small PDF cannot expand into gigabytes of
/// text.
pub(super) fn read(doc: &Doc<'_>, m: &mut Meter, out: &mut dyn Output) -> Res<()> {
    let mut w = Walk {
        m,
        w: Readings::new(out),
        fonts: HashMap::new(),
        forms: HashSet::new(),
        steps: MAX_STEPS,
        nodes: 0,
        notes: HashSet::new(),
        fields: HashSet::new(),
        files: HashSet::new(),
        dr: Value::null(),
        unread: false,
        broken: false,
        cycle: false,
        too_deep: false,
    };
    let res = w.document(doc);
    if res.is_ok() && w.cycle {
        w.m.problem("PDF 페이지 트리 순환 참조 (반복 부분 무시)");
    }
    if res.is_ok() && w.unread {
        w.m.problem("PDF 주석·양식 필드·첨부 파일 해석 실패 (일부 미검사)");
    }
    w.w.close();
    if w.broken {
        return res.and(Err(Fail::Bad("a page or an annotation")));
    }
    res
}

/// A font: by its reference, or (a direct font dictionary) by the object
/// holding it and its resource name.
type FontKey = (Ptr, Option<Rc<[u8]>>);

struct Walk<'d, 'o> {
    m: &'o mut Meter,
    w: Readings<'o>,
    /// Read once per font object, whatever it is called.
    fonts: HashMap<FontKey, FontRef<'d>>,
    /// Form XObjects (with their resources) already read.
    forms: HashSet<(Ptr, Ptr)>,
    /// Left for the parser's decoding of character maps.
    steps: i64,
    nodes: usize,
    /// Annotations and lists of them, and form fields already read.
    notes: HashSet<Ptr>,
    fields: HashSet<Ptr>,
    /// Attached files handed over.
    files: HashSet<Ptr>,
    /// The resources of the form for fields without their own.
    dr: Value<'d>,
    /// A comment, a field or an attached file could not be read.
    unread: bool,
    /// Nor a page, or what an annotation looks like: poppler gets the file.
    broken: bool,
    /// A /Kids or /Parent reference pointed back.
    cycle: bool,
    /// A nesting limit was reported.
    too_deep: bool,
}

impl<'d> Walk<'d, '_> {
    /// Reports a structure limit once.
    fn limit(&mut self, why: &str) {
        if !std::mem::replace(&mut self.too_deep, true) {
            self.m.limit(why);
        }
    }

    fn document(&mut self, doc: &'d Doc<'d>) -> Res<()> {
        let catalog = doc.trailer().key("Root")?;
        let root = self.or_broken(catalog.key("Pages"))?;
        let form = catalog.key("AcroForm").or_else(|e| self.failed(e))?;
        self.dr = form.key("DR").or_else(|e| self.failed(e))?;
        let mut visited = HashSet::from([root.ptr]);
        if root.kind() == Kind::Dict {
            self.pages(&root, 0, &mut visited)?;
        } else {
            self.broken = true;
        }
        self.form_fields(&form)?;
        self.embedded_files(&catalog)
    }

    /// Goes on without a part of a page: poppler gets the file.
    fn or_broken(&mut self, res: Res<Value<'d>>) -> Res<Value<'d>> {
        if let Err(Fail::Bad(_)) = res {
            self.broken = true;
            return Ok(Value::null());
        }
        res
    }

    /// Goes on without the text of a comment or a field.
    fn failed(&mut self, e: Fail) -> Res<Value<'d>> {
        match e {
            Fail::Bad(_) => self.unread = true,
            e => return Err(e),
        }
        Ok(Value::null())
    }

    /// The entry `key` of a comment or a field.
    fn part(&mut self, of: &Value<'d>, key: &str) -> Res<Value<'d>> {
        of.key(key).or_else(|e| self.failed(e))
    }

    fn element(&mut self, of: &Value<'d>, i: usize) -> Res<Value<'d>> {
        of.index(i).or_else(|e| self.failed(e))
    }

    /// Reads the annotations of a page: what they look like, comments, and the
    /// values of form fields. A value is mostly there several times (in the
    /// field, and as it is drawn); equal ones count once, as they are found
    /// in one file.
    fn annotations(&mut self, page: &Value<'d>, res: &Value<'d>) -> Res<()> {
        let list = self.part(page, "Annots")?;
        if list.ptr != page.ptr && !self.notes.insert(list.ptr) {
            return Ok(());
        }
        for i in 0..list.len() {
            if list.reference(i).is_some_and(|p| !self.notes.insert(p)) {
                continue;
            }
            let a = self.element(&list, i)?;
            if a.kind() != Kind::Dict {
                continue;
            }
            let look = self.part(&a, "AP")?;
            let look = self.part(&look, "N")?;
            if look.kind() == Kind::Dict {
                // One for each state, such as that of a check box.
                for state in look.keys() {
                    let v = look.key_of(&state).or_else(|e| self.failed(e))?;
                    self.look(&v, res)?;
                }
            }
            self.look(&look, res)?;
            for key in ["Subj", "Contents"] {
                self.value(&a, key, "")?;
            }
            self.rich(&a, "RC")?;
            // (An attached file, shown as an icon.)
            let file = self.part(&a, "FS")?;
            self.embedded_file(&file)?;
            // What a field does not say its parents do.
            self.fields.extend(list.reference(i));
            let mut field = a;
            for _ in 0..MAX_TREE_DEPTH {
                self.field(&field)?;
                let parent = self.part(&field, "Parent")?;
                if parent.kind() != Kind::Dict
                    || parent.ptr != field.ptr && !self.fields.insert(parent.ptr)
                {
                    break;
                }
                field = parent;
            }
        }
        Ok(())
    }

    /// Reads what an annotation looks like.
    fn look(&mut self, xo: &Value<'d>, page: &Value<'d>) -> Res<()> {
        if xo.kind() != Kind::Stream {
            return Ok(());
        }
        let own = xo.key("Resources");
        let res = own.and_then(|own| {
            let of = [&own, &self.dr, page];
            let res = of.into_iter().find(|r| r.kind() == Kind::Dict);
            let res = res.unwrap_or(page).clone();
            if !self.forms.insert((xo.ptr, res.ptr)) {
                return Ok(());
            }
            self.content(xo, &res, 1)
        });
        match res {
            Err(Fail::Bad(_)) => self.broken = true,
            res => return res,
        }
        Ok(())
    }

    /// Hands over the files attached to a document.
    fn embedded_files(&mut self, catalog: &Value<'d>) -> Res<()> {
        let names = self.part(catalog, "Names")?;
        let mut left = vec![(self.part(&names, "EmbeddedFiles")?, 0)];
        let mut seen = HashSet::new();
        while let Some((node, depth)) = left.pop() {
            if depth > MAX_TREE_DEPTH || seen.len() > MAX_FIELDS {
                self.limit("PDF 첨부 파일 수·중첩 한도 초과 (일부 미검사)");
                return Ok(());
            }
            // Pairs of a name and a file.
            let list = self.part(&node, "Names")?;
            for i in (1..list.len()).step_by(2) {
                let file = self.element(&list, i)?;
                self.embedded_file(&file)?;
            }
            let kids = self.part(&node, "Kids")?;
            for i in 0..kids.len() {
                if kids.reference(i).is_some_and(|p| seen.insert(p)) {
                    left.push((self.element(&kids, i)?, depth + 1));
                }
            }
        }
        // (Mostly the same ones.)
        let list = self.part(catalog, "AF")?;
        for i in 0..list.len() {
            let file = self.element(&list, i)?;
            self.embedded_file(&file)?;
        }
        Ok(())
    }

    /// Hands over an attached file, once.
    fn embedded_file(&mut self, spec: &Value<'d>) -> Res<()> {
        if spec.kind() != Kind::Dict {
            return Ok(());
        }
        let data = self.part(spec, "EF")?;
        let mut name = String::new();
        for key in ["UF", "F", "Desc"] {
            if name.is_empty() {
                name = text_string(&self.part(spec, key)?.string());
            }
        }
        for key in ["UF", "F", "DOS", "Mac", "Unix"] {
            let file = self.part(&data, key)?;
            if file.kind() == Kind::Stream && self.files.insert(file.ptr) {
                let b = self.stream_text(&file)?;
                self.w.out.file(&name, &b);
            }
        }
        Ok(())
    }

    /// Reads the fields of a form, also those on no page, and the data of an
    /// XFA form.
    fn form_fields(&mut self, form: &Value<'d>) -> Res<()> {
        let list = self.part(form, "Fields")?;
        let mut left = vec![(list, 0)];
        let (mut seen, mut n) = (HashSet::new(), 0);
        while let Some((list, depth)) = left.pop() {
            for i in 0..list.len() {
                n += 1;
                if n > MAX_FIELDS || depth > MAX_TREE_DEPTH {
                    self.limit("PDF 양식 필드 수·중첩 한도 초과 (일부 미검사)");
                    return Ok(());
                }
                let own = list.reference(i);
                if own.is_some_and(|p| !seen.insert(p)) {
                    continue;
                }
                let f = self.element(&list, i)?;
                if f.kind() != Kind::Dict {
                    continue;
                }
                if own.is_none_or(|p| self.fields.insert(p)) {
                    self.field(&f)?;
                }
                let kids = self.part(&f, "Kids")?;
                if kids.kind() == Kind::Array {
                    left.push((kids, depth + 1));
                }
            }
        }
        let xfa = self.part(form, "XFA")?;
        let mut xml = Vec::new();
        if xfa.kind() == Kind::Array {
            // Pairs of a name and a part of the document.
            for i in 0..xfa.len() {
                let part = self.element(&xfa, i)?;
                xml.extend(self.stream_text(&part)?);
            }
        } else {
            xml = self.stream_text(&xfa)?;
        }
        // (The rest is the layout and its scripts.)
        let xml = String::from_utf8_lossy(&xml);
        if let Some(at) = xml.find("<xfa:datasets") {
            let data = &xml[at..];
            let end = data.find("</xfa:datasets").unwrap_or(data.len());
            self.w.note(self.m, &between_tags(&data[..end]))?;
        }
        Ok(())
    }

    /// Writes the values of one field, after its name: that may be all that
    /// says what they are.
    fn field(&mut self, f: &Value<'d>) -> Res<()> {
        let mut label = String::new();
        for key in ["TU", "T"] {
            let name = self.part(f, key)?;
            if name.kind() == Kind::Str {
                label += &format!("{} ", text_string(&name.string()).trim());
            }
        }
        let label = match label.trim() {
            "" => String::new(),
            l => format!("{l}: "),
        };
        for key in ["V", "DV", "Opt"] {
            self.value(f, key, &label)?;
        }
        self.rich(f, "RV")
    }

    /// Writes a text: a string, a stream, or a list of them (or of pairs).
    fn value(&mut self, of: &Value<'d>, key: &str, label: &str) -> Res<()> {
        let v = self.part(of, key)?;
        let mut left = vec![(v, 0)];
        while let Some((v, depth)) = left.pop() {
            let text = match v.kind() {
                Kind::Str => text_string(&v.string()),
                Kind::Name => match &*v.name() {
                    b"Off" | b"Yes" | b"On" => continue,
                    n => text_string(n),
                },
                Kind::Int => v.int().to_string(),
                Kind::Stream => text_string(&self.stream_text(&v)?),
                Kind::Array if depth < 2 => {
                    for i in (0..v.len()).rev() {
                        left.push((self.element(&v, i)?, depth + 1));
                    }
                    continue;
                }
                _ => continue,
            };
            if !text.trim().is_empty() {
                self.w.note(self.m, &format!("{label}{text}"))?;
            }
        }
        Ok(())
    }

    /// Writes formatted text (XHTML).
    fn rich(&mut self, of: &Value<'d>, key: &str) -> Res<()> {
        let v = self.part(of, key)?;
        let xml = match v.kind() {
            Kind::Str => text_string(&v.string()),
            _ => text_string(&self.stream_text(&v)?),
        };
        if xml.trim().is_empty() {
            return Ok(());
        }
        self.w.note(self.m, &normalize_text(&xml, true))
    }

    /// The data of a stream (nothing for anything else), charged to the
    /// budget.
    fn stream_text(&mut self, v: &Value<'d>) -> Res<Vec<u8>> {
        let mut out = Vec::new();
        if v.kind() != Kind::Stream {
            return Ok(out);
        }
        if self.m.exhausted() {
            return Err(Fail::Stop);
        }
        let most = self.m.budget as u64 + 1;
        let res = v
            .reader()
            .and_then(|r| Ok(r.take(most).read_to_end(&mut out)?));
        if let Err(e) = res {
            self.failed(e)?;
        }
        if !self.m.charge(out.len() as i64) {
            return Err(Fail::Stop);
        }
        Ok(out)
    }

    /// Walks the page tree below `node` in document order.
    fn pages(&mut self, node: &Value<'d>, depth: usize, visited: &mut HashSet<Ptr>) -> Res<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            self.limit("PDF 페이지 수 한도 초과 (일부 미검사)");
            return Err(Fail::Stop);
        }
        if node.kind() != Kind::Dict {
            return Ok(());
        }
        let (kids, kind) = (node.key("Kids")?, node.key("Type")?);
        if kind.is_name("Page") || !kind.is_name("Pages") && kids.kind() != Kind::Array {
            let res = self.inherited(node, "Resources");
            let resources = self.or_broken(res)?;
            // (The other pages are read, for their comments: poppler does not.)
            let res = node.key("Contents");
            let res = res.and_then(|c| self.content(&c, &resources, 0));
            self.or_broken(res.map(|()| Value::null()))?;
            return self.annotations(node, &resources);
        }
        for i in 0..kids.len() {
            let kid = kids.index(i);
            let kid = self.or_broken(kid)?;
            if kid.kind() != Kind::Dict {
                self.broken = true;
                continue;
            }
            // A kid read through a reference is visited once (a reference
            // back up the tree is a cycle). A direct kid carries its parent's
            // reference and cannot form a cycle on its own; the depth and
            // node limits bound it (and a kid that refers to its own node).
            if kid.ptr != node.ptr && !visited.insert(kid.ptr) {
                self.cycle = true;
                continue;
            }
            if depth + 1 > MAX_TREE_DEPTH {
                self.limit("PDF 페이지 트리 중첩 한도 초과 (일부 미검사)");
                continue;
            }
            self.pages(&kid, depth + 1, visited)?;
        }
        Ok(())
    }

    /// Looks `key` up on the page and its ancestors, visiting each object
    /// once.
    fn inherited(&mut self, page: &Value<'d>, key: &str) -> Res<Value<'d>> {
        let mut seen = HashSet::new();
        let mut v = page.clone();
        for _ in 0..MAX_TREE_DEPTH {
            if v.kind() != Kind::Dict {
                return Ok(Value::null());
            }
            let r = v.key(key)?;
            if !r.is_null() {
                return Ok(r);
            }
            if !seen.insert(v.ptr) {
                break;
            }
            v = v.key("Parent")?;
        }
        if v.kind() == Kind::Dict {
            self.cycle = true; // or longer than any real tree
        }
        Ok(Value::null())
    }

    /// The fonts of a resource dictionary by resource name.
    fn fonts_of(&mut self, res: &Value<'d>) -> Res<HashMap<Rc<[u8]>, FontRef<'d>>> {
        let dict = res.key("Font")?;
        let mut out = HashMap::new();
        for name in dict.keys() {
            let v = dict.key_of(&name)?;
            if v.kind() != Kind::Dict {
                continue;
            }
            let key = (v.ptr, (v.ptr == dict.ptr).then(|| name.clone()));
            if !self.fonts.contains_key(&key) {
                self.measure(&v.key("ToUnicode")?)?;
                let f = Rc::new(RefCell::new(Font::new(Some(v))));
                self.fonts.insert(key.clone(), f);
            }
            out.insert(name, self.fonts[&key].clone());
        }
        Ok(out)
    }

    /// Charges the decompressed size of a stream (or array of them) to the
    /// budget without keeping it.
    fn measure(&mut self, v: &Value<'d>) -> Res<()> {
        if v.kind() == Kind::Array {
            // One level only: the elements of a content array are streams (an
            // array that contains itself would recurse without end).
            for i in 0..v.len() {
                let e = v.index(i)?;
                if e.kind() == Kind::Stream {
                    self.measure(&e)?;
                }
            }
            return Ok(());
        }
        if v.kind() != Kind::Stream {
            return Ok(());
        }
        if self.m.exhausted() {
            return Err(Fail::Stop);
        }
        let mut r = v.reader()?.take(self.m.budget as u64 + 1);
        let (mut buf, mut size) = ([0; 8 << 10], 0);
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => size += n as i64,
                Err(e) => match Fail::from(e) {
                    // The interpreter meets it again.
                    Fail::Bad(_) => break,
                    e => return Err(e),
                },
            }
        }
        if !self.m.charge(size) {
            return Err(Fail::Stop);
        }
        Ok(())
    }

    fn brk(&mut self, at: &mut Place<'d>) {
        at.shown = false;
        self.w.break_text();
    }

    /// Interprets a content stream (or array of streams) with the given
    /// resources, writing the text shown with the separators its positions
    /// imply.
    fn content(&mut self, strm: &Value<'d>, res: &Value<'d>, depth: usize) -> Res<()> {
        if strm.kind() != Kind::Stream && strm.kind() != Kind::Array {
            return Ok(());
        }
        let fonts = self.fonts_of(res)?;
        self.measure(strm)?;
        let mut at = Place::new(self.w.spaced);
        self.brk(&mut at);
        let done = interpret(strm, &mut |stack, op| {
            let args = std::mem::take(stack);
            let bad = Err(Fail::Bad("operands of a text operator"));
            match op {
                b"Tf" => {
                    let [name, size] = &args[..] else {
                        return bad;
                    };
                    (at.s.font, at.s.size) = (None, size.float());
                    if let Some(f) = fonts.get(&name.name()) {
                        if !f.borrow_mut().load()? {
                            self.limit("PDF 글꼴 문자표 크기 한도 초과 (일부 미검사)");
                        }
                        at.s.font = Some(f.clone());
                    }
                }
                b"\"" => {
                    let [word, char, s] = &args[..] else {
                        return bad;
                    };
                    (at.s.word_sp, at.s.char_sp) = (word.float(), char.float());
                    at.next_line();
                    self.show(&mut at, &s.string())?;
                }
                b"'" | b"Tj" => {
                    let [s] = &args[..] else {
                        return bad;
                    };
                    if op == b"'" {
                        at.next_line();
                    }
                    self.show(&mut at, &s.string())?;
                }
                b"TJ" => {
                    let [v] = &args[..] else {
                        return bad;
                    };
                    for i in 0..v.len() {
                        let e = v.index(i)?;
                        match e.kind() {
                            Kind::Str => self.show(&mut at, &e.string())?,
                            Kind::Int | Kind::Real => at.kern(e.float()),
                            _ => {}
                        }
                    }
                }
                b"Do" => {
                    if let [name] = &args[..] {
                        self.brk(&mut at);
                        self.form(res, &name.name(), depth)?;
                        at.spaced = self.w.spaced;
                    }
                }
                b"EI" => self.inline_image(&args),
                _ => at.op(op, &args),
            }
            Ok(())
        });
        self.w.break_text();
        done
    }

    /// Keeps a picture that is part of a content stream (keys and values, then
    /// its data), unless it is an icon.
    fn inline_image(&mut self, args: &[Value<'d>]) {
        let Some((data, dict)) = args.split_last() else {
            return;
        };
        let (mut size, mut head) = ([0; 2], Vec::new());
        for pair in dict.chunks_exact(2) {
            let name = pair[0].name();
            let long: &[u8] = match &*name {
                b"W" | b"Width" => {
                    size[0] = pair[1].int();
                    b"Width"
                }
                b"H" | b"Height" => {
                    size[1] = pair[1].int();
                    b"Height"
                }
                b"BPC" => b"BitsPerComponent",
                b"F" => b"Filter",
                b"IM" => b"ImageMask",
                // (Its entries are looked for by name.)
                b"DP" | b"DecodeParms" => b"",
                n => n,
            };
            head.extend(if long.is_empty() { &b""[..] } else { b"/" });
            head.extend(long);
            head.push(b' ');
            pair[1].write_short(&mut head);
            head.push(b' ');
        }
        let size = size.map(|n| usize::try_from(n).unwrap_or(0).min(1 << 30));
        if !super::image::is_icon(self.m, size[0], size[1]) {
            self.m.inline.push((head, data.string()));
        }
    }

    fn show(&mut self, at: &mut Place<'d>, raw: &[u8]) -> Res<()> {
        let text = match &at.s.font {
            None => raw.to_vec(),
            Some(f) => {
                let mut f = f.borrow_mut();
                self.steps -= f.cost.saturating_mul(raw.len() as i64);
                if self.steps < 0 {
                    self.limit("PDF 글꼴 문자표 해석 한도 초과 (일부 미검사)");
                    return Err(Fail::Stop);
                }
                let most = usize::try_from(self.m.budget).unwrap_or(0);
                f.decode(raw, &|n| n <= most)?
            }
        };
        let mut text = plain_hyphens(valid_utf8(text));
        text.retain(|c| c != CELL);
        let chars = text.chars().count();
        if chars > 0 {
            let j = at.joint(chars);
            if at.spaced && !self.w.spaced {
                self.w.set_spaced();
            }
            self.w.show(self.m, &text, j)?;
        }
        at.advance(raw, &text, chars);
        Ok(())
    }

    /// Reads the text of the Form XObject drawn by "/name Do": once per form
    /// and resources (which also ends a form that draws itself), within
    /// [`MAX_FORM_DEPTH`].
    fn form(&mut self, res: &Value<'d>, name: &[u8], depth: usize) -> Res<()> {
        let xo = res.key("XObject")?.key_of(name)?;
        if xo.kind() != Kind::Stream || !xo.key("Subtype")?.is_name("Form") {
            return Ok(());
        }
        if depth + 1 > MAX_FORM_DEPTH {
            self.limit("PDF 양식 개체 중첩 한도 초과 (일부 미검사)");
            return Ok(());
        }
        let own = xo.key("Resources")?;
        let own = if own.kind() == Kind::Dict {
            own
        } else {
            res.clone()
        };
        if !self.forms.insert((xo.ptr, own.ptr)) {
            return Ok(());
        }
        self.content(&xo, &own, depth + 1)
    }
}
