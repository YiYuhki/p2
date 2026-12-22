//! What surrounds a number decides whether it is a mobile number, an account
//! or a reference. The Go `internal/dlp/context.go` holds the same rules;
//! both are tested with `internal/dlp/testdata/detection/cases.json`.

use super::detectors::digits;
use super::scan::{has_context, CELL};

/// What a detector's surroundings say about one candidate value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Verdict {
    /// It is something else.
    Reject,
    /// Nothing says what it is. It counts when its column's header does, or
    /// once a value of the same shape is confirmed in the same location.
    Pending,
    Confirmed,
}

// ---- mobile numbers ----

/// Byte spans of mobile numbers: 01X-XXX(X)-XXXX, and the international form
/// (+82 10-..., +82-10-..., +82 (0)10 ..., +8210...). Groups are joined by
/// nothing or by up to 3 of space, '-' and '.', at most one of them not a
/// space.
pub(super) fn mobile_spans(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if (c != b'0' && c != b'+') || (i > 0 && b[i - 1].is_ascii_digit()) {
            i += 1;
            continue;
        }
        let mut p = i + 1;
        if c == b'+' {
            if !b[i..].starts_with(b"+82") {
                i += 1;
                continue;
            }
            p = skip(b, i + 3, b" .-)", 3);
            if b[p..].starts_with(b"(0)") {
                p = skip(b, p + 3, b" .-", 2);
            } else if b.get(p) == Some(&b'0') {
                p += 1;
            }
        }
        match mobile_end(b, p) {
            Some(end) => {
                out.push((i, end));
                i = end;
            }
            None => i += 1,
        }
    }
    out
}

fn skip(b: &[u8], p: usize, set: &[u8], limit: usize) -> usize {
    p + b[p..]
        .iter()
        .take(limit)
        .take_while(|c| set.contains(c))
        .count()
}

/// The end of a mobile number whose carrier code without its 0 (10, 11,
/// 16...) starts at `p`.
fn mobile_end(b: &[u8], p: usize) -> Option<usize> {
    if b.get(p) != Some(&b'1') || !b"016789".contains(b.get(p + 1)?) {
        return None;
    }
    let run = |p: usize| skip(b, p, b"0123456789", 9);
    let a = skip_group_sep(b, p + 2);
    let e = run(a);
    match e - a {
        7 | 8 => Some(e),
        3 | 4 => {
            let c = skip_group_sep(b, e);
            let d = run(c);
            (c > e && d - c == 4).then_some(d)
        }
        _ => None,
    }
}

fn skip_group_sep(b: &[u8], p: usize) -> usize {
    let mut punct = 0;
    for (k, c) in b[p..].iter().take(4).enumerate() {
        match c {
            b' ' => continue,
            b'-' | b'.' if punct == 0 => punct += 1,
            _ => return p + k,
        }
    }
    p
}

/// The domestic form of a mobile number, digits only: the same number
/// written in several ways is one value.
pub(super) fn mobile_key(v: &str) -> String {
    let d = digits(v);
    let d = match d.strip_prefix("82") {
        Some(r) if v.starts_with('+') => r,
        _ => &d,
    };
    if d.starts_with('0') {
        d.to_string()
    } else {
        format!("0{d}")
    }
}

// ---- accounts and licences ----

/// Whether an account-shaped value is an account.
pub(super) fn check_account(
    text: &str,
    lower: &str,
    start: usize,
    end: usize,
    kws: &[String],
) -> Verdict {
    let (label, numbered) = label_before(lower, start);
    if after_country_code(text, start) || is_ref_label(label, numbered) {
        return Verdict::Reject;
    }
    let bank = beside_short_bank_name(text, start, end);
    if starts_with_date(&text[start..end]) && !bank && !ends_with_any(label, ACCOUNT_LABELS) {
        return Verdict::Reject;
    }
    if bank || has_context(text, lower, start, end, kws) {
        return Verdict::Confirmed;
    }
    Verdict::Pending
}

/// The same for driver licence numbers, whose shape document numbers share.
pub(super) fn check_licence(
    text: &str,
    lower: &str,
    start: usize,
    end: usize,
    kws: &[String],
) -> Verdict {
    let (label, numbered) = label_before(lower, start);
    if is_ref_label(label, numbered) {
        Verdict::Reject
    } else if has_context(text, lower, start, end, kws) {
        Verdict::Confirmed
    } else {
        Verdict::Pending
    }
}

/// `v` with every digit replaced, so values compare by layout.
pub(super) fn number_shape(v: &str) -> String {
    v.chars()
        .map(|c| if c.is_ascii_digit() { '9' } else { c })
        .collect()
}

/// A value whose first groups read as a date: a year (1990-2049), then MM or
/// MMDD ("2026-1101-100000", "2026-11-000123"; day 00 is accepted, serial
/// numbers have it). "2012-345-678901" and "2012-34-567890" are not dates.
fn starts_with_date(v: &str) -> bool {
    let g: Vec<&str> = v.split('-').collect();
    if g.len() < 3 || g[0].len() != 4 || !("1990"..="2049").contains(&g[0]) {
        return false;
    }
    let month = |m: &str| ("01"..="12").contains(&m);
    match g[1].len() {
        2 => month(g[1]),
        4 => month(&g[1][..2]) && &g[1][2..] <= "31",
        _ => false,
    }
}

/// A value that is the rest of an international phone number ("+82-10-...",
/// "+82 (0)10-...", "+1 415-...").
fn after_country_code(text: &str, start: usize) -> bool {
    let b = text.as_bytes();
    let back = |p: usize, set: &[u8], limit: usize| {
        p - b[..p]
            .iter()
            .rev()
            .take(limit)
            .take_while(|c| set.contains(c))
            .count()
    };
    let mut p = back(start, b" .-", 2);
    if b[..p].ends_with(b"(0)") {
        p -= 3;
    }
    p = back(p, b" .-)", 3);
    p = back(p, b"0123456789", 3);
    p > 0 && b[p - 1] == b'+'
}

/// Characters that may stand between a label and its value ("거래번호: ",
/// "ref #").
const LABEL_SEPS: &[char] = &[
    ' ', '\t', CELL, ':', '#', '.', '(', '[', '=', '"', '\'', '-', '/', '_', '：',
];

/// Bytes looked at for a label right before a value.
const LABEL_WINDOW: usize = 64;

/// Bound the markup skipped before a value.
const MAX_LABEL_TAGS: usize = 12;
const MAX_TAG_LEN: usize = 256;

/// The text directly before a value, without separators and without a word
/// for "number", and whether there was one. In HTML source the markup between
/// them is skipped, up to a line or row of the document.
fn label_before(lower: &str, start: usize) -> (&str, bool) {
    const WS: &[u8] = b" \t\r\n";
    let b = lower.as_bytes();
    let mut p = start;
    for _ in 0..MAX_LABEL_TAGS {
        let ws = b[..p]
            .iter()
            .rev()
            .take(MAX_TAG_LEN)
            .take_while(|c| WS.contains(c))
            .count();
        let q = p - ws;
        if q == 0 || b[q - 1] != b'>' {
            break;
        }
        let lo = q.saturating_sub(MAX_TAG_LEN);
        let Some(i) = b[lo..q].iter().rposition(|&c| c == b'<') else {
            break;
        };
        let tag = &b[lo + i + 1..q];
        let tag = tag.strip_prefix(b"/").unwrap_or(tag);
        if tag.starts_with(b"br") || tag.starts_with(b"tr") {
            break;
        }
        p = lo + i;
    }
    if p < start {
        p = lower[..p].trim_end_matches([' ', '\t', '\r', '\n']).len();
    }
    let mut lo = p.saturating_sub(LABEL_WINDOW);
    while !lower.is_char_boundary(lo) {
        lo += 1;
    }
    split_label(&lower[lo..p])
}

pub(super) fn split_label(s: &str) -> (&str, bool) {
    let s = s.trim_end_matches(LABEL_SEPS);
    for w in ["번호는", "번호", "코드", "number", "num", "no", "id"] {
        if ends_with_word(s, w) {
            return (s[..s.len() - w.len()].trim_end_matches(LABEL_SEPS), true);
        }
    }
    (s, false)
}

/// `s` ends with `w`; an ASCII `w` must be a whole word.
fn ends_with_word(s: &str, w: &str) -> bool {
    s.strip_suffix(w)
        .is_some_and(|r| !w.is_ascii() || !r.as_bytes().last().is_some_and(u8::is_ascii_alphabetic))
}

fn ends_with_any(s: &str, words: &[&str]) -> bool {
    words.iter().any(|w| ends_with_word(s, w))
}

/// Words that name a reference number by themselves.
const REF_WORDS: &[&str] = &[
    "전표",
    "송장",
    "운송장",
    "인보이스",
    "청구서",
    "견적서",
    "발주서",
    "계약서",
    "영수증",
    "세금계산서",
    "참조",
    "ref",
    "refno",
    "reference",
    "order",
    "orderno",
    "invoice",
    "invoiceno",
    "inv",
    "receipt",
    "tracking",
    "transaction",
    "txn",
    "voucher",
    "shipment",
    "waybill",
    "awb",
    "ticket",
    "quote",
    "quotation",
    "contract",
    "document",
    "doc",
    "po",
    "serial",
];

/// Words that do only together with a word for "number" ("거래번호" names a
/// reference, "거래" does not).
const REF_NUMBER_WORDS: &[&str] = &[
    "거래", "주문", "접수", "문서", "관리", "승인", "예약", "계약", "견적", "발주", "청구", "품의",
    "배송", "등기", "고객", "회원", "신청", "요청", "처리", "일련", "제품", "상품", "결제", "이체",
    "사건",
];

const ACCOUNT_LABELS: &[&str] = &[
    "계좌",
    "은행",
    "뱅크",
    "농협",
    "신한",
    "수협",
    "신협",
    "우체국",
    "새마을",
    "새마을금고",
    "토스",
    "kb",
    "ibk",
    "account",
    "acct",
    "a/c",
];

pub(super) fn is_ref_label(label: &str, numbered: bool) -> bool {
    ends_with_any(label, REF_WORDS) || (numbered && ends_with_any(label, REF_NUMBER_WORDS))
}

/// Bank names that are also ordinary words (우리 "we", 하나 "one", 기업
/// "company"): they only count as a whole cell or word directly beside an
/// account-shaped value.
const SHORT_BANK_NAMES: &[&str] = &["국민", "우리", "하나", "기업"];

/// Bounds the separators between a bank name and its account.
const MAX_BANK_GAP: usize = 24;

fn beside_short_bank_name(text: &str, start: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let gap = b[..start]
        .iter()
        .rev()
        .take(MAX_BANK_GAP)
        .take_while(|c| b" \t\x1f\r\n,|\"':([-/".contains(c))
        .count();
    if gap > 0 {
        let head = &text[..start - gap];
        if let Some(r) = SHORT_BANK_NAMES.iter().find_map(|w| head.strip_suffix(w)) {
            // "한빛기업" and "(주)하나" are company names.
            return !r
                .chars()
                .next_back()
                .is_some_and(|c| c == ')' || c == '㈜' || c.is_alphabetic() || c.is_numeric());
        }
    }
    // After the value the name must fill its cell: "... 하나 더" does not.
    let p = skip(b, end, b" \t\x1f\r\n,|\"'(/", MAX_BANK_GAP);
    let gap = &b[end..p];
    let cell = gap.iter().position(|&c| c == CELL as u8);
    let starts_next_row = gap
        .iter()
        .rposition(|&c| c == b'\n')
        .is_some_and(|nl| cell.map_or(true, |c| c < nl));
    if gap.is_empty() || starts_next_row {
        return false;
    }
    SHORT_BANK_NAMES
        .iter()
        .find_map(|w| text[p..].strip_prefix(w))
        .is_some_and(|r| {
            let q = skip(r.as_bytes(), 0, b" ", MAX_BANK_GAP);
            r.as_bytes()
                .get(q)
                .map_or(true, |c| b"\t\x1f\r\n,|)\"'/;".contains(c))
        })
}
