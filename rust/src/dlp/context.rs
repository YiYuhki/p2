//! What surrounds a number decides whether it is a mobile number, an account
//! or a reference. The Go `internal/dlp/context.go` holds the same rules;
//! both are tested with `internal/dlp/testdata/detection/cases.json`, and what
//! differs here with `rust/testdata/detection/cases.json`.

use super::detectors::{digits, is_barcode, valid_biz_reg, valid_card, valid_ean13};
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
        if (c != b'0' && c != b'+')
            || (i > 0 && b[i - 1].is_ascii_digit())
            || is_decimal_mobile(b, i)
        {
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

/// The digits at `start` follow "digit.": they are read as the decimals of a
/// number ("3258.0103155339807").
pub(super) fn is_fraction(b: &[u8], start: usize) -> bool {
    start >= 2 && b[start - 1] == b'.' && b[start - 2].is_ascii_digit()
}

/// Decimals that hold a whole mobile number: 10 digits or more without a
/// separator. "1.010-1234-5678" is none.
fn is_decimal_mobile(b: &[u8], start: usize) -> bool {
    is_fraction(b, start) && skip(b, start, b"0123456789", 10) == start + 10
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
    let new = b[p + 1] == b'0';
    let run = |p: usize| skip(b, p, b"0123456789", 9);
    let a = skip_group_sep(b, p + 2);
    let e = run(a);
    match e - a {
        // 010 is followed by 8 digits, the old codes by 7 or 8.
        n @ (7 | 8) => (n == 8 || !new).then_some(e),
        n @ (3 | 4) => {
            let c = skip_group_sep(b, e);
            let d = run(c);
            (c > e && d - c == 4 && (n == 4 || !new)).then_some(d)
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

// ---- numbers in links, names and logs ----

/// Bytes looked at before a value for the start of its link, and after it for
/// the end of its file name.
const LINK_WINDOW: usize = 1024;
const NAME_WINDOW: usize = 100;

const FILE_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "svg", "bmp", "ico", "heic", "tif", "tiff", "pdf", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx", "hwp", "hwpx", "txt", "csv", "log", "json", "xml", "htm",
    "html", "js", "css", "eml", "msg", "zip", "gz", "7z", "tar", "mp3", "mp4", "mov", "avi", "wav",
];

/// A byte that ends a link: text around it, not part of it. (A comma may be in
/// one, but separates the columns of a table more often.)
fn ends_link(b: &[u8], i: usize) -> bool {
    match b[i] {
        // "&amp;" in HTML source.
        b';' => !b[..i].ends_with(b"&amp"),
        c => c <= b' ' || c >= 0x7f || b"\"'`<>()[]{}|,".contains(&c),
    }
}

/// The digits at [start, end) are part of the path or the query of a link, of
/// a Content-ID or Message-ID, or of the name of a file.
pub(super) fn in_link_or_name(text: &str, start: usize, end: usize) -> bool {
    let b = text.as_bytes();
    let lo = start.saturating_sub(LINK_WINDOW);
    let s = (lo..start)
        .rev()
        .find(|&i| ends_link(b, i))
        .map_or(lo, |i| i + 1);
    let head = &b[s..start];
    let has = |w: &[u8]| head.windows(w.len()).any(|x| x == w);
    let starts = |w: &[u8]| head.len() >= w.len() && head[..w.len()].eq_ignore_ascii_case(w);
    if has(b"://") || has(b":\\/\\/") || starts(b"www.") || starts(b"cid:") {
        return true;
    }
    // A path without its host ("GET /api/orders/123", "/view?id=123"), not
    // fields that slashes separate ("홍길동/123/서울").
    if head.len() > 2
        && head[0] == b'/'
        && head[1].is_ascii_alphabetic()
        && (s == 0 || b[s - 1] < 0x80)
        && (head.contains(&b'?') || head.iter().filter(|&&c| c == b'/').count() > 2)
    {
        return true;
    }
    let hi = b.len().min(end + NAME_WINDOW);
    let e = (end..hi).find(|&i| ends_link(b, i)).unwrap_or(hi);
    let tail = &b[end..e];
    if s > 0 && b[s - 1] == b'<' && b.get(e) == Some(&b'>') && tail.contains(&b'@') {
        return true;
    }
    (0..tail.len()).filter(|&i| tail[i] == b'.').any(|i| {
        let n = tail[i + 1..]
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric())
            .count();
        n < 5 && {
            let ext = &tail[i + 1..i + 1 + n];
            FILE_EXTS
                .iter()
                .any(|w| ext.eq_ignore_ascii_case(w.as_bytes()))
        }
    })
}

/// What keys of ids, times and counters end in: "id", "orderId", "trace_id",
/// "ts".
const ID_KEYS: &[&str] = &[
    "id",
    "ids",
    "uuid",
    "guid",
    "ts",
    "timestamp",
    "epoch",
    "seq",
    "nonce",
    "idx",
    "index",
    "snowflake",
    "tid",
    "txid",
    "trace",
    "barcode",
    "ean",
    "gtin",
    "upc",
];
/// The same, as the last word of several ("created_at").
const ID_KEY_ENDS: &[&str] = &["at", "time", "date", "ms", "us", "ns", "millis"];
/// Carriers, directly before a tracking number.
const CARRIERS: &[&str] = &["fedex", "dhl", "usps", "ups", "ems"];
const SHIPMENT_WORDS: &[&str] = &["tracking", "waybill", "awb", "운송장", "송장", "등기"];

/// The last word of a key ("At" of "createdAt", "id" of "order_id") and
/// whether there are others before it.
fn last_key_word(key: &[u8]) -> (&[u8], bool) {
    let i = (1..key.len())
        .rev()
        .find(|&i| {
            !key[i - 1].is_ascii_alphanumeric()
                || key[i - 1].is_ascii_lowercase() && key[i].is_ascii_uppercase()
        })
        .unwrap_or(0);
    (&key[i..], i > 0)
}

fn is_key_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.'
}

/// A key or a column header that names an id, a time or a counter.
pub(super) fn is_id_key(key: &[u8]) -> bool {
    let (word, compound) = last_key_word(key);
    let is = |w: &&str| word.eq_ignore_ascii_case(w.as_bytes());
    key.iter().all(|&c| is_key_byte(c))
        && (ID_KEYS.iter().any(is) || compound && ID_KEY_ENDS.iter().any(is))
}

/// The value at `start` is that of a key which names an id, a time or (with the
/// label before it) a reference (`"order_id": "123"`, "ts=123"), or a carrier
/// stands before it. "ref 123" is prose.
fn after_id_key(text: &str, start: usize, label: &str, numbered: bool) -> bool {
    let b = &text.as_bytes()[..start];
    let sep = b
        .iter()
        .rev()
        .take(8)
        .take_while(|c| b" \t:=\"'#".contains(c))
        .count();
    let (b, sep) = b.split_at(start - sep);
    let n = b
        .iter()
        .rev()
        .take(LABEL_WINDOW)
        .take_while(|&&c| is_key_byte(c))
        .count();
    let key = &b[b.len() - n..];
    let assigned = sep.iter().any(|c| b":=".contains(c));
    assigned && is_id_key(key)
        || (assigned || numbered) && is_ref_label(label, numbered)
        || ends_with_any(label, SHIPMENT_WORDS)
        || !sep.is_empty()
            && CARRIERS
                .iter()
                .any(|w| key.eq_ignore_ascii_case(w.as_bytes()))
}

/// Whether a card number written without separators, with a word for a card
/// near it, is one. One in ten numbers passes the check digit, and many ids
/// begin like a card: in a link, after the key of an id or a reference, with
/// 17 or 18 digits (Snowflake ids) or as a barcode it needs a label directly
/// before it. `Pending`: it does not count in a column of ids.
pub(super) fn check_plain_card(text: &str, lower: &str, start: usize, end: usize) -> Verdict {
    let (label, numbered) = label_before(lower, start);
    let word = label
        .rsplit(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap_or("");
    // "카드지갑" is none.
    let card = ["카드", "card"].iter().any(|w| {
        let after = word.rfind(w).map(|i| &word[i + w.len()..]);
        after.is_some_and(|r| {
            r.is_empty()
                || ["번호", "넘버", "num", "no"]
                    .iter()
                    .any(|n| r.starts_with(n))
        })
    });
    if card || word == "pan" {
        return Verdict::Confirmed;
    }
    let n = end - start;
    if after_id_key(text, start, label, numbered)
        || (n == 17 || n == 18)
        || valid_ean13(&text[start..end])
        || in_link_or_name(text, start, end)
    {
        return Verdict::Reject;
    }
    Verdict::Pending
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
    if after_country_code(text, start) || is_ref_label(label, numbered) || is_isbn(text, start) {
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

/// A hyphenated ISBN: 978 or 979 and 13 digits in all, in its 5 groups or
/// with a valid check digit.
fn is_isbn(text: &str, start: usize) -> bool {
    let b = &text.as_bytes()[start..];
    if !b.starts_with(b"978-") && !b.starts_with(b"979-") {
        return false;
    }
    let v = text[start..start + skip(b, 0, b"0123456789-", 20)].trim_end_matches('-');
    let d = digits(v);
    d.len() == 13 && (v.split('-').count() >= 5 || valid_ean13(&d))
}

/// Characters that may stand between a label and an account without hyphens
/// ("계좌번호(국민은행): 123...").
const DIRECT_SEPS: &[char] = &[
    ' ', '\t', CELL, ':', '#', '.', '(', '[', '=', '"', '\'', '-', '/', '_', ')', ']', '：',
];

/// The end of the account written without hyphens at `start`: 10-16 digits,
/// contiguous or in space-separated groups ("123456 01 234567"), directly
/// after 계좌, 계좌번호 or a bank name. Only 계좌 may be in the cell before it.
pub(super) fn direct_account(text: &str, lower: &str, start: usize) -> Option<usize> {
    let mut lo = start.saturating_sub(LABEL_WINDOW);
    while !lower.is_char_boundary(lo) {
        lo += 1;
    }
    let before = lower[lo..start].trim_end_matches(DIRECT_SEPS);
    let gap = &lower[lo + before.len()..start];
    if gap.is_empty() || gap.len() > MAX_BANK_GAP {
        return None;
    }
    let end = plain_account_end(text, start)?;
    let (label, numbered) = split_label(before);
    if label.ends_with("_kb") {
        return None; // kilobytes
    }
    if label.ends_with("계좌") || label.ends_with("계좌는") {
        return Some(end);
    }
    if numbered || gap.contains(['\t', CELL]) {
        return None;
    }
    let d = digits(&text[start..end]);
    let named = ends_with_any(label, BANK_NAMES)
        || label
            .strip_suffix("은행")
            .is_some_and(|r| r.chars().next_back().is_some_and(char::is_alphabetic))
        // A 13-digit number there is a parcel's.
        || (label.ends_with("우체국") && d.len() != 13)
        || (d.len() > 10 && short_bank_name(label));
    (named && !not_an_account(&d)).then_some(end)
}

const BANK_NAMES: &[&str] = &[
    "뱅크",
    "농협",
    "신한",
    "수협",
    "신협",
    "새마을",
    "새마을금고",
    "토스",
    "kb",
    "ibk",
];

/// Digits after a bank name that are a phone number, a date and serial, a
/// barcode, a business registration or a card number.
fn not_an_account(d: &str) -> bool {
    let phone = match d.as_bytes() {
        [b'0', b'5', b'0', ..] => d.len() <= 12,
        [b'0', b'2'..=b'6', ..] | [b'0', b'1' | b'7' | b'8', b'0', ..] => d.len() <= 11,
        [b'0', b'1', b'1' | b'6'..=b'9', ..] => d.len() <= 11,
        _ => false,
    };
    let date = ("1990"..="2049").contains(&&d[..4])
        && ("01"..="12").contains(&&d[4..6])
        && ("01"..="31").contains(&&d[6..8]);
    phone || date || is_barcode(d) || (d.len() == 10 && valid_biz_reg(d)) || valid_card(d)
}

fn plain_account_end(text: &str, start: usize) -> Option<usize> {
    let b = text.as_bytes();
    // A number that goes on, a unit or an amount is something else.
    let ends = |p: usize| {
        let more = |q: usize| b.get(q).is_some_and(u8::is_ascii_digit);
        match b.get(p) {
            None => true,
            Some(b'-' | b'.' | b',' | b'/') => !more(p + 1),
            Some(c) => {
                !c.is_ascii_alphanumeric()
                    && *c != b'_'
                    && !text[p..].trim_start_matches(' ').starts_with('원')
            }
        }
    };
    let run = |p: usize| skip(b, p, b"0123456789", 17);
    let e = run(start);
    if e - start >= 10 {
        return (e - start <= 16 && ends(e)).then_some(e);
    }
    let (mut p, mut n, mut found) = (start, 0, None);
    for (i, (min, max)) in [(2, 6), (2, 6), (2, 7), (1, 7)].into_iter().enumerate() {
        if i > 0 {
            if b.get(p) != Some(&b' ') {
                break;
            }
            p += 1;
        }
        let e = run(p);
        n += e - p;
        if !(min..=max).contains(&(e - p)) || n > 16 {
            break;
        }
        p = e;
        if i >= 2 && n >= 10 && ends(p) {
            found = Some(p);
        }
    }
    found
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
    split_ref_label(&lower[lo..p])
}

fn split_label(s: &str) -> (&str, bool) {
    let s = s.trim_end_matches(LABEL_SEPS);
    for w in ["번호는", "번호", "코드", "number", "num", "no", "id"] {
        if ends_with_word(s, w) {
            return (s[..s.len() - w.len()].trim_end_matches(LABEL_SEPS), true);
        }
    }
    (s, false)
}

/// [`split_label`] for reference numbers, where a "#" is a word for "number"
/// too ("S/O# 1234").
pub(super) fn split_ref_label(s: &str) -> (&str, bool) {
    let (label, numbered) = split_label(s);
    (label, numbered || s[label.len()..].contains('#'))
}

/// `s` ends with `w`; an ASCII `w` must be a whole word.
fn ends_with_word(s: &str, w: &str) -> bool {
    s.strip_suffix(w)
        .is_some_and(|r| !w.is_ascii() || !r.as_bytes().last().is_some_and(u8::is_ascii_alphabetic))
}

pub(super) fn ends_with_any(s: &str, words: &[&str]) -> bool {
    words.iter().any(|w| ends_with_word(s, w))
}

/// Words that name a reference number by themselves.
const REF_WORDS: &[&str] = &[
    "전표",
    "송장",
    "운송장",
    "등기",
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
    "isbn",
];

/// Words that do only together with a word for "number" or a "#" ("거래번호"
/// and "S/O#" name a reference, "거래" and "납품" do not).
const REF_NUMBER_WORDS: &[&str] = &[
    "거래",
    "주문",
    "접수",
    "문서",
    "관리",
    "승인",
    "예약",
    "계약",
    "견적",
    "발주",
    "청구",
    "품의",
    "수주",
    "납품",
    "출고",
    "입고",
    "선적",
    "생산",
    "작업지시",
    "로트",
    "s/o",
    "so",
    "배송",
    "고객",
    "회원",
    "신청",
    "요청",
    "처리",
    "일련",
    "제품",
    "상품",
    "이체",
    "사건",
    "증권",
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
    // "수기결제 요청 번호" asks for a card, not for a request.
    let asked = label.strip_suffix("요청").map(str::trim_end);
    if asked.is_some_and(|l| l.ends_with("결제")) {
        return false;
    }
    ends_with_any(label, REF_WORDS) || (numbered && ends_with_any(label, REF_NUMBER_WORDS))
}

/// Every reference word as a heading, and in a sentence.
#[cfg(test)]
pub(crate) fn reference_lines() -> Vec<String> {
    let words = REF_WORDS
        .iter()
        .flat_map(|w| [w.to_string(), format!("아래는 {w}")]);
    let numbers = REF_NUMBER_WORDS.iter().map(|w| format!("{w}번호"));
    words.chain(numbers).collect()
}

/// Bank names that are also ordinary words (우리 "we", 하나 "one", 기업
/// "company"): they only count as a whole cell or word directly beside an
/// account-shaped value.
const SHORT_BANK_NAMES: &[&str] = &["국민", "우리", "하나", "기업"];

/// Bounds the separators between a bank name and its account.
const MAX_BANK_GAP: usize = 24;

/// `s` ends with a short bank name that is a word of its own.
fn short_bank_name(s: &str) -> bool {
    SHORT_BANK_NAMES
        .iter()
        .find_map(|w| s.strip_suffix(w))
        // "한빛기업" and "(주)하나" are company names.
        .is_some_and(|r| {
            !r.chars()
                .next_back()
                .is_some_and(|c| c == ')' || c == '㈜' || c.is_alphabetic() || c.is_numeric())
        })
}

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
        if SHORT_BANK_NAMES.iter().any(|w| head.ends_with(w)) {
            return short_bank_name(head);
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
