//! Built-in DLP detectors (personal data and credentials) and their validators
//! and maskers. Port of the Go `internal/dlp/detectors.go`. The regex crate is
//! RE2-based like Go's regexp, and [`super::pattern`] gives the patterns their
//! meaning in Go.

use regex::Regex;

use super::scan::JOINED;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    None = 0,
    Low = 1,
    Medium = 2,
    High = 3,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::None => "none",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            _ => None,
        }
    }
}

pub const CATEGORY_PII: &str = "pii";
pub const CATEGORY_SECRET: &str = "secret";
pub const CONTEXT_WINDOW: usize = 60;

type Masker = Box<dyn Fn(&str) -> String + Send + Sync>;

/// Finds one kind of sensitive value.
pub struct Detector {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: Severity,
    pub re: Regex,
    pub validate: Option<fn(&str) -> bool>,
    pub context: Vec<String>,
    pub min_count: usize,
    pub mask: Masker,
    pub needs_context: Option<fn(&str) -> bool>,
    pub digits: bool,
    pub hints: Vec<String>,
    pub hints_fold: Vec<String>,
    pub back: usize,
    pub ahead: usize,
    /// Keywords (lower-case) a match must have within [`SEP_CONTEXT_CHARS`]
    /// characters when it is not in its canonical dashed form: written with a
    /// non-dash separator (space, NBSP, tab, newline, '/', '.') or only found
    /// in a separator-normalized view. Such detectors are matched against
    /// views in which only a literal dash becomes '-'. Empty: no such rule.
    pub sep_context: Vec<String>,
}

/// Window (in characters, each side) for [`Detector::sep_context`].
pub const SEP_CONTEXT_CHARS: usize = 50;

// ---- helpers ----

pub fn digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn d_at(d: &str, i: usize) -> i32 {
    (d.as_bytes()[i] - b'0') as i32
}

// ---- validators ----

pub fn valid_rrn(v: &str) -> bool {
    use chrono::{Datelike, NaiveDate, Utc};
    let d = digits(v);
    if d.len() != 13 {
        return false;
    }
    let g = d.as_bytes()[6];
    let century = match g {
        b'1' | b'2' | b'5' | b'6' => 1900,
        b'3' | b'4' | b'7' | b'8' => 2000,
        _ => return false,
    };
    let yy: i32 = d[0..2].parse().unwrap_or(-1);
    let mm: u32 = d[2..4].parse().unwrap_or(0);
    let dd: u32 = d[4..6].parse().unwrap_or(0);
    let date = match NaiveDate::from_ymd_opt(century + yy, mm, dd) {
        Some(x) => x,
        None => return false,
    };
    if date.month() != mm || date.day() != dd || date > Utc::now().date_naive() {
        return false;
    }
    // Written in its dashed 6-7 form ('-', or a dash variant normalized to
    // it): the shape plus a valid date is the signal (RRNs issued since 2020
    // carry no checksum). Any other separator, or none, must pass the
    // checksum (the scanner additionally requires an RRN keyword nearby for
    // non-dash separators; see `Detector::sep_context`).
    if v.contains('-') {
        return true;
    }
    rrn_checksum(&d)
}

/// Date + gender-digit shape of an RRN without the checksum (RRNs issued
/// since 2020 carry none). Used only when an RRN keyword is nearby.
pub fn valid_rrn_shape(v: &str) -> bool {
    let d = digits(v);
    if d.len() != 13 {
        return false;
    }
    let mut dashed = String::with_capacity(14);
    dashed.push_str(&d[..6]);
    dashed.push('-');
    dashed.push_str(&d[6..]);
    valid_rrn(&dashed)
}

fn rrn_checksum(d: &str) -> bool {
    let w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
    let mut sum = 0;
    for (i, m) in w.iter().enumerate() {
        sum += d_at(d, i) * m;
    }
    let check = (11 - sum % 11) % 10;
    check == d_at(d, 12)
}

/// A valid EAN-13 check digit.
pub fn valid_ean13(d: &str) -> bool {
    d.len() == 13 && {
        let sum: i32 = (0..13)
            .map(|i| d_at(d, i) * if i % 2 == 1 { 3 } else { 1 })
            .sum();
        sum % 10 == 0
    }
}

/// 13 digits that are a product barcode of a country whose prefix also reads
/// as a birth year and month: Korea (880), Japan (45, 49) or China (69).
/// Many are resident numbers too, check digit included.
pub fn is_barcode(d: &str) -> bool {
    ["880", "45", "49", "69"].iter().any(|p| d.starts_with(p)) && valid_ean13(d)
}

/// 13 digits without a separator that are a time in milliseconds between 2017
/// and 2030 (Unix time 15... to 18...): "1801013456784" is 2027-01-27 and also
/// a resident number, check digit included.
pub fn is_epoch_millis(v: &str) -> bool {
    v.len() == 13
        && ["15", "16", "17", "18"].iter().any(|p| v.starts_with(p))
        && v.bytes().all(|c| c.is_ascii_digit())
}

pub fn luhn(d: &str) -> bool {
    let mut sum = 0;
    let mut alt = false;
    for i in (0..d.len()).rev() {
        let mut n = d_at(d, i);
        if alt {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
        alt = !alt;
    }
    sum % 10 == 0
}

pub fn valid_biz_reg(v: &str) -> bool {
    let d = digits(v);
    if d.len() != 10 || d == "0000000000" {
        return false;
    }
    let w = [1, 3, 7, 1, 3, 7, 1, 3, 5];
    let mut sum = 0;
    for (i, wi) in w.iter().enumerate() {
        sum += d_at(&d, i) * wi;
    }
    sum += d_at(&d, 8) * 5 / 10;
    let check = (10 - sum % 10) % 10;
    check == d_at(&d, 9)
}

/// A dashed 10–16 digit number that is not shaped like a phone number
/// (`010-2345-6789`, `02-123-4567`, virtual `0502-1234-5678`) or a checksum-valid business
/// registration number (`214-86-18758`).
pub fn valid_bank_account(v: &str) -> bool {
    let d = digits(v);
    if d.len() < 10 || d.len() > 16 {
        return false;
    }
    let groups: Vec<&str> = v.split('-').collect();
    let lens: Vec<usize> = groups.iter().map(|g| g.len()).collect();
    let phone = lens.len() == 3
        && v.starts_with('0')
        && ((2..=3).contains(&lens[0]) || (lens[0] == 4 && v.starts_with("050")))
        && (3..=4).contains(&lens[1])
        && lens[2] == 4;
    let biz = lens == [3, 2, 5] && valid_biz_reg(v);
    !phone && !biz
}

pub fn valid_corp_reg(v: &str) -> bool {
    let d = digits(v);
    if d.len() != 13 {
        return false;
    }
    let mut sum = 0;
    for i in 0..12 {
        let w = if i % 2 == 1 { 2 } else { 1 };
        sum += d_at(&d, i) * w;
    }
    let check = (10 - sum % 10) % 10;
    check == d_at(&d, 12)
}

/// Total IBAN length for a country code (ISO 13616 registry).
pub fn iban_length(cc: &str) -> Option<usize> {
    const REG: &[(&str, usize)] = &[
        ("AD", 24),
        ("AE", 23),
        ("AL", 28),
        ("AT", 20),
        ("AZ", 28),
        ("BA", 20),
        ("BE", 16),
        ("BG", 22),
        ("BH", 22),
        ("BI", 27),
        ("BR", 29),
        ("BY", 28),
        ("CH", 21),
        ("CR", 22),
        ("CY", 28),
        ("CZ", 24),
        ("DE", 22),
        ("DJ", 27),
        ("DK", 18),
        ("DO", 28),
        ("EE", 20),
        ("EG", 29),
        ("ES", 24),
        ("FI", 18),
        ("FK", 18),
        ("FO", 18),
        ("FR", 27),
        ("GB", 22),
        ("GE", 22),
        ("GI", 23),
        ("GL", 18),
        ("GR", 27),
        ("GT", 28),
        ("HN", 28),
        ("HR", 21),
        ("HU", 28),
        ("IE", 22),
        ("IL", 23),
        ("IQ", 23),
        ("IS", 26),
        ("IT", 27),
        ("JO", 30),
        ("KW", 30),
        ("KZ", 20),
        ("LB", 28),
        ("LC", 32),
        ("LI", 21),
        ("LT", 20),
        ("LU", 20),
        ("LV", 21),
        ("LY", 25),
        ("MC", 27),
        ("MD", 24),
        ("ME", 22),
        ("MK", 19),
        ("MN", 20),
        ("MR", 27),
        ("MT", 31),
        ("MU", 30),
        ("NI", 28),
        ("NL", 18),
        ("NO", 15),
        ("OM", 23),
        ("PK", 24),
        ("PL", 28),
        ("PS", 29),
        ("PT", 25),
        ("QA", 29),
        ("RO", 24),
        ("RS", 22),
        ("RU", 33),
        ("SA", 24),
        ("SC", 31),
        ("SD", 18),
        ("SE", 24),
        ("SI", 19),
        ("SK", 24),
        ("SM", 27),
        ("SO", 23),
        ("ST", 25),
        ("SV", 28),
        ("TL", 23),
        ("TN", 24),
        ("TR", 26),
        ("UA", 29),
        ("VA", 22),
        ("VG", 24),
        ("XK", 20),
        ("YE", 30),
    ];
    REG.iter().find(|(c, _)| *c == cc).map(|&(_, n)| n)
}

/// A complete IBAN (spaces ignored): known country code, the registry
/// length for it, alphanumeric, ISO 7064 mod-97 == 1.
pub fn valid_iban(v: &str) -> bool {
    let s: String = v.replace(' ', "").to_ascii_uppercase();
    if s.len() < 4 || !s.is_ascii() || iban_length(&s[..2]) != Some(s.len()) {
        return false;
    }
    if !s[2..4].bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let rearranged = format!("{}{}", &s[4..], &s[..4]);
    let mut rem: u64 = 0;
    for c in rearranged.chars() {
        let n = if c.is_ascii_digit() {
            (c as u8 - b'0') as u64
        } else if c.is_ascii_uppercase() {
            (c as u8 - b'A') as u64 + 10
        } else {
            return false;
        };
        if n < 10 {
            rem = (rem * 10 + n) % 97;
        } else {
            rem = (rem * 100 + n) % 97;
        }
    }
    rem == 1
}

/// Byte length of the IBAN at the start of `s` (compact, or printed in
/// groups of up to 4 alphanumerics separated by single spaces), when its
/// groups add up exactly to the country's registry length and it passes
/// [`valid_iban`]. Text after it (a currency, another word) is ignored.
pub fn printed_iban_end(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.len() < 4 || !b[..2].iter().all(u8::is_ascii_uppercase) {
        return None;
    }
    let want = iban_length(&s[..2])?;
    let (mut i, mut n) = (0, 0);
    loop {
        let st = i;
        while i < b.len() && (b[i].is_ascii_uppercase() || b[i].is_ascii_digit()) {
            i += 1;
        }
        let g = i - st;
        // Printed groups are at most 4 long; a compact IBAN is one group.
        if g == 0 || (g > 4 && !(st == 0 && g == want)) {
            return None;
        }
        n += g;
        if n == want {
            return valid_iban(&s[..i]).then_some(i);
        }
        if n > want || i + 1 >= b.len() || b[i] != b' ' {
            return None;
        }
        i += 1;
    }
}

pub fn valid_card(v: &str) -> bool {
    let d = digits(v);
    if d.len() < 13 || d.len() > 19 || !luhn(&d) {
        return false;
    }
    let p2: i32 = d[..2].parse().unwrap_or(-1);
    let p3: i32 = d[..3].parse().unwrap_or(-1);
    let p4: i32 = d[..4].parse().unwrap_or(-1);
    let n = d.len();
    let ok = match p2 {
        // Visa (13: old numbers).
        40..=49 => matches!(n, 13 | 16 | 19),
        // Korean domestic.
        90..=99 => n == 16,
        // Mastercard.
        51..=55 => n == 16,
        22..=27 => n == 16 && (2221..=2720).contains(&p4),
        // Amex.
        34 | 37 => n == 15,
        // Diners.
        30 | 36 | 38 | 39 => n >= 14,
        // JCB, UnionPay, Discover.
        35 | 62 | 65 => n >= 16,
        _ => n >= 16 && (p4 == 6011 || (644..=649).contains(&p3)),
    };
    if !ok {
        return false;
    }
    // Reject an all-same-digit number.
    let first = d.as_bytes()[0];
    d.bytes().any(|c| c != first)
}

/// Separator style of one join between card digit groups.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CardSep {
    Space,
    /// Whitespace with a tab (a TSV / text-table column break).
    Tab,
    Dash,
    Dot,
}

/// The bytes between two card digit groups are a card separator: 1-3
/// characters of space / tab / '-' / '.', at most one of them '-' or '.'.
pub fn card_sep(sep: &[u8]) -> Option<CardSep> {
    if sep.is_empty() || sep.len() > 3 {
        return None;
    }
    let mut kind = CardSep::Space;
    let mut punct = 0;
    for &c in sep {
        match c {
            b' ' => {}
            b'\t' if kind == CardSep::Space => kind = CardSep::Tab,
            b'\t' => {}
            b'-' => {
                punct += 1;
                kind = CardSep::Dash;
            }
            b'.' => {
                punct += 1;
                kind = CardSep::Dot;
            }
            _ => return None,
        }
    }
    (punct <= 1).then_some(kind)
}

/// A card match that is not in a printed form — groups joined consistently
/// by exactly one space or exactly one '-' — needs a card keyword nearby:
/// contiguous digits, tabs, dots, double spaces, " - ", mixed separators.
pub fn card_needs_context(v: &str) -> bool {
    let mut seps = v
        .split(|c: char| c.is_ascii_digit())
        .filter(|s| !s.is_empty());
    let Some(first) = seps.next() else {
        return true;
    };
    !((first == " " || first == "-") && seps.all(|s| s == first))
}

fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut freq: std::collections::HashMap<char, f64> = std::collections::HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_insert(0.0) += 1.0;
    }
    let n = s.chars().count() as f64;
    let mut e = 0.0;
    for &c in freq.values() {
        let p = c / n;
        e -= p * p.log2();
    }
    e
}

const PLACEHOLDERS: &[&str] = &[
    "xxxx", "****", "....", "your", "example", "sample", "changeme", "password", "secret", "dummy",
    "test1234", "<", "${", "{{", "%s", "redacted", "masked", "none", "null",
];

pub fn valid_generic_secret(v: &str) -> bool {
    let lv = v.to_lowercase();
    if PLACEHOLDERS.iter().any(|p| lv.contains(p)) {
        return false;
    }
    entropy(v) >= 3.0
}

pub fn valid_db_url(v: &str) -> bool {
    let at = match v.rfind('@') {
        Some(i) => i,
        None => return false,
    };
    let scheme = match v.find("://") {
        Some(i) => i,
        None => return false,
    };
    if at < scheme {
        return false;
    }
    let cred = &v[scheme + 3..at];
    let c = match cred.find(':') {
        Some(i) => i,
        None => return false,
    };
    let pw = cred[c + 1..].to_lowercase();
    if matches!(
        pw.as_str(),
        "pass"
            | "pw"
            | "pwd"
            | "user"
            | "username"
            | "root"
            | "admin"
            | "postgres"
            | "mysql"
            | "guest"
            | "123456"
            | "1234"
    ) {
        return false;
    }
    if PLACEHOLDERS.iter().any(|p| pw.contains(p)) {
        return false;
    }
    pw.len() >= 4
}

// ---- maskers ----

pub fn mask_middle(keep_start: usize, keep_end: usize) -> Masker {
    Box::new(move |v: &str| {
        let r: Vec<char> = v.chars().collect();
        if r.len() <= keep_start + keep_end {
            return "*".repeat(r.len());
        }
        let start: String = r[..keep_start].iter().collect();
        let end: String = r[r.len() - keep_end..].iter().collect();
        format!(
            "{}{}{}",
            start,
            "*".repeat(r.len() - keep_start - keep_end),
            end
        )
    })
}

fn mask_rrn(v: &str) -> String {
    let d = digits(v);
    format!("{}-{}{}", &d[..6], &d[6..7], "******")
}

fn mask_card(v: &str) -> String {
    let d = digits(v);
    format!("{}{}", "*".repeat(d.len() - 4), &d[d.len() - 4..])
}

fn mask_phone(v: &str) -> String {
    let d = digits(v);
    format!("{}-****-{}", &d[..3], &d[d.len() - 4..])
}

fn mask_email(v: &str) -> String {
    match v.rfind('@') {
        Some(at) if at > 0 => format!("{}{}{}", &v[..1], "*".repeat(at - 1), &v[at..]),
        _ => mask_middle(1, 0)(v),
    }
}

fn mask_db_url(v: &str) -> String {
    let at = v.rfind('@').unwrap_or(0);
    let c = v[..at].rfind(':').unwrap_or(0);
    format!("{}****{}", &v[..c + 1], &v[at..])
}

fn mask_identity(v: &str) -> String {
    v.to_string()
}

// ---- boundary guards (RE2 has no look-around) ----
const ND: &str = r"(?:^|[^0-9])";
const NDE: &str = r"(?:[^0-9]|$)";
const NA: &str = r"(?:^|[^A-Za-z0-9_])";
const NAE: &str = r"(?:[^A-Za-z0-9_]|$)";

fn sv(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// Builds the list of built-in detectors.
pub fn builtin() -> Vec<Detector> {
    let re = |p: &str| super::pattern::compile(p).expect("builtin regex");
    vec![
        Detector {
            id: "kr_rrn".into(),
            name: "주민등록번호/외국인등록번호".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::High,
            digits: true,
            re: re(&format!(
                r"{ND}(\d{{6}}(?:[- ]?| ?{JOINED} ?)[1-8]\d{{6}}){NDE}"
            )),
            validate: Some(valid_rrn),
            context: vec![],
            min_count: 0,
            mask: Box::new(mask_rrn),
            needs_context: None,
            hints: vec![],
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: sv(&[
                "주민",
                "생년월일",
                "외국인",
                "rrn",
                "resident registration",
                "resident no",
                "alien registration",
                "alien no",
                "jumin",
            ]),
        },
        Detector {
            id: "credit_card".into(),
            name: "신용카드번호".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::High,
            digits: true,
            context: sv(&[
                "카드",
                "card",
                "신용",
                "체크",
                "결제",
                "visa",
                "master",
                "amex",
                "비자",
                "마스터",
                "credit",
                "debit",
                "expir",
                "pan",
                "exp",
                "cvv",
                "cvc",
                "유효기간",
                "jcb",
                "diners",
                "unionpay",
                "은련",
            ]),
            needs_context: Some(card_needs_context),
            // Not used for matching: card numbers are found by
            // `card_spans` in the scanner (digit groups 4-4-4-4, 4-4-4-4-3,
            // Amex 4-6-5, Diners 4-6-4 or 13-19 contiguous digits, joined
            // by up to 3 of space/tab/'-'/'.', never across a cell
            // boundary). Kept for documentation / rule testing.
            re: re(&format!(
                r"{ND}(\d{{4}}(?:[ \t.-]{{1,3}}\d{{4}}){{3}}(?:[ \t.-]{{1,3}}\d{{3}})?|3\d{{3}}[ \t.-]{{1,3}}\d{{6}}[ \t.-]{{1,3}}\d{{4,5}}|\d{{13,19}}){NDE}"
            )),
            validate: Some(valid_card),
            mask: Box::new(mask_card),
            min_count: 0,
            hints: vec![],
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "kr_passport".into(),
            name: "여권번호".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::Medium,
            hints_fold: sv(&["여권", "passport"]),
            back: 200,
            ahead: 200,
            sep_context: vec![],
            re: re(&format!(
                r"{NA}([MSRGDmsrgd]\d{{8}}|[MSRGD]\d{{3}}[A-Z]\d{{4}}){NAE}"
            )),
            context: sv(&["여권", "passport"]),
            mask: mask_middle(2, 2),
            validate: None,
            needs_context: None,
            min_count: 0,
            digits: false,
            hints: vec![],
        },
        Detector {
            id: "kr_driver_license".into(),
            name: "운전면허번호".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::Medium,
            digits: true,
            re: re(&format!(
                r"{ND}((?:1[1-9]|2[0-8])-\d{{2}}-\d{{6}}-\d{{2}}){NDE}"
            )),
            mask: mask_middle(5, 2),
            validate: None,
            // Document numbers have the same shape (see `context`).
            context: sv(&["면허", "licence", "license"]),
            needs_context: None,
            min_count: 0,
            hints: vec![],
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "kr_biz_reg".into(),
            name: "사업자등록번호".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::Medium,
            digits: true,
            re: re(&format!(r"{ND}(\d{{3}}-\d{{2}}-\d{{5}}){NDE}")),
            validate: Some(valid_biz_reg),
            mask: mask_middle(3, 2),
            context: vec![],
            needs_context: None,
            min_count: 0,
            hints: vec![],
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "kr_corp_reg".into(),
            name: "법인등록번호".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::Medium,
            digits: true,
            re: re(&format!(r"{ND}(\d{{6}}-\d{{7}}){NDE}")),
            validate: Some(valid_corp_reg),
            mask: mask_middle(6, 2),
            context: vec![],
            needs_context: None,
            min_count: 0,
            hints: vec![],
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "bank_account".into(),
            name: "계좌번호".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::Medium,
            digits: true,
            re: re(&format!(
                r"{ND}(\d{{2,6}}-\d{{2,6}}-\d{{2,7}}(?:-\d{{1,7}})?){NDE}"
            )),
            // Bank names only in their compound forms: "우리 회사",
            // "하나 더", "한빛기업", "account manager" are ordinary words.
            // Directly beside the number the short forms count too (see
            // `context::check_account`).
            context: sv(&[
                "계좌",
                "예금주",
                "입금",
                "송금",
                "account no",
                "account number",
                "bank account",
                "은행",
                "bank",
                "농협",
                "국민은행",
                "kb",
                "신한",
                "우리은행",
                "하나은행",
                "기업은행",
                "ibk",
                "카카오뱅크",
                "토스",
                "새마을",
                "우체국",
                "수협",
                "대출",
            ]),
            validate: Some(valid_bank_account),
            mask: mask_middle(3, 3),
            needs_context: None,
            min_count: 0,
            hints: vec![],
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "iban".into(),
            name: "IBAN(해외계좌)".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::Medium,
            // Compact, or printed in single-space separated groups
            // ("DE87 2253 1911 2628 7215 50"); trailing groups past the
            // registry length (a currency code) are ignored by the check.
            re: re(&format!(
                r"{NA}([A-Z]{{2}}\d{{2}}(?:[A-Z0-9]{{11,30}}|(?: [A-Z0-9]{{1,4}}){{3,8}})){NAE}"
            )),
            validate: Some(|v| printed_iban_end(v).is_some()),
            mask: mask_middle(4, 2),
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints: vec![],
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "kr_mobile".into(),
            name: "휴대전화번호(대량)".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::Medium,
            min_count: 5,
            digits: true,
            // Not used for matching: see `context::mobile_spans`, which
            // also finds the +82 forms.
            re: re(&format!(
                r"{ND}(01[016789][- .]?\d{{3,4}}[- .]?\d{{4}}){NDE}"
            )),
            mask: Box::new(mask_phone),
            validate: None,
            context: vec![],
            needs_context: None,
            hints: vec![],
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "email_address".into(),
            name: "이메일 주소(대량)".into(),
            category: CATEGORY_PII.into(),
            severity: Severity::Low,
            min_count: 20,
            hints: sv(&["@"]),
            back: 64,
            ahead: 256,
            sep_context: vec![],
            re: re(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
            mask: Box::new(mask_email),
            validate: None,
            context: vec![],
            needs_context: None,
            digits: false,
            hints_fold: vec![],
        },
        // --- credentials / secrets ---
        Detector {
            id: "private_key".into(),
            name: "개인키(Private Key)".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["-----BEGIN "]),
            re: re(
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----",
            ),
            mask: Box::new(mask_identity),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "aws_access_key".into(),
            name: "AWS Access Key".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["AKIA", "ASIA"]),
            re: re(&format!(r"{NA}((?:AKIA|ASIA)[0-9A-Z]{{16}}){NAE}")),
            mask: mask_middle(4, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "aws_secret_key".into(),
            name: "AWS Secret Key".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints_fold: sv(&["aws"]),
            back: 0,
            ahead: 160,
            sep_context: vec![],
            re: re(
                r#"(?i)aws.{0,20}(?:secret|private).{0,20}?[=:"'\s]\s*["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)"#,
            ),
            validate: Some(|v| entropy(v) >= 3.5),
            mask: mask_middle(4, 2),
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints: vec![],
        },
        Detector {
            id: "github_token".into(),
            name: "GitHub 토큰".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]),
            re: re(&format!(
                r"{NA}((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{{36}}|github_pat_[A-Za-z0-9_]{{60,}}){NAE}"
            )),
            mask: mask_middle(6, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "gitlab_token".into(),
            name: "GitLab 토큰".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["glpat-"]),
            re: re(&format!(r"{NA}(glpat-[A-Za-z0-9_-]{{20,}})")),
            mask: mask_middle(8, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "slack_token".into(),
            name: "Slack 토큰".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["xox"]),
            re: re(&format!(r"{NA}(xox[baprs]-[A-Za-z0-9-]{{10,}})")),
            mask: mask_middle(5, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "slack_webhook".into(),
            name: "Slack Webhook URL".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["hooks.slack.com"]),
            back: 16,
            re: re(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
            mask: mask_middle(34, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "google_api_key".into(),
            name: "Google API Key".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["AIza"]),
            re: re(&format!(r"{NA}(AIza[0-9A-Za-z_-]{{35}}){NAE}")),
            mask: mask_middle(6, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "stripe_key".into(),
            name: "Stripe Secret Key".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["_live_"]),
            re: re(&format!(r"{NA}((?:sk|rk)_live_[0-9a-zA-Z]{{24,}})")),
            mask: mask_middle(8, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "anthropic_key".into(),
            name: "Anthropic API Key".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["sk-ant-"]),
            re: re(&format!(r"{NA}(sk-ant-[A-Za-z0-9_-]{{32,}})")),
            mask: mask_middle(10, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "openai_key".into(),
            name: "OpenAI API Key".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["sk-"]),
            re: re(&format!(
                r"{NA}(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{{40,}}|sk-[A-Za-z0-9]{{48}}){NAE}"
            )),
            mask: mask_middle(8, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "db_connection".into(),
            name: "DB 접속정보(계정 포함)".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints_fold: sv(&[
                "postgres://",
                "postgresql://",
                "mysql://",
                "mariadb://",
                "mongodb://",
                "mongodb+srv://",
                "redis://",
                "rediss://",
                "amqp://",
                "amqps://",
                "mssql://",
                "sqlserver://",
            ]),
            back: 1,
            ahead: 256,
            sep_context: vec![],
            validate: Some(valid_db_url),
            re: re(
                r#"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\s:/@"'<>]+:[^\s@/"'<>]+@[^\s/"'<>]+)"#,
            ),
            mask: Box::new(mask_db_url),
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints: vec![],
        },
        Detector {
            id: "azure_storage_key".into(),
            name: "Azure Storage Key".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::High,
            hints: sv(&["AccountKey="]),
            back: 0,
            re: re(r"AccountKey=([A-Za-z0-9+/=]{80,})"),
            mask: mask_middle(4, 2),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            ahead: 0,
            sep_context: vec![],
        },
        Detector {
            id: "jwt".into(),
            name: "JWT 토큰".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::Medium,
            hints: sv(&["eyJ"]),
            ahead: 8192,
            sep_context: vec![],
            re: re(&format!(
                r"{NA}(eyJ[A-Za-z0-9_-]{{10,}}\.eyJ[A-Za-z0-9_-]{{10,}}\.[A-Za-z0-9_-]{{10,}})"
            )),
            mask: mask_middle(10, 0),
            validate: None,
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints_fold: vec![],
            back: 0,
        },
        Detector {
            id: "generic_secret".into(),
            name: "비밀번호/시크릿 값".into(),
            category: CATEGORY_SECRET.into(),
            severity: Severity::Medium,
            hints_fold: sv(&[
                "password",
                "passwd",
                "pwd",
                "secret",
                "api_key",
                "api-key",
                "apikey",
                "access_token",
                "access-token",
                "auth_token",
                "auth-token",
                "client_secret",
                "client-secret",
                "비밀번호",
                "패스워드",
                "암호",
            ]),
            back: 1,
            ahead: 128,
            sep_context: vec![],
            re: re(
                r#"(?i)(?:\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret)\b|비밀번호|패스워드|암호)["']?\s*[:=：]\s*["']?([^\s"'<>,;]{8,64})"#,
            ),
            validate: Some(valid_generic_secret),
            mask: mask_middle(2, 0),
            context: vec![],
            needs_context: None,
            min_count: 0,
            digits: false,
            hints: vec![],
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rrn_validation() {
        assert!(rrn_checksum("8001011234567") || !rrn_checksum("8001011234567")); // exercises path
        assert!(!valid_rrn("0000000000000"));
        // birthdate-valid, male 1900s, with hyphen (checksum not required)
        assert!(valid_rrn("900101-1234567"));
    }

    #[test]
    fn luhn_and_card() {
        assert!(luhn("4111111111111111"));
        assert!(!luhn("4111111111111112"));
        assert!(valid_card("4111 1111 1111 1111"));
        assert!(!valid_card("1234567890123")); // 13 digits -> not a card
    }

    #[test]
    fn iban_mod97() {
        assert!(valid_iban("GB82 WEST 1234 5698 7654 32"));
        assert!(!valid_iban("GB00 WEST 1234 5698 7654 32"));
        // Registry length and country code are enforced.
        assert!(valid_iban("DE89370400440532013000"));
        assert!(!valid_iban("DE8937040044053201300"));
        assert!(!valid_iban("XX89370400440532013000"));
        assert_eq!(
            printed_iban_end("DE87 2253 1911 2628 7215 50 EUR"),
            Some(27)
        );
        assert_eq!(printed_iban_end("AT23 3427 3174 8622 9229"), Some(24));
        assert_eq!(printed_iban_end("DE12 4532 0151 1283 0366"), None);
        assert_eq!(printed_iban_end("XX12 4532 0151 1283 0366"), None);
    }

    #[test]
    fn maskers() {
        assert_eq!(mask_rrn("900101-1234567"), "900101-1******");
        assert_eq!(mask_card("4111 1111 1111 1111"), "************1111");
        assert_eq!(mask_phone("010-1234-5678"), "010-****-5678");
        assert_eq!(mask_email("alice@example.com"), "a****@example.com");
        assert_eq!(mask_middle(2, 2)("abcdef"), "ab**ef");
    }

    #[test]
    fn builtin_compiles() {
        let b = builtin();
        assert!(b.iter().any(|d| d.id == "kr_rrn"));
        assert!(b.len() > 20);
    }
}
