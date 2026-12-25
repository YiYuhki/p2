//! The DLP text scanner: runs detectors over text, aggregates findings into a
//! report, escalates identity-revealing datasets, and tests a candidate rule.

use std::collections::{HashMap, HashSet};

use regex::Regex;
use serde::Serialize;

use super::columns::ColumnScan;
use super::context::{
    check_account, check_licence, check_plain_card, direct_account, in_link_or_name, is_fraction,
    mobile_key, mobile_spans, number_shape, Verdict,
};
use super::detectors::{
    builtin, is_barcode, is_epoch_millis, mask_middle, Detector, Severity, CATEGORY_PII,
    CONTEXT_WINDOW, SEP_CONTEXT_CHARS,
};

/// Words marking non-personal registration numbers with the RRN's 6-7 shape.
static RRN_NEGATIVE: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    [
        // Compact prefixes (whitespace/punctuation removed before matching);
        // they may run on into the rest of the label ("법인등록번호").
        "사업자등록",
        "사업자번호",
        "공급자등록",
        "공급받는자등록",
        "법인등록",
        "법인번호",
        "차량등록",
        "차량번호",
        "businessregistration",
        "businessregno",
        "corporateregistration",
        "corporateregno",
        "corporationregistration",
        "corporationregno",
        "corpregistration",
        "corpregno",
        "companyregistration",
        "companyregno",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
});
/// Complete invoice/registration labels: only count when they end a token
/// ("법인명:" yes, "법인 명단" no; "Corp. Reg" yes, "Corp.\nRegards" no).
static RRN_NEGATIVE_LABELS: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    [
        "법인명",
        "공급자",
        "공급받는자",
        "corpreg",
        "corporatereg",
        "businessreg",
        "companyreg",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
});
/// Words that clearly mean a personal RRN / alien registration number.
static RRN_POSITIVE: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    // Korean labels are often written as one word ("대표자주민번호"), so these
    // match anywhere (a stray hit only adds a finding: fails safe).
    ["주민", "외국인"].iter().map(|s| s.to_string()).collect()
});
/// Words that make a resident number of digits that also are a barcode or a
/// time, or stand in a link or a file name.
static BARCODE_CONTEXT: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    [
        "주민",
        "외국인등록",
        "생년월일",
        "rrn",
        "jumin",
        "resident registration",
        "alien registration",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
});
/// The labels of a number joined across two cells of a PDF. A date of birth
/// (생년월일) is not one: beside a salary it is a date.
static JOINED_CONTEXT: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    [
        "주민",
        "외국인등록",
        "rrn",
        "jumin",
        "resident registration",
        "alien registration",
    ]
    .map(String::from)
    .to_vec()
});
/// ASCII RRN keywords: must start a token ("President No." is not
/// "resident no").
static RRN_POSITIVE_ASCII: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
    [
        "rrn",
        "residentreg",
        "residentno",
        "residentid",
        "alienreg",
        "alienno",
        "jumin",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
});

/// Byte ranges of a text.
type Ranges = Vec<(usize, usize)>;

/// A separator-normalized view of a text: (view, lowercased, number tokens).
type View = (String, String, Ranges);

/// A user-defined detector from configuration.
#[derive(Clone, Debug, Default)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub severity: String,
    pub category: String,
    pub min_count: usize,
    pub context: Vec<String>,
}

/// Scanner options.
pub struct Options {
    pub disabled: Vec<String>,
    pub min_counts: HashMap<String, usize>,
    pub rules: Vec<Rule>,
    /// Inspect attachments (text files, ZIP archives, OOXML documents).
    /// When false only the subject and message bodies are scanned. Default
    /// true.
    pub scan_attachments: bool,
    /// Archive extraction bounds.
    pub limits: super::extract::Limits,
    /// Longest one message's [`Scanner::scan_message`] may take (zero: no
    /// limit). Past it the scan stops and the message is reported
    /// incomplete (escalated to the strictest action). Default 105 s.
    pub scan_timeout: std::time::Duration,
    /// Bytes of decompressed data all scans of this scanner together hold in
    /// memory (0: [`super::memory::default_scan_memory`]). A scan that finds
    /// no room waits, until its timeout.
    pub scan_memory: u64,
    pub combine_pii: bool,
    pub combine_min_pii: usize,
    pub combine_bulk: usize,
    /// Text recognition and the programs for it.
    pub ocr: super::OcrOptions,
    /// The child processes that parse PDFs, OLE files and pictures.
    pub parsers: super::ParserLimits,
    /// 7-Zip: "" to look for it, "none" for none.
    pub sevenzip_command: String,
    /// Records how long programs and parsers ran, by "tool".
    pub timer: Option<prometheus::HistogramVec>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            disabled: Vec::new(),
            min_counts: HashMap::new(),
            rules: Vec::new(),
            scan_attachments: true,
            limits: super::extract::Limits::default(),
            scan_timeout: DEFAULT_SCAN_TIMEOUT,
            scan_memory: 0,
            combine_pii: false,
            combine_min_pii: 0,
            combine_bulk: 0,
            ocr: Default::default(),
            parsers: Default::default(),
            sevenzip_command: String::new(),
            timer: None,
        }
    }
}

/// Default [`Options::scan_timeout`]: an SMTP session has 2 minutes, less some
/// for what follows the scan.
pub const DEFAULT_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(105);

pub struct Scanner {
    detectors: Vec<Detector>,
    /// The first of `detectors` that is a configured rule.
    rules: usize,
    opts: Options,
    memory: std::sync::Arc<super::memory::MemBudget>,
    tools: super::Tools,
    setup: super::Setup,
}

/// One detector's aggregated matches in one location.
#[derive(Clone, Serialize)]
pub struct Finding {
    pub detector: String,
    pub name: String,
    pub category: String,
    pub severity: String,
    pub location: String,
    pub count: usize,
    pub samples: Vec<String>,
    #[serde(skip)]
    sev: Severity,
    /// The distinct values counted (normalized: digits only for number
    /// detectors), for identity detectors only and bounded; lets
    /// [`Scanner::escalate`] count one value matched by several detectors
    /// once.
    #[serde(skip)]
    values: Vec<String>,
}

/// Without the values: they are not masked, and reports are logged.
impl std::fmt::Debug for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Finding")
            .field("detector", &self.detector)
            .field("name", &self.name)
            .field("category", &self.category)
            .field("severity", &self.severity)
            .field("location", &self.location)
            .field("count", &self.count)
            .field("samples", &self.samples)
            .field("values", &format_args!("<{} masked>", self.values.len()))
            .finish()
    }
}

impl Finding {
    /// Adds what a second reading of a document found: the values are mostly
    /// those that the first one gave.
    fn add_to(self, all: &mut Vec<Finding>) {
        let same = |f: &&mut Finding| f.detector == self.detector && f.location == self.location;
        let Some(f) = all.iter_mut().find(same) else {
            return all.push(self);
        };
        // (Where the values were not all kept, the larger count is certain.)
        let whole = f.values.len() == f.count && self.values.len() == self.count;
        let known: HashSet<String> = f.values.iter().cloned().collect();
        let new = self.values.into_iter().filter(|v| !known.contains(v));
        f.values.extend(new);
        f.count = f.count.max(self.count);
        if whole {
            f.count = f.values.len();
        }
        for s in self.samples {
            if f.samples.len() < 3 && !f.samples.contains(&s) {
                f.samples.push(s);
            }
        }
    }

    pub fn sev(&self) -> Severity {
        if self.sev != Severity::None {
            self.sev
        } else {
            Severity::parse(&self.severity).unwrap_or(Severity::None)
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uninspectable: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub encrypted: Vec<String>,
    /// Parts the scan could not fully cover for reasons that suggest
    /// evasion (ambiguous headers beyond the interpretation budget, the
    /// message inflate budget exhausted, the scan
    /// deadline passed); also listed in `uninspectable`. The policy
    /// escalates these to its strictest configured action. Ordinary limits
    /// (archive entry count, nesting depth, one entry's ratio) are only
    /// `uninspectable`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
}

impl Report {
    pub fn has_encrypted(&self) -> bool {
        !self.encrypted.is_empty()
    }

    pub fn max_severity(&self) -> Severity {
        self.findings
            .iter()
            .map(|f| f.sev())
            .max()
            .unwrap_or(Severity::None)
    }

    /// Short one-line description, e.g. "주민등록번호 3건, AWS Access Key 1건".
    pub fn summary(&self) -> String {
        let mut tot: HashMap<&str, usize> = HashMap::new();
        let mut names: Vec<&str> = Vec::new();
        for f in &self.findings {
            if !tot.contains_key(f.name.as_str()) {
                names.push(&f.name);
            }
            *tot.entry(&f.name).or_insert(0) += f.count;
        }
        names
            .iter()
            .map(|n| format!("{} {}건", n, tot[n]))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Text is matched in windows of this many bytes (plus [`SCAN_OVERLAP`]).
const SCAN_WINDOW: usize = 1 << 20;
/// Bytes shared by consecutive windows: far longer than any match plus the
/// context detectors look at, so a match spanning a window boundary is seen
/// whole, with its context, in one of them.
const SCAN_OVERLAP: usize = 64 << 10;
/// Distinct matches counted per detector and location (beyond every
/// threshold; bounds memory on huge lists).
const MAX_KEYS: usize = 100_000;

/// One detector's matches so far in one location.
#[derive(Default)]
struct DetAcc {
    /// Distinct matches (by key) counted.
    seen: HashSet<String>,
    samples: Vec<(String, String)>,
    /// Matches that only lacked a nearby keyword: checksum-valid (RRN), or
    /// of an account's or a licence's shape (see [`Verdict::Pending`]).
    pending: Vec<(String, String)>,
    pending_keys: HashSet<String>,
    /// Resident numbers that are barcodes, times or part of a link, and card
    /// numbers without a word for a card near them, unless their column says
    /// otherwise (key, masked).
    barcodes: HashMap<String, String>,
    /// Resident and card numbers without separators, which do not count in a
    /// reference column (key, masked).
    loose: Vec<(String, String)>,
    loose_keys: HashSet<String>,
}

/// A streaming scan of one location's (normalized) text: text is pushed in
/// pieces of any size and matched in overlapping windows of bounded size,
/// with matches de-duplicated across windows. Nothing is truncated.
pub struct TextScan<'a> {
    s: &'a Scanner,
    /// Windows are only matched while this has not passed.
    deadline: Option<&'a super::extract::Deadline>,
    acc: Vec<DetAcc>,
    /// The same text read as tables.
    cols: ColumnScan,
    /// Text not yet matched (after a flush: the overlap, already matched).
    buf: String,
    /// `buf` holds text not matched yet.
    fresh: bool,
}

impl TextScan<'_> {
    /// Adds text (continuing the previous piece).
    pub fn push(&mut self, text: &str) {
        for (i, t) in text.split(TABLE).enumerate() {
            if i > 0 {
                self.cols.table();
                self.push_text("\n");
            }
            self.push_text(t);
        }
    }

    fn push_text(&mut self, mut text: &str) {
        const FULL: usize = SCAN_WINDOW + SCAN_OVERLAP;
        while !text.is_empty() {
            let take = snap_down(text, text.len().min(FULL - self.buf.len()));
            self.buf.push_str(&text[..take]);
            self.cols.feed(&text[..take]);
            text = &text[take..];
            self.fresh |= take > 0;
            if self.buf.len() + 4 > FULL {
                if self.expired() {
                    self.buf.clear();
                    self.fresh = false;
                    return;
                }
                self.s.scan_window(&self.buf, &mut self.acc);
                let keep = token_boundary(
                    &self.buf,
                    snap_down(&self.buf, self.buf.len() - SCAN_OVERLAP),
                );
                self.buf.drain(..keep);
                self.fresh = false;
            }
        }
    }

    fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| d.expired())
    }

    /// Matches what is left and returns the findings for `loc`.
    pub fn finish(mut self, loc: &str) -> Vec<Finding> {
        if self.fresh && !self.expired() {
            self.s.scan_window(&self.buf, &mut self.acc);
        }
        self.cols.finish();
        self.s.findings(loc, self.acc, &self.cols)
    }
}

/// How far [`token_boundary`] looks back for a boundary.
const MAX_TOKEN_BACKUP: usize = 4 << 10;

/// The start of the next window at or before byte `i` of `s`: a whitespace
/// or ASCII punctuation character that is not a separator inside a number
/// (digits on both sides), so the window never starts in the middle of a
/// token (a truncated number counted again, or a keyword cut off). `i` when
/// there is none within [`MAX_TOKEN_BACKUP`] bytes.
fn token_boundary(s: &str, i: usize) -> usize {
    let b = s.as_bytes();
    let digit = |k: usize| b.get(k).is_some_and(u8::is_ascii_digit);
    let lo = i.saturating_sub(MAX_TOKEN_BACKUP);
    (lo..=i.min(b.len().saturating_sub(1)))
        .rev()
        .find(|&j| {
            let c = b[j];
            c == CELL as u8
                || ((c.is_ascii_whitespace() || c.is_ascii_punctuation())
                    && !(j > 0 && digit(j - 1) && digit(j + 1)))
        })
        .unwrap_or(i)
}

impl Scanner {
    pub fn new(opts: Options) -> Result<Self, String> {
        let off: HashSet<&str> = opts.disabled.iter().map(|s| s.as_str()).collect();
        let mut ds: Vec<Detector> = Vec::new();
        for mut d in builtin() {
            if off.contains(d.id.as_str()) {
                continue;
            }
            if let Some(&n) = opts.min_counts.get(&d.id) {
                d.min_count = n;
            }
            ds.push(d);
        }
        let rules = ds.len();
        for r in &opts.rules {
            let re = super::pattern::compile(&r.pattern)
                .map_err(|e| format!("dlp rule {:?}: {e}", r.id))?;
            if re.captures_len() > 2 {
                return Err(format!(
                    "dlp rule {:?}: at most one capture group allowed",
                    r.id
                ));
            }
            let sev = Severity::parse(&r.severity).ok_or_else(|| {
                format!("dlp rule {:?}: severity must be low, medium or high", r.id)
            })?;
            let cat = if r.category.is_empty() {
                CATEGORY_PII.to_string()
            } else {
                r.category.clone()
            };
            let name = if r.name.is_empty() {
                r.id.clone()
            } else {
                r.name.clone()
            };
            ds.push(Detector {
                id: r.id.clone(),
                name,
                category: cat,
                severity: sev,
                re,
                validate: None,
                context: r.context.iter().map(|c| c.to_lowercase()).collect(),
                min_count: r.min_count,
                mask: mask_middle(2, 2),
                needs_context: None,
                digits: false,
                hints: vec![],
                hints_fold: vec![],
                back: 0,
                ahead: 0,
                sep_context: vec![],
            });
        }
        let memory = match opts.scan_memory {
            0 => super::memory::default_scan_memory(super::memory::system_memory()),
            n => n,
        };
        let tools = super::Tools::new(&opts);
        let setup = super::Setup {
            system_memory_mb: super::memory::system_memory() >> 20,
            scan_memory_mb: memory >> 20,
            parsers: tools.parsers.lim,
            heif: super::shown(&tools.converter.heif),
            pdf_render: super::shown(&tools.converter.pdf_render),
            pdf_text: super::shown(&tools.converter.pdf_text),
            archive_7z: super::shown(&tools.seven_zip.program),
        };
        Ok(Scanner {
            detectors: ds,
            rules,
            opts,
            memory: super::memory::MemBudget::new(memory),
            tools,
            setup,
        })
    }

    #[cfg(test)]
    pub(super) fn tools(&self) -> &super::Tools {
        &self.tools
    }

    /// What it works with.
    pub fn setup(&self) -> &super::Setup {
        &self.setup
    }

    /// [`Options::scan_timeout`].
    pub fn scan_timeout(&self) -> std::time::Duration {
        self.opts.scan_timeout
    }

    /// Runs every detector over one piece of text. Number detectors with a
    /// checksum or fixed shape (RRN, card, business/corporate registration,
    /// mobile, driver licence) also run over two separator-normalized views
    /// of the text — separators [-./] with surrounding whitespace (and one
    /// line break) between digit groups become '-', and in the second view
    /// short whitespace-only separators are dropped — so "900101 - 1234567",
    /// "900101.1234567" and "9 0 0 1 0 1 - 1 2 3 4 5 6 7" all match.
    /// Matches are de-duplicated by their digits.
    ///
    /// Long text is matched in overlapping windows ([`TextScan`]), so there
    /// is no size limit and no truncation.
    pub fn scan_text(&self, loc: &str, text: &str) -> Vec<Finding> {
        let mut t = self.text_scan();
        t.push(text);
        t.finish(loc)
    }

    /// A streaming scan of one location's text.
    pub fn text_scan(&self) -> TextScan<'_> {
        self.text_scan_until(None)
    }

    /// A streaming scan that stops matching once `deadline` has passed.
    fn text_scan_until<'a>(
        &'a self,
        deadline: Option<&'a super::extract::Deadline>,
    ) -> TextScan<'a> {
        TextScan {
            s: self,
            deadline,
            acc: self.detectors.iter().map(|_| DetAcc::default()).collect(),
            cols: ColumnScan::default(),
            buf: String::new(),
            fresh: false,
        }
    }

    /// Runs every detector over one window of text, adding to `acc`.
    fn scan_window(&self, text: &str, acc: &mut [DetAcc]) {
        let lower = ascii_lower(text);
        // Detectors that do not match digits see cell boundaries as tabs
        // (their patterns already stop at whitespace).
        let tabbed: Option<(String, String)> = text.contains(CELL).then(|| {
            let t = text.replace(CELL, "\t");
            let l = ascii_lower(&t);
            (t, l)
        });
        let mut num_tokens: Option<Vec<(usize, usize)>> = None;
        // (view, lowercased view, number tokens) for tolerant detectors;
        // `strict_views` only turn a literal dash into '-' (for detectors
        // with `sep_context`).
        let mut views: Option<Vec<View>> = None;
        let mut strict_views: Option<Vec<View>> = None;

        for (di, (d, a)) in self.detectors.iter().zip(acc.iter_mut()).enumerate() {
            if a.seen.len() >= MAX_KEYS {
                continue; // beyond any threshold already
            }
            let tolerant = d.digits && is_separator_tolerant(&d.id);
            let card = d.id == "credit_card" && d.validate.is_some();
            let mobile = d.id == "kr_mobile" && d.digits;
            let (text, lower): (&str, &str) = match &tabbed {
                Some((t, l)) if !d.digits && di < self.rules => (t, l),
                _ => (text, &lower),
            };
            let windows: Vec<(usize, usize)> = if card || mobile {
                vec![(0, text.len())]
            } else if d.digits {
                num_tokens
                    .get_or_insert_with(|| number_tokens(text))
                    .clone()
            } else if !d.hints.is_empty() || !d.hints_fold.is_empty() {
                let (mut back, mut ahead) = (d.back, d.ahead);
                if ahead == 0 {
                    ahead = 512;
                    if back == 0 {
                        back = 32;
                    }
                }
                hint_windows(text, lower, &d.hints, &d.hints_fold, back, ahead)
            } else if di >= self.rules {
                // A rule sees one cell at a time.
                let mut at = 0;
                text.split(CELL)
                    .map(|cell| {
                        let start = at;
                        at += cell.len() + CELL.len_utf8();
                        (start, start + cell.len())
                    })
                    .collect()
            } else {
                vec![(0, text.len())]
            };
            let strict = !d.sep_context.is_empty();
            let mut sources: Vec<(&str, &str, Ranges)> = vec![(text, lower, windows)];
            if tolerant {
                let slot = if strict {
                    &mut strict_views
                } else {
                    &mut views
                };
                let vs = slot.get_or_insert_with(|| {
                    [false, true]
                        .iter()
                        .map(|&drop_ws| collapse_numbers(text, drop_ws, strict))
                        .filter(|v| v != text)
                        .map(|v| {
                            let l = ascii_lower(&v);
                            let t = number_tokens(&v);
                            (v, l, t)
                        })
                        .collect()
                });
                for (v, l, t) in vs.iter() {
                    let t = if mobile {
                        vec![(0, v.len())]
                    } else {
                        t.clone()
                    };
                    sources.push((v, l, t));
                }
            }
            let DetAcc {
                seen,
                samples,
                pending,
                pending_keys,
                barcodes,
                loose,
                loose_keys,
            } = a;
            for (si, (src, src_lower, windows)) in sources.into_iter().enumerate() {
                for (ws, we) in windows {
                    let seg = &src[ws..we];
                    let mut among_numbers = Vec::new();
                    let spans: Vec<(usize, usize)> = if card {
                        let cards = card_spans(seg);
                        among_numbers.extend(cards.iter().filter(|c| c.2).map(|c| c.0 + ws));
                        cards.iter().map(|c| (c.0, c.1)).collect()
                    } else if mobile {
                        mobile_spans(seg)
                    } else if d.digits {
                        number_spans(&d.re, seg)
                    } else {
                        d.re.captures_iter(seg)
                            .map(|caps| {
                                let m = caps.get(1).unwrap_or_else(|| caps.get(0).unwrap());
                                (m.start(), m.end())
                            })
                            .collect()
                    };
                    for (ms, me) in spans {
                        let v = &seg[ms..me];
                        let abs_start = ms + ws;
                        let abs_end = me + ws;
                        let key = if mobile {
                            mobile_key(v)
                        } else if d.id == "email_address" && !d.hints.is_empty() {
                            ascii_lower(v)
                        } else if (tolerant && !is_checked(d)) || card {
                            super::detectors::digits(v)
                        } else {
                            v.to_string()
                        };
                        if seen.contains(&key) {
                            continue;
                        }
                        let plain_rrn = d.id == "kr_rrn" && d.digits && !v.contains('-');
                        if plain_rrn && is_fraction(src.as_bytes(), abs_start) {
                            continue; // the decimals of a number
                        }
                        // Joined across two cells of a PDF: read as written only.
                        let joined = plain_rrn && v.contains(JOINED);
                        if joined && si > 0 {
                            continue;
                        }
                        // With a single space, or without one, the checksum is
                        // enough.
                        let needs_kw = strict && !v.contains('-') && si > 0;
                        let kw = strict
                            && !v.contains('-')
                            && (si > 0 || v.contains(' '))
                            && !joined
                            && has_context_chars(
                                src,
                                src_lower,
                                abs_start,
                                abs_end,
                                &d.sep_context,
                                SEP_CONTEXT_CHARS,
                            );
                        if let Some(validate) = d.validate {
                            // With an RRN keyword right there, the checksum-
                            // less shape (post-2020 numbers) is enough.
                            let relaxed =
                                kw && d.id == "kr_rrn" && super::detectors::valid_rrn_shape(v);
                            if !validate(v) && !relaxed {
                                continue;
                            }
                        }
                        // Not in its canonical dashed form: a non-dash
                        // separator, or only seen once separators were
                        // collapsed — require a keyword close by.
                        // Business/corporate/vehicle registration numbers share
                        // the 6-7 shape: near those words (and no RRN keyword)
                        // only a checksum-valid number counts.
                        if d.id == "kr_rrn"
                            && (has_compact_context(
                                src_lower,
                                abs_start,
                                abs_end,
                                &RRN_NEGATIVE,
                                30,
                                Edge::Any,
                            ) || has_compact_context(
                                src_lower,
                                abs_start,
                                abs_end,
                                &RRN_NEGATIVE_LABELS,
                                30,
                                Edge::End,
                            ))
                            && !has_compact_context(
                                src_lower,
                                abs_start,
                                abs_end,
                                &RRN_POSITIVE,
                                SEP_CONTEXT_CHARS,
                                Edge::Any,
                            )
                            && !has_compact_context(
                                src_lower,
                                abs_start,
                                abs_end,
                                &RRN_POSITIVE_ASCII,
                                SEP_CONTEXT_CHARS,
                                Edge::Start,
                            )
                            && !super::detectors::valid_rrn(&super::detectors::digits(v))
                        {
                            continue;
                        }
                        let labels = if joined {
                            &JOINED_CONTEXT
                        } else {
                            &BARCODE_CONTEXT
                        };
                        if plain_rrn
                            && (joined
                                || is_barcode(&key)
                                || is_epoch_millis(v)
                                || v.len() == 13 && in_link_or_name(src, abs_start, abs_end))
                            && !has_context(src, src_lower, abs_start, abs_end, labels)
                        {
                            if barcodes.len() < MAX_KEYS {
                                let masked = (d.mask)(v);
                                barcodes.insert(key, masked);
                            }
                            continue;
                        }
                        if needs_kw && !kw {
                            if pending.len() < 10_000 && pending_keys.insert(key.clone()) {
                                pending.push((key, (d.mask)(v)));
                            }
                            continue;
                        }
                        if plain_rrn {
                            // Counts unless it stands in a reference column.
                            if loose.len() < MAX_KEYS && loose_keys.insert(key.clone()) {
                                loose.push((key, (d.mask)(v)));
                            }
                            continue;
                        }
                        if is_checked(d) {
                            let check = if d.id == "bank_account" {
                                check_account
                            } else {
                                check_licence
                            };
                            match check(src, src_lower, abs_start, abs_end, &d.context) {
                                Verdict::Reject => continue,
                                Verdict::Pending => {
                                    if pending.len() < MAX_KEYS && pending_keys.insert(key.clone())
                                    {
                                        pending.push((key, (d.mask)(v)));
                                    }
                                    continue;
                                }
                                Verdict::Confirmed => {}
                            }
                        } else if !d.context.is_empty()
                            && (d.needs_context.map(|f| f(v)).unwrap_or(true)
                                || among_numbers.contains(&abs_start))
                            && !has_context(src, src_lower, abs_start, abs_end, &d.context)
                        {
                            if card && barcodes.len() < MAX_KEYS {
                                let masked = (d.mask)(v);
                                barcodes.insert(key, masked);
                            }
                            continue;
                        }
                        if card && v.bytes().all(|c| c.is_ascii_digit()) {
                            match check_plain_card(src, src_lower, abs_start, abs_end) {
                                Verdict::Confirmed => {}
                                Verdict::Reject => {
                                    if barcodes.len() < MAX_KEYS {
                                        let masked = (d.mask)(v);
                                        barcodes.insert(key, masked);
                                    }
                                    continue;
                                }
                                Verdict::Pending => {
                                    if loose.len() < MAX_KEYS && loose_keys.insert(key.clone()) {
                                        loose.push((key, (d.mask)(v)));
                                    }
                                    continue;
                                }
                            }
                        }
                        if seen.len() >= MAX_KEYS {
                            continue;
                        }
                        if samples.len() < 3 {
                            let masked = if mobile { (d.mask)(&key) } else { (d.mask)(v) };
                            samples.push((key.clone(), masked));
                        }
                        seen.insert(key);
                    }
                }
            }
            if d.id == "bank_account" && d.digits {
                // Without hyphens only a label right before it counts.
                for &(ws, we) in num_tokens.iter().flatten() {
                    let start = ws + text[ws..we].find(|c: char| c.is_ascii_digit()).unwrap_or(0);
                    let Some(end) = direct_account(text, lower, start) else {
                        continue;
                    };
                    let v = &text[start..end];
                    if seen.len() < MAX_KEYS && !seen.contains(v) {
                        if samples.len() < 3 {
                            samples.push((v.to_string(), (d.mask)(v)));
                        }
                        seen.insert(v.to_string());
                    }
                }
            }
        }
    }

    /// The findings of a finished streaming scan at `loc`.
    fn findings(&self, loc: &str, acc: Vec<DetAcc>, cols: &ColumnScan) -> Vec<Finding> {
        let mut out = Vec::new();
        for (d, a) in self.detectors.iter().zip(acc) {
            let DetAcc {
                mut seen,
                mut samples,
                pending,
                barcodes,
                loose,
                ..
            } = a;
            let add = |seen: &mut HashSet<String>,
                       samples: &mut Vec<(String, String)>,
                       key: String,
                       masked: String| {
                if seen.len() < MAX_KEYS && !seen.contains(&key) {
                    if samples.len() < 3 {
                        samples.push((key.clone(), masked));
                    }
                    seen.insert(key);
                }
            };
            // Resident numbers without a hyphen: those of a reference column do
            // not count, unless a resident number column has them too.
            let reference =
                |k: &String| cols.ref_residents.contains(k) && !cols.residents.contains(k);
            let id = |k: &String| {
                d.id == "credit_card" && cols.ids.contains(k) && !cols.cards.contains(k)
            };
            for (k, masked) in loose {
                if !reference(&k) && !id(&k) {
                    add(&mut seen, &mut samples, k, masked);
                }
            }
            if d.id == "kr_mobile" && d.digits {
                // Numbers of reference columns are not phones; those of
                // phone columns are, also without their leading 0.
                seen.retain(|k| !cols.ref_mobiles.contains(k));
                samples.retain(|(k, _)| seen.contains(k));
                for v in &cols.phones {
                    let key = mobile_key(v);
                    let masked = (d.mask)(&key);
                    add(&mut seen, &mut samples, key, masked);
                }
            }
            if is_checked(d) {
                // A value from a reference column does not count. A pending
                // one does when its column is an account or licence column,
                // or its shape is that of a confirmed value.
                seen.retain(|k| !cols.refs.contains(k));
                let mut left = Vec::new();
                for (k, masked) in pending {
                    if cols.refs.contains(&k) {
                        continue;
                    }
                    if cols.headed.contains(&k) {
                        add(&mut seen, &mut samples, k, masked);
                    } else {
                        left.push((k, masked));
                    }
                }
                let shapes: HashSet<String> = seen.iter().map(|k| number_shape(k)).collect();
                for (k, masked) in left {
                    if shapes.contains(&number_shape(&k)) {
                        add(&mut seen, &mut samples, k, masked);
                    }
                }
                samples.retain(|(k, _)| seen.contains(k));
                if d.id == "bank_account" {
                    for v in &cols.accounts {
                        add(&mut seen, &mut samples, v.clone(), (d.mask)(v));
                    }
                }
            } else if !seen.is_empty() {
                // Strict detectors: checksum-valid matches that only lacked a
                // nearby keyword count once another match in the same text is
                // confirmed (a table under one "주민등록번호" header).
                for (k, masked) in pending {
                    if !(d.id == "kr_rrn" && reference(&k)) {
                        add(&mut seen, &mut samples, k, masked);
                    }
                }
            }
            for (k, masked) in barcodes {
                let headed = if d.id == "credit_card" {
                    &cols.cards
                } else {
                    &cols.residents
                };
                if headed.contains(&k) {
                    add(&mut seen, &mut samples, k, masked);
                }
            }
            let n = seen.len();
            if n >= d.min_count.max(1) {
                let values = if is_identity_detector(&d.id) {
                    seen.iter()
                        .take(MAX_COMBINE_VALUES)
                        .map(|k| combine_key(d.digits, k))
                        .collect()
                } else {
                    Vec::new()
                };
                out.push(Finding {
                    detector: d.id.clone(),
                    name: d.name.clone(),
                    category: d.category.clone(),
                    severity: d.severity.as_str().to_string(),
                    location: loc.to_string(),
                    count: n,
                    samples: samples.into_iter().map(|(_, m)| m).collect(),
                    sev: d.severity,
                    values,
                });
            }
        }
        out
    }
    /// Adds a synthetic high-severity "pii_combination" finding for each location
    /// that holds several distinct personal-data types, or a bulk list of one.
    ///
    /// A combination needs at least one personal identifier (RRN/foreigner
    /// number, passport, driver licence, card, [`MIN_COMBINE_MOBILES`] mobile
    /// numbers): business and corporate registration numbers name companies,
    /// not people, and never count toward one, nor toward bulk. Kinds are counted by distinct value: a value
    /// matched by several detectors (a business number also shaped like an
    /// account number) counts once, as its strongest kind. Email addresses
    /// count toward a combination, and as bulk from [`EMAIL_BULK`] (a quoted
    /// thread easily lists 20 addresses).
    pub fn escalate(&self, rep: &mut Report) {
        if !self.opts.combine_pii {
            return;
        }
        let min_pii = if self.opts.combine_min_pii == 0 {
            2
        } else {
            self.opts.combine_min_pii
        };
        let bulk = if self.opts.combine_bulk == 0 {
            20
        } else {
            self.opts.combine_bulk
        };

        #[derive(Default)]
        struct Agg {
            /// value -> rank of the strongest detector that matched it.
            values: HashMap<String, usize>,
            /// Detectors found here with no recorded values.
            bare: HashSet<usize>,
            /// The largest bulk list.
            max: usize,
            mobiles: usize,
        }
        let mut by_loc: HashMap<String, Agg> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        for f in &rep.findings {
            let Some(rank) = identity_rank(&f.detector) else {
                continue;
            };
            let a = by_loc.entry(f.location.clone()).or_insert_with(|| {
                order.push(f.location.clone());
                Agg::default()
            });
            if f.values.is_empty() {
                a.bare.insert(rank);
            }
            for v in &f.values {
                let r = a.values.entry(v.clone()).or_insert(rank);
                *r = (*r).min(rank);
            }
            if f.detector == "kr_mobile" {
                a.mobiles = a.mobiles.max(f.count);
            }
            let from = if f.detector == "email_address" {
                bulk.max(EMAIL_BULK)
            } else {
                bulk
            };
            if IDENTITY_KINDS[rank].1 != Kind::Company && f.count >= from {
                a.max = a.max.max(f.count);
            }
        }
        for loc in order {
            let a = &by_loc[&loc];
            let kinds: HashSet<usize> = a
                .values
                .values()
                .copied()
                .chain(a.bare.iter().copied())
                .filter(|&r| IDENTITY_KINDS[r].1 != Kind::Company)
                .collect();
            let personal = kinds.iter().any(|&r| {
                IDENTITY_KINDS[r].1 == Kind::Personal
                    && (IDENTITY_KINDS[r].0 != "kr_mobile" || a.mobiles >= MIN_COMBINE_MOBILES)
            });
            let reason = if personal && kinds.len() >= min_pii {
                format!("서로 다른 개인정보 {}종이 함께 있음", kinds.len())
            } else if a.max > 0 {
                format!("동일 개인정보 {}건 이상 대량", a.max)
            } else {
                continue;
            };
            rep.findings.push(Finding {
                detector: "pii_combination".into(),
                name: "개인정보 결합·대량(신원 식별 가능)".into(),
                category: CATEGORY_PII.into(),
                severity: Severity::High.as_str().into(),
                location: loc,
                count: kinds.len(),
                samples: vec![reason],
                sev: Severity::High,
                values: Vec::new(),
            });
        }
    }

    /// Scans a flat piece of text and returns a sorted report (helper used until
    /// the MIME scanner lands).
    pub fn scan_text_report(&self, loc: &str, text: &str) -> Report {
        let mut rep = Report {
            findings: self.scan_text(loc, text),
            ..Default::default()
        };
        self.escalate(&mut rep);
        rep.findings.sort_by_key(|f| std::cmp::Reverse(f.sev()));
        rep
    }

    /// Parses a raw message and scans its subject, every text-like leaf (incl.
    /// embedded messages) and text attachments. Port of the Go ScanMessage text
    /// path (OCR/archive extraction is the analysis project's territory).
    /// Structure comes from [`crate::mimetree`], the parser the gateway relays
    /// with, so DLP sees exactly the parts recipients see. HTML is reduced to
    /// its text (tags stripped, entities decoded) and invisible format
    /// characters are removed before matching. Non-text attachments are noted
    /// as uninspectable, opaque encrypted parts as encrypted.
    pub fn scan_message(&self, raw: &[u8]) -> Report {
        self.scan_message_of("", raw)
    }

    /// [`Scanner::scan_message`] of a mail from `sender`, whose scans share
    /// their part of the memory.
    pub fn scan_message_of(&self, sender: &str, raw: &[u8]) -> Report {
        let mut rep = Report::default();
        let dl = super::extract::Deadline::after(self.opts.scan_timeout);
        let mem = self.memory.lease(sender);
        // The decoded parts, and the readings of a body.
        let Some(_copies) = mem.hold(4 * raw.len() as u64, &dl) else {
            let why = "검사 메모리 대기 시간 초과: 미검사".to_string();
            rep.uninspectable.push(why.clone());
            rep.incomplete.push(why);
            return rep;
        };
        let parsed = match crate::mimeproc::parse(raw) {
            Ok(p) => p,
            Err(_) => {
                rep.uninspectable
                    .push("메일 구조 해석 실패: 원문 전체를 텍스트로 검사".into());
                let text = normalize_text(&String::from_utf8_lossy(raw), false);
                rep.findings = self.scan_text("메일 원문", &text);
                self.escalate(&mut rep);
                rep.findings.sort_by_key(|f| std::cmp::Reverse(f.sev()));
                return rep;
            }
        };
        let scan = |loc: &str, text: &str| {
            let mut t = self.text_scan_until(Some(&dl));
            t.push(text);
            t.finish(loc)
        };
        if !parsed.subject.is_empty() {
            rep.findings
                .extend(scan("제목", &normalize_text(&parsed.subject, false)));
        }
        for tp in &parsed.text_parts {
            if dl.expired() {
                break;
            }
            // Inline PGP: the ciphertext is encrypted; the text around it is
            // still scanned.
            note_pgp_blocks(&mut rep, &tp.location, &tp.text);
            rep.findings
                .extend(scan(&tp.location, &normalize_text(&tp.text, tp.html)));
        }
        // Many attachments (or many readings of the same) share what a message
        // may inflate to.
        let mut inflate = self.opts.limits.max_inflate_total;
        let mut images = Vec::new();
        let cx = super::extract::Context {
            tools: &self.tools,
            lim: &self.opts.limits,
            deadline: &dl,
            mem: &mem,
        };
        for att in &parsed.attachments {
            if !self.opts.scan_attachments || dl.expired() {
                break;
            }
            if att.expanded && att.in_raw {
                // A message unpacked by parse whose bytes are verbatim in
                // an enclosing attachment's raw reading: already scanned.
                continue;
            }
            let loc = format!("첨부 {}", att.filename);
            if let Some(why) = encrypted_payload(&att.data) {
                rep.encrypted.push(format!("{loc}: {why}"));
                continue;
            }
            if is_pgp_message(&att.data) && !is_pgp_encrypted(&att.data) {
                rep.uninspectable
                    .push(format!("{loc}: 해석할 수 없는 PGP 메시지"));
            } else if is_pgp_message(&att.data) {
                // Armored PGP (.asc/.pgp text): encrypted, and scanned as text.
                rep.encrypted.push(format!("{loc}: PGP 암호화 메시지"));
            }
            let mut sink = ScanSink {
                s: self,
                deadline: &dl,
                open: Vec::new(),
                findings: &mut rep.findings,
            };
            let binary = super::extract::is_container(&att.data)
                || super::picture::is_picture(&att.data)
                || super::picture::is_heif(&att.data);
            if binary {
                // Archives, documents and pictures.
                let name = att.filename.rsplit('/').next().unwrap_or("");
                let (x, found) =
                    super::extract::inspect(&cx, &loc, name, &att.data, &mut inflate, &mut sink);
                rep.uninspectable.extend(x.problems);
                rep.incomplete.extend(x.incomplete);
                rep.encrypted.extend(x.encrypted);
                images.extend(found);
                continue;
            }
            let lname = att.filename.to_ascii_lowercase();
            let ext = lname.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
            let rtf = att.content_type.ends_with("/rtf") || ext == "rtf";
            // A message's raw text is always read: messages verbatim in it
            // are skipped above.
            let text_like = crate::mimeproc::is_text_like(&att.content_type)
                || super::extract::looks_like_text(&lname, &att.data)
                || rtf
                || att.expanded;
            let data: std::borrow::Cow<[u8]> = if rtf {
                std::borrow::Cow::Owned(rtf_unescape(&att.data))
            } else {
                std::borrow::Cow::Borrowed(&att.data)
            };
            let text = match crate::mimeproc::decode_text_all(&data, att.charset.as_deref()) {
                crate::mimeproc::Decoded::Text(t) => Some(t),
                other if text_like => Some(other.into_string()),
                _ => None,
            };
            match text {
                Some(text) => {
                    let html = att.content_type == "text/html"
                        || att.content_type == "application/xhtml+xml"
                        || ext == "html"
                        || ext == "htm"
                        || ext == "xhtml";
                    let (x, found) = super::extract::inspect_embedded(
                        &cx,
                        &loc,
                        &att.data,
                        &mut inflate,
                        &mut sink,
                    );
                    rep.findings
                        .extend(scan(&loc, &normalize_text(&text, html)));
                    rep.uninspectable.extend(x.problems);
                    rep.incomplete.extend(x.incomplete);
                    rep.encrypted.extend(x.encrypted);
                    images.extend(found);
                }
                None => rep
                    .uninspectable
                    .push(format!("{loc}: 검사할 수 없는 형식 ({})", att.content_type)),
            }
        }
        super::ocr::read_images(
            &self.tools,
            images,
            &mem,
            &dl,
            &mut rep,
            &mut |rep: &mut Report, loc: &str, text: &str| {
                for f in scan(loc, &normalize_text(text, false)) {
                    f.add_to(&mut rep.findings);
                }
            },
        );
        rep.uninspectable.extend(parsed.uninspectable);
        rep.encrypted.extend(parsed.encrypted);
        rep.incomplete.extend(parsed.incomplete);
        if dl.hit() {
            // Ran out of time (a huge or deliberately slow message): what
            // was left is unscanned, so the policy escalates.
            let why = format!(
                "DLP {} ({}초)",
                super::extract::DEADLINE_MSG,
                self.opts.scan_timeout.as_secs()
            );
            rep.uninspectable.push(why.clone());
            rep.incomplete.push(why);
        }
        self.escalate(&mut rep);
        rep.findings.sort_by_key(|f| std::cmp::Reverse(f.sev()));
        rep
    }
}

/// Scans extracted documents as they are read (see
/// [`super::extract::TextSink`]).
struct ScanSink<'a, 'f> {
    s: &'a Scanner,
    deadline: &'a super::extract::Deadline,
    open: Vec<(String, TextScan<'a>)>,
    findings: &'f mut Vec<Finding>,
}

impl super::extract::TextSink for ScanSink<'_, '_> {
    fn begin(&mut self, loc: &str) {
        self.open
            .push((loc.to_string(), self.s.text_scan_until(Some(self.deadline))));
    }
    fn text(&mut self, t: &str) {
        if let Some((_, scan)) = self.open.last_mut() {
            scan.push(t);
        }
    }
    fn end(&mut self) {
        if let Some((loc, scan)) = self.open.pop() {
            self.findings.extend(scan.finish(&loc));
        }
    }
}

/// Start of an ASCII-armored OpenPGP message.
pub(crate) const PGP_ARMOR: &str = "-----BEGIN PGP MESSAGE-----";

/// The data is an ASCII-armored OpenPGP message. A text that only quotes one,
/// such as the source of a program, is none.
pub(crate) fn is_pgp_message(data: &[u8]) -> bool {
    data.trim_ascii_start().starts_with(PGP_ARMOR.as_bytes())
}

/// The data is an ASCII-armored message with encrypted data in it.
pub(crate) fn is_pgp_encrypted(data: &[u8]) -> bool {
    let d = crate::mimetree::dearmor_pgp_message(data);
    d.is_some_and(|d| crate::mimetree::is_pgp_encrypted_packets(&d))
}

/// Reports the ASCII-armored messages in the text of a body: those that are
/// whole as encrypted, others as uninspectable.
fn note_pgp_blocks(rep: &mut Report, loc: &str, text: &str) {
    const END: &str = "-----END PGP MESSAGE-----";
    let mut rest = text;
    for _ in 0..16 {
        let Some(i) = rest.find(PGP_ARMOR) else {
            return;
        };
        rest = &rest[i..];
        let end = rest.find(END).map(|e| e + END.len());
        let block = &rest[..end.unwrap_or(0)];
        if is_pgp_encrypted(block.as_bytes()) {
            rep.encrypted
                .push(format!("{loc}: PGP 암호화 메시지 (본문 삽입)"));
        } else {
            rep.uninspectable
                .push(format!("{loc}: 해석할 수 없는 PGP 메시지 (본문 삽입)"));
        }
        let Some(end) = end else {
            return;
        };
        rest = &rest[end..];
    }
}

/// Why binary `data` is ciphertext: OpenPGP session-key + encrypted-data
/// packets (.gpg/.pgp) or a CMS enveloped / authEnveloped ContentInfo
/// (S/MIME .p7m, DER or base64).
pub(crate) fn encrypted_payload(data: &[u8]) -> Option<&'static str> {
    if crate::mimetree::is_pgp_encrypted_packets(data) {
        return Some("PGP 암호화 파일");
    }
    if crate::mimetree::is_cms_enveloped(data) {
        return Some("S/MIME 암호화 데이터");
    }
    // A .p7m saved as base64 text.
    let head: Vec<u8> = data
        .iter()
        .take(64)
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if head.starts_with(b"MI") {
        use base64::Engine;
        let n = head.len() / 4 * 4;
        if let Ok(d) = base64::engine::general_purpose::STANDARD.decode(&head[..n]) {
            if crate::mimetree::is_cms_enveloped(&d) {
                return Some("S/MIME 암호화 데이터");
            }
        }
    }
    None
}

/// File extensions scanned as text whatever their declared type.
pub(crate) const TEXT_EXTS: &[&str] = &[
    "txt",
    "csv",
    "tsv",
    "log",
    "json",
    "xml",
    "html",
    "htm",
    "md",
    "ini",
    "cfg",
    "conf",
    "yaml",
    "yml",
    "sql",
    "eml",
    "vcf",
    "ics",
    "js",
    "sh",
    "properties",
    "env",
    "ps1",
    "py",
    "ts",
    "go",
    "java",
    "kt",
    "cs",
    "php",
    "rb",
    "tf",
    "tfvars",
    "pem",
    "key",
    "crt",
    "toml",
    "rtf",
];

/// Replaces RTF hex escapes (\'hh) with the bytes they stand for.
fn rtf_unescape(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len());
    let mut i = 0;
    while i < d.len() {
        if d[i] == b'\\' && d.get(i + 1) == Some(&b'\'') && i + 3 < d.len() {
            let h = (d[i + 2] as char).to_digit(16);
            let l = (d[i + 3] as char).to_digit(16);
            if let (Some(h), Some(l)) = (h, l) {
                out.push((h * 16 + l) as u8);
                i += 4;
                continue;
            }
        }
        out.push(d[i]);
        i += 1;
    }
    out
}

/// Prepares text for matching: HTML is reduced to its rendered text (plus its
/// attribute values and hidden content, on their own lines), Unicode format
/// characters (zero-width spaces/joiners, soft hyphens, bidi controls, BOM)
/// that split a number invisibly are removed, full-width forms become ASCII,
/// dash variants become '-' and Unicode spaces (NBSP, ...) become ' '.
pub fn normalize_text(text: &str, html: bool) -> String {
    if html {
        return normalize_cells(&html_to_text(text));
    }
    text.chars().filter_map(normalize_char).collect()
}

/// [`normalize_text`] for extracted document text, keeping its [`CELL`]
/// boundaries.
pub fn normalize_cells(text: &str) -> String {
    text.chars()
        .filter_map(|c| {
            if c == CELL || c == TABLE {
                Some(c)
            } else {
                normalize_char(c)
            }
        })
        .collect()
}

/// Per-character normalization (see [`normalize_text`]).
fn normalize_char(c: char) -> Option<char> {
    if crate::mimeproc::is_format_char(c) {
        return None;
    }
    let u = c as u32;
    Some(match u {
        0xFF0D => '-',
        // Full-width ASCII variants (NFKC).
        0xFF01..=0xFF5E => char::from_u32(u - 0xFEE0).unwrap_or(c),
        0x2010..=0x2015 | 0x2212 | 0xFE58 | 0xFE63 | 0x2043 => '-',
        // Unicode spaces (Zs) incl. NBSP and the ideographic space.
        0x00A0 | 0x1680 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000 => ' ',
        0xFF61 => '.',
        // A literal cell-boundary marker in free text is only a separator.
        0x1F | 0xFDD0 => ' ',
        _ => c,
    })
}

/// Block-level elements whose boundaries separate words.
fn is_block_tag(name: &str) -> bool {
    matches!(
        name,
        "br" | "p"
            | "div"
            | "td"
            | "th"
            | "tr"
            | "li"
            | "ul"
            | "ol"
            | "table"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "hr"
            | "blockquote"
            | "pre"
            | "section"
            | "article"
            | "header"
            | "footer"
            | "title"
            | "body"
            | "html"
            | "head"
            | "option"
            | "dt"
            | "dd"
    )
}

/// Reduces HTML to what a browser renders, tokenized as HTML5 does: tags
/// vanish ("1234<b></b>567" joins; block tags become line breaks), and a
/// `<` not followed by a letter, `/`, `!` or `?` is text. Comments end as
/// in HTML5 (`<!-->`, `<!--->`, `-->`, `--!>`), and `<!...>`, `<?...>` and
/// `</` + non-letter are bogus comments ending at the first `>`. The content
/// of hidden elements (style display:none / visibility:hidden, or the
/// `hidden` attribute) is moved out of the rendered text onto its own lines
/// (so a hidden digit cannot break a number, yet hidden data is still
/// scanned); attribute values (quoted or not) and comment contents (an HTML
/// file opened as source shows them) follow, each on its own lines.
/// Character references are decoded in all of it. Table cells end in
/// [`CELL`] (one that came with the input is a space). Linear.
fn html_to_text(html: &str) -> String {
    let clean;
    let html = if html.contains([CELL, TABLE]) {
        clean = html.replace([CELL, TABLE], " ");
        &clean
    } else {
        html
    };
    let b = html.as_bytes();
    let mut text = String::with_capacity(html.len());
    let mut hidden_text = String::new();
    let mut attrs = String::new();
    let mut comments = String::new();
    // The hidden element being skipped: (tag name, nesting depth).
    let mut hidden: Option<(String, usize)> = None;
    fn dst<'a>(
        hidden: &Option<(String, usize)>,
        text: &'a mut String,
        hidden_text: &'a mut String,
    ) -> &'a mut String {
        if hidden.is_some() {
            hidden_text
        } else {
            text
        }
    }
    // At the start of a table row or cell, or after a cell: white space there
    // is not displayed, and a line break would split the row.
    let mut edge = false;
    // Where the open table cell's text starts in `text`.
    let mut cell_at = 0;
    let mut i = 0;
    let mut lit = 0; // start of the pending literal run
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        if b[i + 1..].starts_with(b"!--") {
            dst(&hidden, &mut text, &mut hidden_text).push_str(&html[lit..i]);
            let (cs, ce, end) = comment_bounds(b, i + 4);
            comments.push_str(&html[cs..ce]);
            comments.push('\n');
            i = end;
            lit = i;
            continue;
        }
        let bogus = match b.get(i + 1) {
            Some(b'!' | b'?') => true,
            Some(b'/') => match b.get(i + 2) {
                Some(c) if c.is_ascii_alphabetic() => false,
                Some(b'>') => {
                    // "</>" is dropped.
                    dst(&hidden, &mut text, &mut hidden_text).push_str(&html[lit..i]);
                    i += 3;
                    lit = i;
                    continue;
                }
                Some(_) => true,
                None => {
                    i += 1;
                    continue;
                }
            },
            Some(c) if c.is_ascii_alphabetic() => false,
            _ => {
                i += 1;
                continue;
            }
        };
        if bogus {
            dst(&hidden, &mut text, &mut hidden_text).push_str(&html[lit..i]);
            let s = i + 2;
            let e = b[s..]
                .iter()
                .position(|&c| c == b'>')
                .map_or(b.len(), |k| s + k);
            comments.push_str(&html[s..e]);
            comments.push('\n');
            i = (e + 1).min(b.len());
            lit = i;
            continue;
        }
        let Some(tag) = parse_tag(html, i) else {
            break; // unterminated tag: keep the rest as literal text
        };
        let mut run = &html[lit..i];
        if edge && hidden.is_none() {
            run = run.trim_start_matches([' ', '\t', '\r', '\n']);
            edge = run.is_empty();
        }
        dst(&hidden, &mut text, &mut hidden_text).push_str(run);
        match hidden.as_mut() {
            Some((hn, depth)) => {
                if *hn == tag.name {
                    if tag.closing {
                        *depth -= 1;
                        if *depth == 0 {
                            hidden = None;
                            hidden_text.push('\n');
                        }
                    } else if !tag.self_closing {
                        *depth += 1;
                    }
                }
            }
            None => {
                if !tag.closing && !tag.self_closing && !is_void_tag(&tag.name) && tag.hidden {
                    hidden = Some((tag.name.clone(), 1));
                }
            }
        }
        if hidden.is_none() && matches!(tag.name.as_str(), "td" | "th") {
            // The end tag is optional: "<td>a<td>b" are two cells.
            if tag.closing {
                let kept = text[cell_at..]
                    .trim_end_matches([' ', '\t', '\r', '\n'])
                    .len();
                text.truncate(cell_at + kept);
                text.push(CELL);
            } else if !(text.is_empty() || text.ends_with(['\n', CELL])) {
                text.push(CELL);
            }
            cell_at = text.len();
            edge = true;
        } else if hidden.is_none() && matches!(tag.name.as_str(), "tr" | "table") {
            if tag.name == "table" {
                text.push(TABLE);
            }
            text.push('\n');
            edge = true;
        } else if is_block_tag(&tag.name) && !(edge && hidden.is_none()) {
            dst(&hidden, &mut text, &mut hidden_text).push('\n');
        }
        for (s, e) in tag.values {
            attrs.push_str(&html[s..e]);
            attrs.push('\n');
        }
        if tag.odd_names {
            attrs.push_str(&html[i..tag.end]);
            attrs.push('\n');
        }
        i = tag.end;
        if !tag.closing && matches!(tag.name.as_str(), "script" | "style") {
            // Not displayed: what is around it is one text.
            let end = raw_text_end(b, i, &tag.name);
            hidden_text.push_str(&html[i..end]);
            hidden_text.push('\n');
            i = end;
        }
        lit = i;
    }
    dst(&hidden, &mut text, &mut hidden_text).push_str(&html[lit..]);
    for extra in [hidden_text, attrs, comments] {
        if !extra.is_empty() {
            text.push('\n');
            text.push_str(&extra);
        }
    }
    // Decoded cell by cell: "&#31;" is not a cell boundary.
    let mut out = String::with_capacity(text.len());
    for cell in text.split_inclusive([CELL, TABLE]) {
        let end = cell
            .chars()
            .next_back()
            .filter(|&c| c == CELL || c == TABLE);
        let cell = end.map_or(cell, |c| &cell[..cell.len() - c.len_utf8()]);
        out.push_str(&decode_entities(cell).replace([CELL, TABLE], " "));
        out.extend(end);
    }
    out
}

/// Where the end tag of the script or style element whose text starts at `s`
/// is, or the end of the document.
fn raw_text_end(b: &[u8], s: usize, name: &str) -> usize {
    let n = name.len();
    let ends = |w: &[u8]| {
        w.starts_with(b"</")
            && w[2..2 + n].eq_ignore_ascii_case(name.as_bytes())
            && (html_ws(w[2 + n]) || matches!(w[2 + n], b'/' | b'>'))
    };
    let at = b[s..].windows(n + 3).position(ends);
    at.map_or(b.len(), |k| s + k)
}

/// An HTML5 comment whose content starts at `s` (just after `<!--`): the
/// content's [start, end) and the index after the comment. `<!-->` and
/// `<!--->` are empty comments; otherwise it ends at the first `-->` or
/// `--!>`, or at the end of the document.
fn comment_bounds(b: &[u8], s: usize) -> (usize, usize, usize) {
    if b.get(s) == Some(&b'>') {
        return (s, s, s + 1);
    }
    if b[s..].starts_with(b"->") {
        return (s, s, s + 2);
    }
    let mut k = s;
    while k + 2 < b.len() {
        if b[k] == b'-' && b[k + 1] == b'-' {
            if b[k + 2] == b'>' {
                return (s, k, k + 3);
            }
            if b[k + 2] == b'!' && b.get(k + 3) == Some(&b'>') {
                return (s, k, k + 4);
            }
        }
        k += 1;
    }
    (s, b.len(), b.len())
}

/// A start or end tag (see [`parse_tag`]).
struct Tag {
    /// Lowercase tag name.
    name: String,
    closing: bool,
    self_closing: bool,
    /// A `hidden` attribute, or a style hiding the content.
    hidden: bool,
    /// Byte ranges of the attribute values (quoted or not).
    values: Vec<(usize, usize)>,
    /// Digits or an address in the names, which no real tag has.
    odd_names: bool,
    /// Index just after the closing `>`.
    end: usize,
}

/// HTML whitespace.
fn html_ws(c: u8) -> bool {
    matches!(c, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

/// Tokenizes the tag at `start` (`<` + letter, or `</` + letter) as HTML5
/// does: quotes only delimit attribute values (a `"` elsewhere is part of a
/// name), unquoted values end at whitespace or `>`. None when the document
/// ends inside the tag.
fn parse_tag(html: &str, start: usize) -> Option<Tag> {
    let b = html.as_bytes();
    let mut j = start + 1;
    let closing = b[j] == b'/';
    if closing {
        j += 1;
    }
    let ns = j;
    while j < b.len() && !html_ws(b[j]) && b[j] != b'/' && b[j] != b'>' {
        j += 1;
    }
    let name = html[ns..j].to_ascii_lowercase();
    let odd = |n: &str| n.contains('@') || n.bytes().filter(u8::is_ascii_digit).count() > 3;
    let mut odd_names = odd(&name);
    let mut values = Vec::new();
    let mut hidden = false;
    loop {
        let mut solidus = false;
        while j < b.len() && (html_ws(b[j]) || b[j] == b'/') {
            solidus = b[j] == b'/';
            j += 1;
        }
        if j >= b.len() {
            return None;
        }
        if b[j] == b'>' {
            return Some(Tag {
                name,
                closing,
                self_closing: solidus,
                hidden,
                values,
                odd_names,
                end: j + 1,
            });
        }
        // Attribute name (a leading '=' belongs to it).
        let an = j;
        j += 1;
        while j < b.len() && !html_ws(b[j]) && !matches!(b[j], b'/' | b'>' | b'=') {
            j += 1;
        }
        let aname = html[an..j].to_ascii_lowercase();
        odd_names |= odd(&aname);
        let mut k = j;
        while k < b.len() && html_ws(b[k]) {
            k += 1;
        }
        let mut value = None;
        if k < b.len() && b[k] == b'=' {
            k += 1;
            while k < b.len() && html_ws(b[k]) {
                k += 1;
            }
            match *b.get(k)? {
                q @ (b'"' | b'\'') => {
                    let vs = k + 1;
                    let ve = vs + b[vs..].iter().position(|&c| c == q)?;
                    value = Some((vs, ve));
                    j = ve + 1;
                }
                b'>' => j = k,
                _ => {
                    let vs = k;
                    while k < b.len() && !html_ws(b[k]) && b[k] != b'>' {
                        k += 1;
                    }
                    value = Some((vs, k));
                    j = k;
                }
            }
        } else {
            j = k;
        }
        if aname == "hidden" {
            hidden = true;
        }
        if let Some((s, e)) = value {
            if aname == "style" {
                let v: String = decode_entities(&html[s..e])
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                hidden |= v.contains("display:none") || v.contains("visibility:hidden");
            }
            values.push((s, e));
        }
    }
}

/// Elements without content (no closing tag).
fn is_void_tag(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "source"
            | "track"
            | "wbr"
    )
}

/// Decodes numeric character references (with or without the final ';') and
/// the common named ones.
pub(crate) fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        if let Some(num) = tail.strip_prefix('#') {
            let (hex, digits) = match num.strip_prefix(['x', 'X']) {
                Some(h) => (true, h),
                None => (false, num),
            };
            let n = digits
                .bytes()
                .take_while(|c| {
                    if hex {
                        c.is_ascii_hexdigit()
                    } else {
                        c.is_ascii_digit()
                    }
                })
                .count();
            if n > 0 {
                let d = digits[..n].trim_start_matches('0');
                let v = if d.is_empty() {
                    Some(0xFFFD)
                } else if d.len() > 8 {
                    None
                } else {
                    u32::from_str_radix(d, if hex { 16 } else { 10 }).ok()
                };
                out.push(
                    v.map(c1_remap)
                        .and_then(char::from_u32)
                        .unwrap_or('\u{FFFD}'),
                );
                let used = (num.len() - digits.len()) + n;
                let mut after = &num[used..];
                if let Some(a) = after.strip_prefix(';') {
                    after = a;
                }
                rest = after;
                continue;
            }
        } else if let Some(semi) = tail.as_bytes()[..tail.len().min(33)]
            .iter()
            .position(|&b| b == b';')
            .filter(|&k| k > 0)
        {
            // Look for the ';' within the longest entity name only: a search
            // to the end of the document per '&' would be quadratic.
            let rep = match &tail[..semi] {
                "amp" | "AMP" => Some("&"),
                "lt" | "LT" => Some("<"),
                "gt" | "GT" => Some(">"),
                "quot" | "QUOT" => Some("\""),
                "apos" => Some("'"),
                "nbsp" | "ensp" | "emsp" | "thinsp" => Some(" "),
                "shy" | "ZeroWidthSpace" | "zwnj" | "zwj" | "lrm" | "rlm" | "NoBreak"
                | "InvisibleTimes" | "InvisibleComma" => Some(""),
                "hyphen" | "dash" | "ndash" | "mdash" | "minus" => Some("-"),
                "period" => Some("."),
                "colon" => Some(":"),
                "commat" => Some("@"),
                _ => None,
            };
            if let Some(r) = rep {
                out.push_str(r);
                rest = &tail[semi + 1..];
                continue;
            }
        }
        // Legacy references browsers also decode without the ';'
        // ("900101&shy-1234567" renders as one number).
        if let Some((n, r)) = LEGACY_REFS.iter().find(|(n, _)| tail.starts_with(n)) {
            out.push_str(r);
            rest = &tail[n.len()..];
            continue;
        }
        out.push('&');
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// Named references HTML5 decodes without a trailing ';' (the ones that
/// matter for matching), longest first where one prefixes another.
const LEGACY_REFS: &[(&str, &str)] = &[
    ("amp", "&"),
    ("AMP", "&"),
    ("lt", "<"),
    ("LT", "<"),
    ("gt", ">"),
    ("GT", ">"),
    ("quot", "\""),
    ("QUOT", "\""),
    ("nbsp", " "),
    ("shy", ""),
];

/// Numeric references to C1 controls are read as windows-1252 by HTML5
/// (`&#150;` is an en dash).
fn c1_remap(v: u32) -> u32 {
    const T: [u32; 32] = [
        0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0x8D, 0x017D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013,
        0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178,
    ];
    if (0x80..=0x9F).contains(&v) {
        T[(v - 0x80) as usize]
    } else {
        v
    }
}

/// What an identity detector's value identifies, for [`Scanner::escalate`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Identifies a person by itself; a combination needs one.
    Personal,
    /// Personal data that alone does not identify a person.
    Supporting,
    /// Identifies a company: never part of a combination.
    Company,
}

/// Identity detectors, strongest first: a value matched by several counts
/// as the first of them.
const IDENTITY_KINDS: [(&str, Kind); 10] = [
    ("kr_rrn", Kind::Personal),
    ("kr_passport", Kind::Personal),
    ("kr_driver_license", Kind::Personal),
    ("credit_card", Kind::Personal),
    ("kr_corp_reg", Kind::Company),
    ("kr_biz_reg", Kind::Company),
    ("iban", Kind::Supporting),
    ("kr_mobile", Kind::Personal),
    ("bank_account", Kind::Supporting),
    ("email_address", Kind::Supporting),
];

/// Distinct email addresses that count as bulk (or `combine_bulk`, if that is
/// higher): a quoted thread or a Cc list easily holds 20, a customer list
/// hundreds.
const EMAIL_BULK: usize = 200;

/// Distinct mobile numbers from which they make a combination without another
/// personal identifier: a few are the signatures of a quoted thread.
const MIN_COMBINE_MOBILES: usize = 10;

/// Built-in detectors whose surroundings decide (see [`Verdict`]).
fn is_checked(d: &Detector) -> bool {
    d.digits && matches!(d.id.as_str(), "bank_account" | "kr_driver_license")
}

/// Values per finding kept for combination counting.
const MAX_COMBINE_VALUES: usize = 4096;

fn identity_rank(id: &str) -> Option<usize> {
    IDENTITY_KINDS.iter().position(|(k, _)| *k == id)
}

fn is_identity_detector(id: &str) -> bool {
    identity_rank(id).is_some()
}

/// The value a combination counts: the digits of a number, so the same
/// number seen by detectors with different keys (literal or digits-only)
/// is one value.
fn combine_key(digits: bool, key: &str) -> String {
    if digits {
        super::detectors::digits(key)
    } else {
        key.to_lowercase()
    }
}

/// Lower-cases ASCII letters only, preserving byte offsets.
fn ascii_lower(s: &str) -> String {
    let mut b = s.as_bytes().to_vec();
    for c in b.iter_mut() {
        if c.is_ascii_uppercase() {
            *c += 32;
        }
    }
    // SAFETY: only ASCII bytes were altered, so UTF-8 validity is preserved.
    String::from_utf8(b).unwrap()
}

fn snap_down(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn snap_up(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Merged [start,end) byte ranges around every hint occurrence.
fn hint_windows(
    text: &str,
    lower: &str,
    hints: &[String],
    fold: &[String],
    back: usize,
    ahead: usize,
) -> Vec<(usize, usize)> {
    let mut pos: Vec<usize> = Vec::new();
    let mut find = |hay: &str, needle: &str| {
        let mut i = 0;
        while let Some(j) = hay[i..].find(needle) {
            pos.push(i + j);
            i += j + needle.len();
        }
    };
    for h in hints {
        find(text, h);
    }
    for h in fold {
        find(lower, h);
    }
    if pos.is_empty() {
        return vec![];
    }
    pos.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for p in pos {
        let lo = snap_down(text, p.saturating_sub(back));
        let hi = snap_up(text, (p + ahead).min(text.len()));
        if let Some(last) = out.last_mut() {
            if lo <= last.1 {
                last.1 = last.1.max(hi);
                continue;
            }
        }
        out.push((lo, hi));
    }
    out
}

/// The matches of a number detector (its group 1) in `seg`. The space after a
/// number is also the one before the next ("1801013456784 900101-1234567"),
/// which `captures_iter` skips.
pub(super) fn number_spans(re: &Regex, seg: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(c) = re.captures(&seg[from..]) {
        let whole = c.get(0).unwrap();
        let m = c.get(1).unwrap_or(whole);
        let end = from + m.end();
        out.push((from + m.start(), end));
        from = if seg.as_bytes().get(end) == Some(&b' ') {
            end
        } else {
            from + whole.end()
        };
    }
    out
}

/// Runs of digits joined by single '-', ' ' or '.' with at least 10 digits,
/// padded by one byte each side (snapped to char boundaries).
fn number_tokens(text: &str) -> Vec<(usize, usize)> {
    let b = text.as_bytes();
    let n = b.len();
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < n {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits_n = 0;
        let mut j = i;
        while j < n {
            let c = b[j];
            if c.is_ascii_digit() {
                digits_n += 1;
                j += 1;
                continue;
            }
            if (c == b'-' || c == b' ' || c == b'.') && j + 1 < n && b[j + 1].is_ascii_digit() {
                j += 1;
                continue;
            }
            let spaces = |i: usize| b[i..].iter().take(2).take_while(|&&c| c == b' ').count();
            let k = j + spaces(j);
            if b.get(k) == Some(&(JOINED as u8)) {
                let k = k + 1 + spaces(k + 1);
                if b.get(k).is_some_and(u8::is_ascii_digit) {
                    j = k;
                    continue;
                }
            }
            break;
        }
        if digits_n >= 10 {
            let lo = snap_down(text, start.saturating_sub(1));
            let hi = snap_up(text, (j + 1).min(n));
            out.push((lo, hi));
        }
        i = j;
    }
    out
}

/// Number detectors that also run over the separator-normalized views (each
/// has a checksum or a fixed group shape, keeping false positives down).
/// Card numbers do not: only their literal forms count (a Luhn check alone
/// passes one in ten random digit strings, so joining numbers across
/// separators produces cards out of numeric tables).
fn is_separator_tolerant(id: &str) -> bool {
    matches!(id, "kr_rrn")
}

/// Marks a cell boundary (spreadsheet / table cell, shared string) in
/// extracted document text. It never comes from free text
/// ([`normalize_text`] turns a literal one into a space) and no detector
/// bridges it, so numbers in neighbouring cells are never joined (a number
/// split across two cells is not detected). Detectors that do not match
/// digits see it as a tab.
pub const CELL: char = '\u{1F}';

/// Marks the start or end of a table or worksheet, like [`CELL`]: what the
/// headers of one say does not hold for the next.
/// (No text holds this code.)
pub const TABLE: char = '\u{FDD0}';

/// Stands between six and seven digits of a PDF that were joined to one value
/// although a gap as between two cells is between them: a resident number
/// only below or beside its label.
pub const JOINED: char = '\u{1E}';

/// Card digit-group layouts: printed 4-4-4-4 (+3 for 19-digit numbers),
/// Amex 4-6-5 (34/37), Diners 4-6-4 (30/36/38/39).
const CARD_LAYOUTS: &[&[usize]] = &[&[4, 4, 4, 4, 3], &[4, 4, 4, 4], &[4, 6, 5], &[4, 6, 4]];

/// Byte spans of card-number candidates in `s`: 13-19 contiguous digits, or
/// digit groups in a card layout joined by card separators
/// ([`super::detectors::card_sep`]: up to 3 of space/tab/'-'/'.'), dashed
/// 4-4-4-(2..7) too. A grouped candidate that is part of a longer run of
/// groups — a group of 3+ digits joined by the same separator style right
/// before or after it — is a number table / serial, not a card. With short
/// numbers around it ("1 4111 1111 1111 1111", "… 1111 3 payments") it needs a
/// keyword: the third value says so. Candidates still go through [`super::detectors::valid_card`].
pub(super) fn card_spans(s: &str) -> Vec<(usize, usize, bool)> {
    use super::detectors::{card_sep, valid_card, CardSep};
    let b = s.as_bytes();
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let st = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            runs.push((st, i));
        } else {
            i += 1;
        }
    }
    let layouts: Vec<Vec<usize>> = CARD_LAYOUTS
        .iter()
        .map(|l| l.to_vec())
        .chain((2..=7).filter(|&x| x != 4).map(|x| vec![4, 4, 4, x]))
        .collect();
    let mut out = Vec::new();
    let mut c = 0;
    while c < runs.len() {
        let mut seps: Vec<CardSep> = Vec::new();
        let mut e = c + 1;
        while e < runs.len() {
            match card_sep(&b[runs[e - 1].1..runs[e].0]) {
                Some(k) => seps.push(k),
                None => break,
            }
            e += 1;
        }
        let chain = &runs[c..e];
        let len = |k: usize| chain[k].1 - chain[k].0;
        let digits_of = |k: usize, n: usize| -> String {
            (k..k + n).map(|g| &s[chain[g].0..chain[g].1]).collect()
        };
        let candidate = |k: usize| -> Option<(usize, bool)> {
            if (13..=19).contains(&len(k))
                && !is_fraction(b, chain[k].0)
                && valid_card(&s[chain[k].0..chain[k].1])
            {
                return Some((1, false));
            }
            // Every grouped layout starts with a 4-digit group.
            if len(k) != 4 {
                return None;
            }
            for l in layouts.iter() {
                let n = l.len();
                if k + n > chain.len() || (0..n).any(|g| len(k + g) != l[g]) {
                    continue;
                }
                let styles = &seps[k..k + n - 1];
                let dashed = l.len() == 4 && l[3] != 4;
                if dashed && !styles.iter().all(|&x| x == CardSep::Dash) {
                    continue;
                }
                let d = digits_of(k, n);
                let prefix_ok = match l[..] {
                    [4, 6, 5] => d.starts_with("34") || d.starts_with("37"),
                    [4, 6, 4] => {
                        matches!(&d[..2], "30" | "36" | "38" | "39")
                    }
                    _ => true,
                };
                if !prefix_ok || !valid_card(&d) {
                    continue;
                }
                // A group before it (3+ digits) or after it (4+ digits: a
                // trailing 3-digit group is a CVV, "4111 … 1111 123") in the
                // same separator style continues a number table.
                let joined =
                    |g: usize, sep: CardSep, min: usize| len(g) >= min && styles.contains(&sep);
                // A printed IBAN ("DE87 2253 1911 2628 7215 50"): the group
                // before is the 2-digit check after a country code.
                // Exempt only when the whole printed run from the country code
                // is a valid IBAN (registry length, mod-97) covering this
                // span: "Card XX12 4532 0151 1283 0366" is still a card.
                let iban = k > 0 && len(k - 1) == 2 && {
                    let st = chain[k - 1].0;
                    st >= 2
                        && b[st - 2].is_ascii_uppercase()
                        && b[st - 1].is_ascii_uppercase()
                        && super::detectors::printed_iban_end(&s[st - 2..])
                            .is_some_and(|e| st - 2 + e >= chain[k + n - 1].1)
                };
                if iban {
                    continue;
                }
                if (k > 0 && joined(k - 1, seps[k - 1], 3))
                    || (k + n < chain.len() && joined(k + n, seps[k + n - 1], 4))
                {
                    continue;
                }
                let near = |g: usize, sep: CardSep| joined(g, sep, 0);
                let short = (k > 0 && near(k - 1, seps[k - 1]))
                    || (k + n < chain.len() && near(k + n, seps[k + n - 1]));
                return Some((n, short || dashed));
            }
            None
        };
        let mut k = 0;
        while k < chain.len() {
            match candidate(k) {
                Some((n, need)) => {
                    out.push((chain[k].0, chain[k + n - 1].1, need));
                    k += n;
                }
                None => k += 1,
            }
        }
        c = e;
    }
    out
}

/// Longest separator (in bytes) joining two digit groups in the normalized
/// views.
const MAX_SEP: usize = 6;

/// A copy of `text` where, between two digit groups, a separator made of at
/// most one of [-./] plus spaces (at most one line break, at most
/// [`MAX_SEP`] bytes) becomes '-' — or, when whitespace only, ' ' (dropped
/// entirely when `drop_ws` and at most 3 bytes long). A tab or a [`CELL`]
/// boundary is never bridged, so numbers from different table cells /
/// columns are never joined. With `dash_only`, only
/// a literal '-' becomes '-' ('.' and '/' become ' ', never dropped), so a
/// dash in the view always stands for a dash in the text. A point before the
/// decimals of a number stays: before 10 digits or more, and with
/// `dash_only` before 6 (which may be the first half of a resident number).
fn collapse_numbers(text: &str, drop_ws: bool, dash_only: bool) -> String {
    let b = text.as_bytes();
    let n = b.len();
    let mut out = String::with_capacity(n);
    let mut lit = 0;
    let mut i = 0;
    while i < n {
        if !b[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        out.push_str(&text[lit..i]);
        let mut j = i;
        loop {
            let ds = j;
            while j < n && b[j].is_ascii_digit() {
                j += 1;
            }
            out.push_str(&text[ds..j]);
            let (ss, mut k) = (j, j);
            let (mut punct, mut nl, mut dash) = (0, 0, false);
            while k < n && k - ss <= MAX_SEP {
                match b[k] {
                    b'-' => {
                        punct += 1;
                        dash = true;
                    }
                    b'.' | b'/' => punct += 1,
                    b'\n' => nl += 1,
                    b' ' | b'\r' => {}
                    _ => break,
                }
                k += 1;
            }
            if k == ss + 1 && b[ss] == b'.' {
                let run = b[k..].iter().take_while(|c| c.is_ascii_digit()).count();
                if run >= 10 || (dash_only && run == 6) {
                    out.push('.');
                    j = k;
                    continue;
                }
            }
            if k > ss
                && k - ss <= MAX_SEP
                && k < n
                && b[k].is_ascii_digit()
                && punct <= 1
                && nl <= 1
            {
                if punct == 1 && (dash || !dash_only) {
                    out.push('-');
                } else if punct == 1 || !(drop_ws && k - ss <= 3) {
                    out.push(' ');
                }
                j = k;
                continue;
            }
            break;
        }
        i = j;
        lit = j;
    }
    out.push_str(&text[lit..]);
    out
}
/// `raw` is the text `lower` was ASCII-lowercased from (same byte offsets).
pub(super) fn has_context(
    raw: &str,
    lower: &str,
    start: usize,
    end: usize,
    kws: &[String],
) -> bool {
    let lo = snap_down(lower, start.saturating_sub(CONTEXT_WINDOW));
    let hi = snap_up(lower, (end + CONTEXT_WINDOW).min(lower.len()));
    kws.iter()
        .any(|k| contains_keyword(&raw[lo..hi], &lower[lo..hi], k))
}

/// Keyword match in a context window (`lower` is `raw` ASCII-lowercased,
/// same offsets), case-insensitive. An ASCII keyword must start a word: the
/// previous raw char is not an ASCII letter, or a lowercase→uppercase
/// (camelCase) transition starts it ("debitCardNumber", "DebitCard",
/// "giftCardNo", "Mastercard" for "master"), so "discard", "scorecard",
/// "webmaster", "accredited", "advisable" do not match. A short one (≤ 3
/// bytes: pan, exp, cvv, cvc, jcb) must also end a word, the same way:
/// "cardPan", "panNo", "PAN:" match, "company", "japan", "panel", "PANEL"
/// do not. Lowercase-concatenated words ("debitcard") only match through a
/// keyword at their start. Non-ASCII (Hangul) keywords match as
/// substrings, since particles attach to them.
fn contains_keyword(raw: &str, lower: &str, k: &str) -> bool {
    if !k.is_ascii() {
        return lower.contains(k);
    }
    let r = raw.as_bytes();
    let alpha = |i: usize| r[i].is_ascii_alphabetic();
    // A word boundary between bytes i-1 and i.
    let boundary = |i: usize| {
        i == 0
            || i == r.len()
            || !alpha(i - 1)
            || !alpha(i)
            || (r[i - 1].is_ascii_lowercase() && r[i].is_ascii_uppercase())
    };
    let short = k.len() <= 3;
    lower
        .match_indices(k)
        .any(|(a, _)| boundary(a) && (!short || boundary(a + k.len())))
}

/// Whether one of `kws` occurs within `chars` characters of [start,end).
/// Which raw-text token boundary a compact keyword match must respect.
#[derive(Clone, Copy)]
enum Edge {
    /// No boundary requirement (prefix keywords).
    Any,
    /// The match must end a token (next raw char is not a letter): negative
    /// labels such as "법인명" must not match "법인 명단".
    End,
    /// The match must start a token (previous raw char is not a letter):
    /// "resident no" must not match inside "President No.".
    Start,
}

/// Like [`has_context_chars`] but ignores whitespace and punctuation, so
/// "법인 등록번호", "법인(등록)번호" and "Corp. Reg." match the compact keywords
/// "법인등록", "corpreg"; `edge` keeps matches on raw token boundaries.
fn has_compact_context(
    lower: &str,
    start: usize,
    end: usize,
    kws: &[String],
    chars: usize,
    edge: Edge,
) -> bool {
    let lo = lower[..start]
        .char_indices()
        .rev()
        .take(chars)
        .last()
        .map(|(i, _)| i)
        .unwrap_or(start);
    let hi = lower[end..]
        .char_indices()
        .nth(chars)
        .map(|(i, _)| end + i)
        .unwrap_or(lower.len());
    let raw: Vec<char> = lower[lo..hi].chars().collect();
    // Compact text plus, per compact char, its index in `raw`.
    let mut compact: Vec<char> = Vec::with_capacity(raw.len());
    let mut at: Vec<usize> = Vec::with_capacity(raw.len());
    for (ri, &c) in raw.iter().enumerate() {
        if c.is_alphanumeric() {
            compact.push(c);
            at.push(ri);
        }
    }
    kws.iter().any(|k| {
        let k: Vec<char> = k.chars().collect();
        if k.is_empty() || k.len() > compact.len() {
            return false;
        }
        (0..=compact.len() - k.len()).any(|ci| {
            if compact[ci..ci + k.len()] != k[..] {
                return false;
            }
            match edge {
                Edge::Any => true,
                Edge::End => !raw
                    .get(at[ci + k.len() - 1] + 1)
                    .map(|c| c.is_alphabetic())
                    .unwrap_or(false),
                Edge::Start => at[ci] == 0 || !raw[at[ci] - 1].is_alphabetic(),
            }
        })
    })
}

fn has_context_chars(
    raw: &str,
    lower: &str,
    start: usize,
    end: usize,
    kws: &[String],
    chars: usize,
) -> bool {
    let lo = lower[..start]
        .char_indices()
        .rev()
        .take(chars)
        .last()
        .map(|(i, _)| i)
        .unwrap_or(start);
    let hi = lower[end..]
        .char_indices()
        .nth(chars)
        .map(|(i, _)| end + i)
        .unwrap_or(lower.len());
    kws.iter()
        .any(|k| contains_keyword(&raw[lo..hi], &lower[lo..hi], k))
}

/// Compiles a candidate rule pattern and returns up to `max` masked matches.
pub fn test_rule(pattern: &str, text: &str, max: usize) -> Result<Vec<String>, String> {
    let re = super::pattern::compile(pattern)?;
    if re.captures_len() > 2 {
        return Err("at most one capture group allowed".into());
    }
    let max = if max == 0 { 50 } else { max };
    let mask = mask_middle(2, 2);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for caps in re.captures_iter(text) {
        let v = match caps.get(1) {
            Some(g) if !g.as_str().is_empty() => g.as_str(),
            _ => caps.get(0).unwrap().as_str(),
        };
        let mv = mask(v);
        if seen.contains(&mv) {
            continue;
        }
        seen.insert(mv.clone());
        out.push(mv);
        if out.len() >= max {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanner() -> Scanner {
        Scanner::new(Options {
            combine_pii: true,
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn detects_rrn_with_context() {
        let s = scanner();
        let f = s.scan_text("본문", "제 주민등록번호는 900101-1234567 입니다.");
        assert!(f.iter().any(|x| x.detector == "kr_rrn" && x.count == 1));
        assert!(f.iter().find(|x| x.detector == "kr_rrn").unwrap().samples[0].contains("900101-1"));
    }

    #[test]
    fn detects_credit_card_with_context() {
        let s = scanner();
        let f = s.scan_text("본문", "card: 4111 1111 1111 1111");
        assert!(f.iter().any(|x| x.detector == "credit_card"));
    }

    #[test]
    fn printed_ibans_are_ibans_not_cards() {
        let s = scanner();
        let ids = |t: &str| -> Vec<String> {
            s.scan_text("본문", &normalize_text(t, false))
                .into_iter()
                .map(|x| x.detector)
                .collect()
        };
        for t in [
            "IBAN: DE87 2253 1911 2628 7215 50",
            "Card IBAN AT23 3427 3174 8622 9229",
            "Card IBAN AT23 3427 3174 8622 9229 EUR",
            "IBAN DE89370400440532013000",
        ] {
            let got = ids(t);
            assert!(got.iter().any(|d| d == "iban"), "{t:?}: {got:?}");
            assert!(!got.iter().any(|d| d == "credit_card"), "{t:?}: {got:?}");
        }
        // A fake country code or a bad checksum is no exemption.
        for t in [
            "Card XX12 4532 0151 1283 0366",
            "Card DE12 4532 0151 1283 0366",
        ] {
            let got = ids(t);
            assert!(got.iter().any(|d| d == "credit_card"), "{t:?}: {got:?}");
            assert!(!got.iter().any(|d| d == "iban"), "{t:?}: {got:?}");
        }
    }

    #[test]
    fn card_keywords_match_on_word_starts() {
        let s = scanner();
        let card = |t: &str| {
            s.scan_text("본문", &normalize_text(t, false))
                .iter()
                .any(|x| x.detector == "credit_card")
        };
        for (t, want) in [
            ("Shipment ref 4532015112830366 for ACME Company Ltd.", false),
            ("Order 4532015112830366 shipped to Japan", false),
            ("Panel id 4532015112830366", false),
            ("PAN: 4532015112830366", true),
            ("Mastercard 4532015112830366", true),
            ("cards on file: 4532015112830366", true),
            ("Expiry 12/27 4532015112830366", true),
            ("credit 4532015112830366", true),
            ("카드번호4532015112830366", true),
            // camelCase / concatenated keywords (substring for > 3 bytes,
            // a lowercase→uppercase transition is a word boundary).
            ("DebitCard: 4532015112830366", true),
            ("GiftCard 4532015112830366", true),
            (r#"{"debitCardNumber":"4532015112830366"}"#, true),
            (r#"{"giftCardNo":"4532015112830366"}"#, true),
            (r#"{"cardPan":"4532015112830366"}"#, true),
            (r#"{"userPanValue":"4532015112830366"}"#, true),
            (r#"{"CVV":"123","n":"4532015112830366"}"#, true),
            ("ACME COMPANY 4532015112830366", false),
            ("JAPAN 4532015112830366", false),
            ("PANEL 4532015112830366", false),
            ("Japanese company panel 4532015112830366", false),
        ] {
            assert_eq!(card(t), want, "{t:?}");
        }
    }

    /// Long ASCII keywords must start a word too: no context from
    /// "discard", "scorecard", "webmaster", "postmaster", "accredited",
    /// "advisable"; camelCase and word starts still match.
    #[test]
    fn long_keywords_must_start_a_word() {
        let s = scanner();
        let card = |t: &str| {
            s.scan_text("본문", &normalize_text(t, false))
                .iter()
                .any(|x| x.detector == "credit_card")
        };
        for (t, want) in [
            ("discard 4532015112830366", false),
            ("scorecard 4532015112830366", false),
            ("webmaster 4532015112830366", false),
            ("postmaster 4532015112830366", false),
            ("accredited 4532015112830366", false),
            ("advisable 4532015112830366", false),
            ("SCORECARD 4532015112830366", false),
            (r#"{"debitCardNumber":"4532015112830366"}"#, true),
            ("DebitCard 4532015112830366", true),
            (r#"{"giftCardNo":"4532015112830366"}"#, true),
            (r#"{"cardPan":"4532015112830366"}"#, true),
            (r#"{"panNo":"4532015112830366"}"#, true),
            ("PAN: 4532015112830366", true),
            ("Mastercard 4532015112830366", true),
            ("cards 4532015112830366", true),
            ("expiry 4532015112830366", true),
            ("visa-card 4532015112830366", true),
            ("(credit) 4532015112830366", true),
        ] {
            assert_eq!(card(t), want, "{t:?}");
        }
        let kw = |t: &str, k: &str| contains_keyword(t, &t.to_ascii_lowercase(), k);
        assert!(!kw("discard", "card") && !kw("webmaster", "master"));
        assert!(kw("debitcard", "debit") && !kw("debitcard", "card"));
        assert!(kw("x DebitCard", "card") && kw("Mastercard", "master"));
        assert!(kw("panNo", "pan") && !kw("panel", "pan") && !kw("Japan", "pan"));
        assert!(kw("신용카드", "카드"));
    }

    #[test]
    fn card_numbers_in_free_text_and_number_runs() {
        let s = scanner();
        let card = |t: &str| {
            s.scan_text("본문", &normalize_text(t, false))
                .iter()
                .any(|x| x.detector == "credit_card")
        };
        // One of ten rows of numbers would hold a card.
        let mut n = 7u64;
        let table: String = (0..40_000)
            .map(|i| {
                n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(11);
                format!(
                    "{}{}",
                    (n >> 33) % 10_000,
                    if i % 12 == 11 { "\n" } else { " " }
                )
            })
            .collect();
        assert!(!card(&table));
        for t in [
            "카드번호 4111-1111-1111-1111",
            "카드번호 4111 1111 1111 1111",
            "카드번호 4111 1111 1111 1111 12/27 123",
            "카드번호 4111 1111 1111 1111 123", // trailing CVV
            "카드 4111.1111.1111.1111.123",
            "카드번호: 4111 1111 1111 1111 12/27",
            "card 4111 1111 1111 1111 exp 12/27",
            "Card number 4111 1111 1111 1111 3 payments",
            "카드 결제 1 4111 1111 1111 1111",
            "카드번호 4111.1111.1111.1111",
            "카드번호 4111  1111 1111 1111",
            "카드번호 4111 - 1111 - 1111 - 1111",
            "카드번호 4111-1111 1111-1111",
            "카드번호 3056 930902 5904",
            "카드번호 6212 3456 7890 1234 015", // Luhn-valid 19-digit
            "카드번호 4111111111111111 12/27 123",
            "카드 4111111111111111 1227",
            "카드번호 4111-1111-1111-1111 12/27 123",
            "card: 5555 5555 5555 4444 CVV 123",
            "card\t4111\t1111\t1111\t1111",
            "결제 카드\t4111 1111 1111 1111\t승인",
            "amex 3782 822463 10005",
            "visa 4222222222222",
            "카드번호 4111\u{1F}1111\u{1F}1111\u{1F}1111",
        ] {
            assert!(card(t), "missed: {t:?}");
        }
        for t in [
            // Printed IBANs (country code + check digits before the groups).
            "IBAN: DE87 2253 1911 2628 7215 50",
            "IBAN AT23 3427 3174 8622 9229",
            "IBAN AT23 3427 3174 8622 9229 EUR",
            "카드 결제 계좌 IBAN: DE87 2253 1911 2628 7215 50",
            // Part of a longer run of groups: a number table / serial.
            "4111 1111 1111 1111 1234 5678",
            "카드 0000 4111 1111 1111 1111",
            "카드 4111-1111-1111-1111-1111",
            // Looser forms, and those beside other numbers, need a card keyword.
            "1 4111 1111 1111 1111",
            "4111 1111 1111 1111 3",
            "id 4111\t1111\t1111\t1111",
            "id 4111.1111.1111.1111",
            "4111111111111111",
            // Luhn / prefix.
            "card 4111 1111 1111 1112",
            "card 1234 567890 1234",
            "card 4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1",
        ] {
            assert!(!card(t), "false positive: {t:?}");
        }
        // Cell boundaries are hard breaks: groups in four cells are not a
        // card even next to a keyword (extracted text keeps the marker).
        let cells = "카드번호\u{1F}4111\u{1F}1111\u{1F}1111\u{1F}1111\n";
        let f = s.scan_text("x", &normalize_cells(cells));
        assert!(!f.iter().any(|x| x.detector == "credit_card"), "{f:?}");
        // ... and so are RRNs split across two cells (documented).
        let f = s.scan_text(
            "x",
            &normalize_cells("주민등록번호\u{1F}900101\u{1F}1234567\n"),
        );
        assert!(!f.iter().any(|x| x.detector == "kr_rrn"), "{f:?}");
        // A whole RRN / card / mobile in a cell next to others is found.
        let f = s.scan_text(
            "x",
            &normalize_cells(
                "주민등록번호\u{1F}900101-1234567\u{1F}4111 1111 1111 1111\u{1F}010-1234-5678\n",
            ),
        );
        assert!(f.iter().any(|x| x.detector == "kr_rrn"), "{f:?}");
        assert!(f.iter().any(|x| x.detector == "credit_card"), "{f:?}");
        // Secrets never run into the next cell.
        let f = s.scan_text(
            "x",
            &normalize_cells("password: hunter2hunter2\u{1F}다음칸값\n"),
        );
        for x in &f {
            assert!(x.samples.iter().all(|m| !m.contains('\u{1F}')), "{f:?}");
        }
    }

    #[test]
    fn bulk_mobile_threshold() {
        let s = scanner();
        // 4 numbers: below the MinCount of 5 -> no finding.
        let few = "010-1111-2222, 010-3333-4444, 010-5555-6666, 010-7777-8888";
        assert!(!s
            .scan_text("x", few)
            .iter()
            .any(|x| x.detector == "kr_mobile"));
        let many = format!("{few}, 010-9999-0000");
        assert!(s
            .scan_text("x", &many)
            .iter()
            .any(|x| x.detector == "kr_mobile"));
    }

    #[test]
    fn debug_output_has_no_raw_values() {
        let rep = scanner().scan_text_report("x", "주민등록번호 900101-1234567");
        let out = format!("{rep:?}");
        assert!(out.contains("kr_rrn") && out.contains("900101-1******"));
        assert!(!out.contains("1234567"), "{out}");
    }

    #[test]
    fn secret_detectors() {
        let s = scanner();
        let f = s.scan_text("코드", "AWS_KEY AKIAIOSFODNN7EXAMPLE end");
        assert!(f.iter().any(|x| x.detector == "aws_access_key"));
    }

    #[test]
    fn escalation_combines_pii() {
        let s = scanner();
        let text = "명단: 홍길동 900101-1234567 card 4111 1111 1111 1111";
        let rep = s.scan_text_report("첨부 a.xlsx", text);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.detector == "pii_combination" && f.sev() == Severity::High));
        assert_eq!(rep.max_severity(), Severity::High);
    }

    #[test]
    fn summary_format() {
        let s = scanner();
        let rep = s.scan_text_report("본문", "주민번호 900101-1234567");
        assert!(rep.summary().contains("건"));
    }

    #[test]
    fn test_rule_masks_and_dedupes() {
        let out = test_rule(
            r"(\d{3}-\d{2}-\d{4})",
            "111-22-3333 and 111-22-3333 and 999-88-7777",
            50,
        )
        .unwrap();
        assert_eq!(out.len(), 2);
        assert!(out[0].contains('*'));
        assert!(test_rule(r"(\d)(\d)", "12", 50).is_err()); // >1 capture group
    }

    #[test]
    fn scan_message_subject_body_attachment() {
        let s = scanner();
        let raw = b"From: a@ext.org\r\nSubject: card 4111 1111 1111 1111\r\n\
MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
--B\r\nContent-Type: text/plain\r\n\r\n\
\xEC\xA3\xBC\xEB\xAF\xBC 900101-1234567\r\n\
--B\r\nContent-Type: text/csv; name=\"list.csv\"\r\n\
Content-Disposition: attachment; filename=\"list.csv\"\r\n\r\n\
name,ssn\r\nkim,900101-1234567\r\n--B--\r\n";
        let rep = s.scan_message(raw);
        assert!(rep.findings.iter().any(|f| f.detector == "kr_rrn"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.location == "제목" && f.detector == "credit_card"));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.location.starts_with("첨부 list.csv")));
    }

    #[test]
    fn disabled_and_min_counts() {
        let mut mc = HashMap::new();
        mc.insert("kr_mobile".to_string(), 1usize);
        let s = Scanner::new(Options {
            disabled: vec!["kr_rrn".into()],
            min_counts: mc,
            ..Default::default()
        })
        .unwrap();
        // kr_rrn disabled -> not detected even with a valid RRN.
        assert!(!s
            .scan_text("x", "900101-1234567")
            .iter()
            .any(|f| f.detector == "kr_rrn"));
        // kr_mobile min_count lowered to 1 -> a single number is detected.
        assert!(s
            .scan_text("x", "010-1234-5678")
            .iter()
            .any(|f| f.detector == "kr_mobile"));
    }

    fn has_rrn(rep: &Report) -> bool {
        rep.findings.iter().any(|f| f.detector == "kr_rrn")
    }

    #[test]
    fn nameless_non_text_leaves_are_scanned_or_reported() {
        let s = scanner();
        for ct in [
            "application/octet-stream",
            "message/rfc822",
            "application/json",
            "application/xml",
        ] {
            let raw = format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {ct}\r\n\r\nSubject: x\r\n\r\nRRN 900101-1234567\r\n--B--\r\n");
            assert!(has_rrn(&s.scan_message(raw.as_bytes())), "{ct}");
        }
        // Binary nameless leaves are reported, never silently skipped.
        let raw = b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream\r\n\r\n\xff\xff\x00\x01\xff\xff\x02\x03\r\n--B--\r\n";
        assert_eq!(s.scan_message(raw).uninspectable.len(), 1);
        // Opaque ciphertext is reported as encrypted.
        let raw = b"From: a@x\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\r\nContent-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIA=\r\n";
        assert!(s.scan_message(raw).has_encrypted());
    }

    #[test]
    fn pgp_and_smime_ciphertext_is_encrypted_not_text_or_uninspectable() {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let s = scanner();
        let pkts = [0xc1u8, 0x03, 0x03, 0x00, 0x00, 0xd2, 0x02, 0x01, 0x00];
        let armor = format!(
            "-----BEGIN PGP MESSAGE-----\r\n\r\n{}\r\n-----END PGP MESSAGE-----\r\n",
            b64(&pkts)
        );
        // PGP/MIME whose data part does not pass the strict structure check
        // (no ESK packet): reported as not inspected, as with Go.
        let fake = format!(
            "-----BEGIN PGP MESSAGE-----\r\n\r\n{}\r\n-----END PGP MESSAGE-----\r\n",
            b64(&[0xcb, 0x01, 0x62])
        );
        for (data, encrypted) in [(&armor, true), (&fake, false)] {
            let raw = format!("From: a@x\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n{data}--E--\r\n");
            let rep = s.scan_message(raw.as_bytes());
            assert_eq!(rep.has_encrypted(), encrypted, "{rep:?}");
            assert_eq!(rep.uninspectable.is_empty(), encrypted, "{rep:?}");
        }
        // Inline PGP in a text body; the surrounding text is still scanned.
        let raw =
            format!("From: a@x\r\nContent-Type: text/plain\r\n\r\nRRN 900101-1234567\r\n{armor}");
        let rep = s.scan_message(raw.as_bytes());
        assert!(rep.has_encrypted() && has_rrn(&rep), "{rep:?}");
        // A body that only names the marker holds no message, a source file
        // that does (attached or in an archive) not even a notice.
        let raw = format!("From: a@x\r\nContent-Type: text/plain\r\n\r\n{PGP_ARMOR} is how\r\n");
        let rep = s.scan_message(raw.as_bytes());
        assert!(
            !rep.has_encrypted() && rep.uninspectable.len() == 1,
            "{rep:?}"
        );
        let source = format!("const BEGIN: &str = \"{PGP_ARMOR}\";\n/*\n{armor}*/\n");
        let z = super::super::extract::tests::build_zip(&[("a.rs", source.as_bytes())]);
        for (name, data) in [("a.rs", source.as_bytes()), ("a.zip", &z)] {
            let rep = s.scan_message(&super::super::fixtures::mail(name, data));
            assert!(
                !rep.has_encrypted() && rep.uninspectable.is_empty(),
                "{rep:?}"
            );
        }
        let z = super::super::extract::tests::build_zip(&[("a.asc", armor.as_bytes())]);
        assert!(s
            .scan_message(&super::super::fixtures::mail("a.zip", &z))
            .has_encrypted());
        // Binary .gpg and armored .pgp attachments.
        for (name, data) in [
            ("a.gpg", pkts.to_vec()),
            ("b.pgp", armor.clone().into_bytes()),
        ] {
            let raw = format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream; name={name}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--\r\n", b64(&data));
            let rep = s.scan_message(raw.as_bytes());
            assert!(rep.has_encrypted(), "{name}: {rep:?}");
            assert!(rep.uninspectable.is_empty(), "{name}: {rep:?}");
        }
        // S/MIME enveloped / authEnveloped data under any name (.p7m) is
        // encrypted, not uninspectable.
        let env = [
            0x30u8, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03, 0xa0,
            0x80,
        ];
        let auth = [
            0x30u8, 0x80, 0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01,
            0x17, 0xa0,
        ];
        for (ct, name, data) in [
            (
                "application/pkcs7-mime; smime-type=enveloped-data",
                "report.p7m",
                &env[..],
            ),
            (
                "application/pkcs7-mime; smime-type=authEnveloped-data",
                "smime.p7m",
                &auth[..],
            ),
            ("application/octet-stream", "x.p7m", &env[..]),
        ] {
            let raw = format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {ct}; name={name}\r\nContent-Disposition: attachment; filename={name}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--\r\n", b64(data));
            let rep = s.scan_message(raw.as_bytes());
            assert!(rep.has_encrypted(), "{name}: {rep:?}");
            assert!(rep.uninspectable.is_empty(), "{name}: {rep:?}");
        }
        // Inside a ZIP too.
        let z =
            super::super::extract::tests::build_zip(&[("doc.p7m", &env[..]), ("k.gpg", &pkts[..])]);
        let x = super::super::extract::extract("a.zip", &z, &Default::default());
        assert_eq!(x.encrypted.len(), 2, "{x:?}");
        assert!(x.problems.is_empty(), "{x:?}");
    }

    /// A forwarded message saved as a file (fwd.eml) and attached under
    /// another declared type is read as a message too, so its base64 inner
    /// parts are decoded; the same inside a ZIP.
    #[test]
    fn eml_attachment_declared_as_other_type_is_unpacked() {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let s = scanner();
        let inner = format!(
            "From: a@x\r\nSubject: fw\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--I--\r\n",
            b64("주민번호 900101-1234567".as_bytes())
        );
        // The inner text never appears in the raw bytes.
        assert!(!inner.contains("900101"));
        let outer = |ct: &str, name: &str, cte: &str, body: &str| {
            format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {ct}{name}\r\nContent-Transfer-Encoding: {cte}\r\n\r\n{body}\r\n--B--\r\n")
        };
        for raw in [
            outer(
                "application/octet-stream",
                "; name=fwd.eml",
                "base64",
                &b64(inner.as_bytes()),
            ),
            outer("text/plain", "; name=fwd.eml", "8bit", &inner),
            outer("text/plain", "; name=\"FWD.EML\"", "7bit", &inner),
            // Sniffed: no .eml name, but an RFC 5322 header block.
            outer(
                "application/octet-stream",
                "; name=forward.dat",
                "base64",
                &b64(inner.as_bytes()),
            ),
            outer(
                "application/octet-stream",
                "",
                "base64",
                &b64(inner.as_bytes()),
            ),
        ] {
            let rep = s.scan_message(raw.as_bytes());
            assert!(has_rrn(&rep), "{raw}\n{rep:?}");
        }
        // The raw reading stays: text that only looks like headers is still
        // scanned as written.
        let fake =
            "Subject: x\r\nContent-Transfer-Encoding: base64\r\n\r\n주민번호 900101-1234567\r\n";
        let rep = s.scan_message(outer("text/plain", "; name=data.txt", "8bit", fake).as_bytes());
        assert!(has_rrn(&rep), "{rep:?}");

        // Inside a ZIP (and a ZIP inside the .eml inside the ZIP).
        let z = super::super::extract::tests::build_zip(&[("mail/fwd.eml", inner.as_bytes())]);
        let raw = outer("application/zip", "; name=a.zip", "base64", &b64(&z));
        let rep = s.scan_message(raw.as_bytes());
        assert!(has_rrn(&rep), "{rep:?}");
        let x = super::super::extract::extract("a.zip", &z, &Default::default());
        assert!(
            x.texts.iter().any(|(_, t)| t.contains("900101-1234567")),
            "{x:?}"
        );
        let csv = super::super::extract::tests::build_zip(&[(
            "r.csv",
            "주민번호,900101-1234567\n".as_bytes(),
        )]);
        let with_zip = format!(
            "From: a@x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\nContent-Type: application/zip; name=r.zip\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--I--\r\n",
            b64(&csv)
        );
        let z = super::super::extract::tests::build_zip(&[("fwd.eml", with_zip.as_bytes())]);
        let x = super::super::extract::extract("a.zip", &z, &Default::default());
        assert!(
            x.texts.iter().any(|(_, t)| t.contains("900101-1234567")),
            "{x:?}"
        );
    }

    #[test]
    fn message_sniffing() {
        use crate::mimeproc::looks_like_message as m;
        assert!(m("", b"From: a@x\r\nSubject: s\r\n\r\nbody"));
        assert!(m("x.bin", b"Received: from x\n\tby y\nX-A: 1\n\nbody"));
        assert!(m("fwd.eml", b"X-Custom: 1\r\n\r\nbody"));
        assert!(!m("x.txt", b"X-Custom: 1\r\n\r\nbody"), "no message field");
        assert!(!m("", b"From: a@x\r\nSubject: s\r\n"), "no end of header");
        assert!(!m("", b"hello world\r\nFrom: a\r\n\r\n"));
        assert!(!m("", b"From a@x Mon Jan 1\r\nSubject: s\r\n\r\n"));
        assert!(!m("", b" folded: x\r\n\r\n"));
        assert!(!m("fwd.eml", b"\r\nbody"));
    }

    #[test]
    fn duplicate_parameters_are_read_under_each_value() {
        use base64::Engine;
        let s = scanner();
        let enc = base64::engine::general_purpose::STANDARD.encode("주민번호 900101-1234567");
        // Duplicate boundary: the body is split under the first and under
        // the last value, so the base64 child is decoded either way.
        for used in ["A", "Z"] {
            let raw = format!("From: a@x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"A\"; boundary=\"Z\"\r\n\r\n--{used}\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n{enc}\r\n--{used}--\r\n");
            let rep = s.scan_message(raw.as_bytes());
            assert!(has_rrn(&rep), "{used}: {rep:?}");
            assert!(rep.incomplete.is_empty(), "{used}: {rep:?}");
        }
        // Duplicate charset: decoded under each.
        let (euc, _, _) = encoding_rs::EUC_KR.encode("주민번호 900101-1234567");
        let qp: String = euc.iter().map(|b| format!("={b:02X}")).collect();
        let raw = format!("From: a@x\r\nContent-Type: text/plain; charset=us-ascii; charset=euc-kr\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n{qp}\r\n");
        let rep = s.scan_message(raw.as_bytes());
        assert!(has_rrn(&rep), "{rep:?}");
        // Duplicate filename: an attachment under each name.
        let z = super::super::extract::tests::build_zip(&[(
            "a.txt",
            "주민번호 900101-1234567".as_bytes(),
        )]);
        let zb = base64::engine::general_purpose::STANDARD.encode(&z);
        let raw = format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.txt; filename=a.zip\r\nContent-Transfer-Encoding: base64\r\n\r\n{zb}\r\n--B--\r\n");
        let rep = s.scan_message(raw.as_bytes());
        assert!(has_rrn(&rep), "{rep:?}");
        // Instances differing only in an ignored parameter cost one reading
        // and are fully covered.
        let mut raw = String::from("From: a@x\r\n");
        for i in 0..900 {
            raw.push_str(&format!("Content-Type: text/plain; x={i}\r\n"));
        }
        raw.push_str(&format!(
            "Content-Transfer-Encoding: base64\r\n\r\n{enc}\r\n"
        ));
        let rep = s.scan_message(raw.as_bytes());
        assert!(has_rrn(&rep) && rep.incomplete.is_empty(), "{rep:?}");
        // Too many parameters to de-duplicate: read as text, incomplete.
        let params: String = (0..70).map(|i| format!("; p{i}=1")).collect();
        let raw = format!("From: a@x\r\nContent-Type: text/plain{params}; p0=2\r\nContent-Transfer-Encoding: base64\r\n\r\n{enc}\r\n");
        let rep = s.scan_message(raw.as_bytes());
        assert!(!rep.incomplete.is_empty(), "{rep:?}");
    }

    #[test]
    fn mime_parser_limits_are_incomplete() {
        let s = scanner();
        let raw = crate::mimetree::tests::deep_message(200);
        let rep = s.scan_message(&raw);
        assert!(!rep.incomplete.is_empty(), "{rep:?}");
    }

    #[test]
    fn conflicting_content_headers_are_scanned_under_every_reading() {
        use base64::Engine;
        let s = scanner();
        let enc = base64::engine::general_purpose::STANDARD.encode("주민번호 900101-1234567");
        for (a, b) in [("7bit", "base64"), ("base64", "7bit")] {
            let raw = format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: {a}\r\nContent-Transfer-Encoding: {b}\r\n\r\n{enc}\r\n--B--\r\n");
            let rep = s.scan_message(raw.as_bytes());
            assert!(has_rrn(&rep), "{a}/{b}: {rep:?}");
            assert!(!rep.uninspectable.is_empty(), "still uninspectable");
        }
        // Conflicting Content-Type (text vs image) and a duplicate parameter.
        let raw = format!("From: a@x\r\nContent-Type: image/png\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n{enc}\r\n");
        assert!(has_rrn(&s.scan_message(raw.as_bytes())));
        let raw = format!("From: a@x\r\nContent-Type: text/plain; charset=utf-8; charset=ascii\r\nContent-Transfer-Encoding: base64\r\n\r\n{enc}\r\n");
        let rep = s.scan_message(raw.as_bytes());
        assert!(has_rrn(&rep) && !rep.uninspectable.is_empty(), "{rep:?}");
        // Ambiguous multipart: its children are read under each boundary.
        let raw = format!("From: a@x\r\nContent-Type: multipart/mixed; boundary=X\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n{enc}\r\n--B--\r\n");
        assert!(has_rrn(&s.scan_message(raw.as_bytes())));
    }

    #[test]
    fn detached_signatures_and_pgp_control_parts_are_not_uninspectable() {
        let s = scanner();
        let smime = b"From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhello\r\n--S\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Disposition: attachment; filename=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\nMIHBBgkqhkiG9w0BBwKggbMwgbACAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBMYGOMIGLAgEBMCQwDDEKMAgGA1UEAwwBdAIUJXRRYmZ2l3XvN6JGk3pN9D95iWQwCwYJYIZIAWUDBAIBMAoGCCqGSM49BAMCBEcwRQIgGruv8SYCzmbjoD+S2hyaJXV8kHYkc6vVHs/WBa/MlIMCIQC0b8S7wvO/C9CdizOekAGsO333Aw8JV3+xGAxHypQBQA==\r\n--S--\r\n";
        let rep = s.scan_message(smime);
        assert!(
            rep.uninspectable.is_empty() && !rep.has_encrypted(),
            "{rep:?}"
        );
        let pgp = b"From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhello\r\n--S\r\nContent-Type: application/pgp-signature; name=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n";
        let rep = s.scan_message(pgp);
        assert!(rep.uninspectable.is_empty(), "{rep:?}");
        // (With NULs: other bytes are read as text.)
        // A binary "signature" that is not signedData, or in the wrong
        // place, is still reported.
        let fake = String::from_utf8_lossy(smime)
            .replace("MIHBBgkqhkiG9w0BBwKggbMwgbACAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBMYGOMIGLAgEBMCQwDDEKMAgGA1UEAwwBdAIUJXRRYmZ2l3XvN6JGk3pN9D95iWQwCwYJYIZIAWUDBAIBMAoGCCqGSM49BAMCBEcwRQIgGruv8SYCzmbjoD+S2hyaJXV8kHYkc6vVHs/WBa/MlIMCIQC0b8S7wvO/C9CdizOekAGsO333Aw8JV3+xGAxHypQBQA==", "gIGCg4SFhoeIiYqLAAEC");
        assert!(!s.scan_message(fake.as_bytes()).uninspectable.is_empty());
        // PGP/MIME control part: only the ciphertext counts.
        let raw = b"From: a@x\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nwQMDAADSAgEA\r\n-----END PGP MESSAGE-----\r\n--E--\r\n";
        let rep = s.scan_message(raw);
        assert!(rep.uninspectable.is_empty(), "{rep:?}");
        assert!(rep.has_encrypted());
    }

    #[test]
    fn detached_signatures_are_text_scanned_not_exempt() {
        let s = scanner();
        // Data hidden in an armored "signature" is still scanned.
        let pgp = "From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhello\r\n--S\r\nContent-Type: application/pgp-signature; name=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n이름,주민번호\r\n김,900101-1234567\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n";
        let rep = s.scan_message(pgp.as_bytes());
        assert!(has_rrn(&rep), "{rep:?}");
        assert!(rep.uninspectable.is_empty(), "{rep:?}");
        // ... also when base64-armored inside the signature.
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode("주민번호 900101-1234567");
        let pgp = format!("From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhello\r\n--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\n{b64}\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n");
        assert!(has_rrn(&s.scan_message(pgp.as_bytes())));
        // S/MIME signedData carrying the content (eContent): not a detached
        // signature, so it is inspected: a finding or uninspectable.
        let smime = |sig: &str| {
            format!("From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhello\r\n--S\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Disposition: attachment; filename=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n{sig}\r\n--S--\r\n")
        };
        let rep = s.scan_message(smime("MIHhBgkqhkiG9w0BBwKggdMwgdACAQExDTALBglghkgBZQMEAgEwLAYJKoZIhvcNAQcBoB8EHeyjvOuvvOuyiO2YuCA5MDAxMDEtMTIzNDU2Nw0KMYGNMIGKAgEBMCQwDDEKMAgGA1UEAwwBdAIUJXRRYmZ2l3XvN6JGk3pN9D95iWQwCwYJYIZIAWUDBAIBMAoGCCqGSM49BAMCBEYwRAIgZdFSm6r1Q6N+0q041cDrt/FiQAkzFKyuzYTHeIpjKDwCIEiblZx3RSt6YowJRRgEkfFDCZJQt71zIkAafu6+hBoA").as_bytes());
        assert!(has_rrn(&rep) || !rep.uninspectable.is_empty(), "{rep:?}");
        // A genuine detached signature: no findings, not uninspectable.
        let rep = s.scan_message(smime("MIHBBgkqhkiG9w0BBwKggbMwgbACAQExDTALBglghkgBZQMEAgEwCwYJKoZIhvcNAQcBMYGOMIGLAgEBMCQwDDEKMAgGA1UEAwwBdAIUJXRRYmZ2l3XvN6JGk3pN9D95iWQwCwYJYIZIAWUDBAIBMAoGCCqGSM49BAMCBEcwRQIgGruv8SYCzmbjoD+S2hyaJXV8kHYkc6vVHs/WBa/MlIMCIQC0b8S7wvO/C9CdizOekAGsO333Aw8JV3+xGAxHypQBQA==").as_bytes());
        assert!(
            rep.findings.is_empty() && rep.uninspectable.is_empty(),
            "{rep:?}"
        );
    }

    #[test]
    fn data_hidden_in_cms_signature_fields_is_found() {
        use base64::Engine;
        fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
            let mut v = vec![tag];
            if c.len() < 0x80 {
                v.push(c.len() as u8);
            } else {
                v.extend_from_slice(&[0x82, (c.len() >> 8) as u8, c.len() as u8]);
            }
            v.extend_from_slice(c);
            v
        }
        let oid_signed = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
        ];
        let oid_data = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
        ];
        let digest = tlv(
            0x30,
            &[
                0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
            ],
        );
        // A "certificate" whose OCTET STRING carries an RRN list.
        let cert = tlv(0x30, &tlv(0x04, "주민번호 900101-1234567".as_bytes()));
        let sd = [
            vec![0x02, 0x01, 0x01],
            tlv(0x31, &digest),
            tlv(0x30, &oid_data),
            tlv(0xa0, &cert),
            tlv(0x31, &tlv(0x30, &[0x02, 0x01, 0x01])),
        ]
        .concat();
        let ci = tlv(
            0x30,
            &[&oid_signed[..], &tlv(0xa0, &tlv(0x30, &sd))].concat(),
        );
        let sig = base64::engine::general_purpose::STANDARD.encode(&ci);
        let raw = format!("From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhello\r\n--S\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\nContent-Transfer-Encoding: base64\r\n\r\n{sig}\r\n--S--\r\n");
        let rep = scanner().scan_message(raw.as_bytes());
        assert!(has_rrn(&rep), "{rep:?}");
        assert!(rep.uninspectable.is_empty(), "kept as a signature: {rep:?}");
        // PGP: a notation subpacket followed by a subpacket whose length
        // octet is the digit '1' (49 bytes).
        let note = "주민번호 900101-1234567".as_bytes();
        let mut hashed = vec![(note.len() + 1) as u8, 20];
        hashed.extend_from_slice(note);
        hashed.push(b'1');
        hashed.push(2);
        hashed.extend_from_slice(&[0x55; 48]);
        let mut body = vec![4, 0, 1, 8, 0, hashed.len() as u8];
        body.extend_from_slice(&hashed);
        body.extend_from_slice(&[0, 0, 0xab, 0xcd, 0, 8, 0xff]);
        let mut pkt = vec![0xc2, body.len() as u8];
        pkt.extend_from_slice(&body);
        let arm = base64::engine::general_purpose::STANDARD.encode(&pkt);
        let raw = format!("From: a@x\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-sha256; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nhello\r\n--S\r\nContent-Type: application/pgp-signature; name=signature.asc\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\n{arm}\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n");
        let rep = scanner().scan_message(raw.as_bytes());
        assert!(has_rrn(&rep), "{rep:?}");
        assert!(rep.uninspectable.is_empty(), "{rep:?}");
    }

    #[test]
    fn dlp_uses_the_relay_parser() {
        // mailparse would split at "--Bx" and hide the PII in a "png"; the
        // gateway relays it as text, so DLP must scan it as text.
        let s = scanner();
        let raw = b"From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhello\r\n--Bx\r\nContent-Type: image/png; name=a.png\r\nContent-Transfer-Encoding: base64\r\n\r\n\xEC\xA3\xBC\xEB\xAF\xBC\xEB\xB2\x88\xED\x98\xB8 900101-1234567\r\n--B--\r\n";
        let rep = s.scan_message(raw);
        assert!(has_rrn(&rep));
        assert!(rep.uninspectable.is_empty());
    }

    #[test]
    fn html_and_invisible_characters_are_normalized() {
        let s = scanner();
        for body in [
            "<p>rrn 900101-<i></i>1234567</p>",
            "<p>rrn &#57;00101-1234567</p>",
            "<p>rrn &#x39;00101&#45;1234567</p>",
            "<p>rrn 900101&shy;-1234567<!-- x --></p>",
            "<p title=\"900101-1234567\">hover</p>",
        ] {
            let raw = format!("Content-Type: text/html\r\n\r\n{body}\r\n");
            assert!(has_rrn(&s.scan_message(raw.as_bytes())), "{body}");
        }
        let raw = "Content-Type: text/plain; charset=utf-8\r\n\r\nrrn 900101-\u{200B}1234567\r\n";
        assert!(has_rrn(&s.scan_message(raw.as_bytes())));
        let raw =
            "Content-Type: text/plain; charset=utf-8\r\n\r\nrrn 9001\u{2060}01-12345\u{FEFF}67\r\n";
        assert!(has_rrn(&s.scan_message(raw.as_bytes())));
        assert_eq!(html_to_text("a<br>b"), "a\nb");
        assert_eq!(html_to_text("1 < 2 & 3"), "1 < 2 & 3");
        assert_eq!(decode_entities("&lt;&amp;&#65;&#x42&zz;"), "<&AB&zz;");
    }

    fn ambiguous_part(ctes: &[&str], body: &str) -> String {
        let mut p = String::from("--B\r\nContent-Type: text/plain\r\n");
        for c in ctes {
            p.push_str(&format!("Content-Transfer-Encoding: {c}\r\n"));
        }
        p.push_str(&format!("\r\n{body}\r\n"));
        p
    }

    #[test]
    fn ambiguity_decoys_do_not_hide_the_real_part() {
        use base64::Engine;
        let s = scanner();
        let enc = base64::engine::general_purpose::STANDARD.encode("주민번호 900101-1234567");
        // 100 decoys with 4 x 4 readings each exhaust the optional budget.
        let mut raw =
            String::from("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n");
        for _ in 0..100 {
            raw.push_str(&ambiguous_part(
                &["7bit", "8bit", "binary", "quoted-printable"],
                "decoy",
            ));
        }
        raw.push_str(&ambiguous_part(&["7bit", "base64"], &enc));
        raw.push_str("--B--\r\n");
        let rep = s.scan_message(raw.as_bytes());
        assert!(has_rrn(&rep), "real part read under its last value");
        // The truncation is recorded for the policy.
        assert!(!rep.incomplete.is_empty(), "{:?}", rep.uninspectable);
        // More than MAX_FIELD_VALUES values: the last one is still tried,
        // and the part is marked incomplete.
        let raw = format!(
            "From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n{}--B--\r\n",
            ambiguous_part(
                &[
                    "7bit",
                    "8bit",
                    "binary",
                    "quoted-printable",
                    "x-a",
                    "x-b",
                    "base64"
                ],
                &enc
            )
        );
        let rep = s.scan_message(raw.as_bytes());
        assert!(has_rrn(&rep), "{rep:?}");
        assert!(!rep.incomplete.is_empty());
        // A plain two-value conflict is fully covered: not incomplete.
        let raw = format!(
            "From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n{}--B--\r\n",
            ambiguous_part(&["7bit", "base64"], &enc)
        );
        let rep = s.scan_message(raw.as_bytes());
        assert!(has_rrn(&rep) && rep.incomplete.is_empty(), "{rep:?}");
    }

    #[test]
    fn interpretation_cost_is_bounded_by_bytes() {
        // A 4 MB part with 4 x 4 x 4 readings: at most ~2x the message is
        // re-read, and the cut is recorded.
        let body_lines = format!("{}\r\n", "x".repeat(62)).repeat(1 << 16);
        let mut raw = String::from("From: a@x\r\n");
        for i in 0..4 {
            raw.push_str(&format!("Content-Type: text/plain; charset=x{i}\r\n"));
            raw.push_str(&format!(
                "Content-Disposition: inline; filename=a{i}.txt\r\n"
            ));
        }
        for c in ["7bit", "8bit", "binary", "quoted-printable"] {
            raw.push_str(&format!("Content-Transfer-Encoding: {c}\r\n"));
        }
        raw.push_str("\r\n");
        raw.push_str(&body_lines);
        let parsed = crate::mimeproc::parse(raw.as_bytes()).unwrap();
        let readings = parsed.text_parts.len() + parsed.attachments.len();
        assert!(readings <= 3, "{readings} readings");
        assert!(!parsed.incomplete.is_empty());
    }

    #[test]
    fn inflate_budget_is_shared_by_the_message() {
        let s = Scanner::new(Options {
            limits: crate::dlp::extract::Limits {
                max_inflate_total: 1 << 20,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        use base64::Engine;
        let part = vec![b'a'; 600 << 10];
        let z = super::super::extract::tests::build_zip(&[("1.txt", &part)]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&z);
        let mut raw =
            String::from("From: a@x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n");
        for i in 0..2 {
            raw.push_str(&format!("--B\r\nContent-Type: application/zip; name=a{i}.zip\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n"));
        }
        raw.push_str("--B--\r\n");
        let rep = s.scan_message(raw.as_bytes());
        assert!(
            rep.uninspectable.iter().any(|u| u.contains("한도 초과")),
            "{rep:?}"
        );
        // Budget exhaustion is incomplete (strictest action).
        assert!(!rep.incomplete.is_empty(), "{rep:?}");
    }

    #[test]
    fn scan_deadline_makes_the_report_incomplete() {
        let raw =
            "From: a@x\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\n주민 900101-1234568\r\n";
        let rep = scanner().scan_message(raw.as_bytes());
        assert!(rep.incomplete.is_empty(), "{rep:?}");
        assert!(rep.findings.iter().any(|f| f.detector == "kr_rrn"));
        let s = Scanner::new(Options {
            scan_timeout: std::time::Duration::from_nanos(1),
            ..Default::default()
        })
        .unwrap();
        let rep = s.scan_message(raw.as_bytes());
        assert_eq!(rep.incomplete.len(), 1, "{rep:?}");
        assert!(rep.incomplete[0].contains("검사 시간 한도"), "{rep:?}");
        assert!(!rep.uninspectable.is_empty());
        // Long text stops at the next window once the deadline has passed.
        let dl = super::super::extract::Deadline::after(std::time::Duration::from_nanos(1));
        std::thread::sleep(std::time::Duration::from_millis(1));
        let sc = scanner();
        let mut t = sc.text_scan_until(Some(&dl));
        t.push(&format!("주민 900101-1234568 {}", "x ".repeat(SCAN_WINDOW)));
        assert!(t.finish("x").is_empty());
        assert!(dl.hit());
    }

    #[test]
    fn windows_never_start_mid_token() {
        let s = scanner();
        assert_eq!(token_boundary("abc def", 5), 3);
        assert_eq!(token_boundary("x 12 34", 5), 1); // "12 34": one number
        assert_eq!(token_boundary("abcdef", 4), 4); // none: unchanged
        let rrn = |t: &str| {
            s.scan_text("x", t)
                .iter()
                .filter(|f| f.detector == "kr_rrn")
                .map(|f| f.count)
                .sum::<usize>()
        };
        assert_eq!(rrn("주민 900101-1234568"), 1);
        // A longer number whose tail looks like an RRN is not one ...
        let tok = "55900101-1234568";
        assert_eq!(rrn(&format!("주민 {tok} ")), 0);
        // ... also when the second window's start would fall right inside
        // it (after "55").
        let text = format!(
            "주민: {}{tok} {}",
            "a ".repeat((SCAN_WINDOW - "주민: ".len() - 2) / 2),
            "b ".repeat(SCAN_OVERLAP)
        );
        assert_eq!(&text[SCAN_WINDOW..SCAN_WINDOW + 6], "900101");
        assert_eq!(rrn(&text), 0);
    }

    #[test]
    fn long_text_is_scanned_in_windows_without_losing_boundary_matches() {
        let s = scanner();
        // Put a match across every window boundary position around the
        // first cut, and one far beyond the old 10 MiB text cap.
        let filler = "lorem ipsum ".repeat((SCAN_WINDOW + SCAN_OVERLAP) / 12 + 1);
        let full = SCAN_WINDOW + SCAN_OVERLAP;
        for shift in [0usize, 3, 7, 12, 20] {
            let head = &filler[..full - shift - 10];
            let text = format!("{head}주민등록번호 900101-1234567 {filler}");
            assert!(
                s.scan_text("x", &text)
                    .iter()
                    .any(|f| f.detector == "kr_rrn"),
                "shift {shift}"
            );
            // Pushed in small pieces: the same result.
            let mut t = s.text_scan();
            let mut i = 0;
            while i < text.len() {
                let j = snap_down(&text, (i + 777 * 1024 + shift).min(text.len()));
                t.push(&text[i..j]);
                i = j;
            }
            assert!(
                t.finish("x").iter().any(|f| f.detector == "kr_rrn"),
                "pieces, shift {shift}"
            );
        }
        let big = format!(
            "{}\n주민등록번호 900101-1234567\n",
            "word ".repeat(11 << 18)
        );
        assert!(big.len() > 11 << 20);
        let f = s.scan_text("x", &big);
        let rrn: Vec<_> = f.iter().filter(|f| f.detector == "kr_rrn").collect();
        assert_eq!(rrn.len(), 1);
        assert_eq!(rrn[0].count, 1, "deduplicated across windows");
        // The same match inside an overlap counts once.
        let dup = format!(
            "{}주민등록번호 900101-1234567{}",
            "a ".repeat((full - 30) / 2),
            " b".repeat(SCAN_WINDOW)
        );
        let f = s.scan_text("x", &dup);
        assert_eq!(
            f.iter().find(|f| f.detector == "kr_rrn").map(|f| f.count),
            Some(1)
        );
    }

    #[test]
    fn deep_nesting_does_not_crash_the_scanner() {
        let raw = crate::mimetree::tests::deep_message(50_000);
        let h = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || scanner().scan_message(&raw))
            .unwrap();
        let rep = h.join().expect("no stack overflow");
        assert!(!rep.uninspectable.is_empty());
    }
}

/// Round-2 review regressions: number evasions, charsets, hidden HTML.
#[cfg(test)]
mod r2_tests {
    use super::*;

    fn s() -> Scanner {
        Scanner::new(Options {
            combine_pii: true,
            ..Default::default()
        })
        .unwrap()
    }

    fn policy() -> crate::outbound::Policy {
        crate::outbound::Policy {
            high: "hold".into(),
            medium: "notify".into(),
            low: "allow".into(),
            uninspectable: "notify".into(),
            encrypted: "hold".into(),
            exempt_senders: vec![],
            exempt_recipient_domains: vec![],
            dry_run: false,
            scan_internal: true,
        }
    }

    fn assert_rrn(label: &str, raw: &[u8]) {
        let r = s().scan_message(raw);
        assert!(
            r.findings.iter().any(|f| f.detector == "kr_rrn"),
            "{label}: findings={:?} unins={:?}",
            r.findings.iter().map(|f| &f.detector).collect::<Vec<_>>(),
            r.uninspectable
        );
        assert_eq!(crate::outbound::decide(&r, &policy()), "hold", "{label}");
    }

    #[test]
    fn number_evasions_are_detected() {
        let base = |body: &str| {
            format!("Content-Type: text/plain; charset=utf-8\r\n\r\n주민등록번호 {body}\r\n")
        };
        for (l, b) in [
            ("plain", "900101-1234567"),
            ("fullwidth", "９００１０１－１２３４５６７"),
            ("endash", "900101–1234567"),
            ("emdash", "900101—1234567"),
            ("minus", "900101−1234567"),
            ("dot", "900101.1234568"),
            ("spaced", "9 0 0 1 0 1 - 1 2 3 4 5 6 7"),
            ("slash", "900101/1234568"),
            ("sp-dash-sp", "900101 - 1234567"),
            ("nbsp", "900101\u{a0}1234568"),
            ("thin-space", "900101\u{2009}-\u{2009}1234567"),
            ("ideographic-space", "900101\u{3000}1234568"),
            ("newline", "900101-\r\n1234567"),
            ("fwhyphen", "900101－1234567"),
        ] {
            assert_rrn(l, base(b).as_bytes());
        }
        // Cards: full-width digits and spaced groups.
        let r = s().scan_text(
            "x",
            &normalize_text("card ４１１１－１１１１－１１１１－１１１１", false),
        );
        assert!(r.iter().any(|f| f.detector == "credit_card"));
        // Card separators are a single space or '-' in the printed
        // grouping only (Luhn alone passes one random number in ten).
        let r = s().scan_text("x", "card 4111 1111 1111 1111");
        assert!(r.iter().any(|f| f.detector == "credit_card"));
        let r = s().scan_text("x", "card 4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1");
        assert!(!r.iter().any(|f| f.detector == "credit_card"));
        // The same number written several ways is counted once.
        let r = s().scan_text(
            "x",
            "rrn 900101-1234567 / 900101 - 1234567 / 900101.1234567",
        );
        assert_eq!(r.iter().find(|f| f.detector == "kr_rrn").unwrap().count, 1);
        // No false positive from collapsing unrelated digits: a bare 13-digit
        // run needs the checksum.
        let r = s().scan_text("x", "order 9 0 0 1 0 1 1 2 3 4 5 6 7");
        assert!(!r.iter().any(|f| f.detector == "kr_rrn"));
    }

    #[test]
    fn encodings_and_markup_are_decoded() {
        let cases: &[(&str, &[u8])] = &[
            ("qp-soft", b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nrrn 900101-12=\r\n34567\r\n"),
            ("b64", b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\ncnJuIDkwMDEwMS0xMjM0NTY3\r\n"),
            ("csv-euc-kr", b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/csv; name=a.csv; charset=euc-kr\r\n\r\n\xc1\xd6\xb9\xce,900101-1234567\r\n--B--\r\n"),
            ("csv-cp949-undeclared", b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream; name=list.csv\r\n\r\n\xc1\xd6\xb9\xce,900101-1234567\r\n--B--\r\n"),
            ("utf16le-declared", b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain; name=a.txt; charset=utf-16le\r\n\r\n9\x000\x000\x001\x000\x001\x00-\x001\x002\x003\x004\x005\x006\x007\x00\r\n--B--\r\n"),
            ("utf16le-undeclared", b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream; name=a.txt\r\n\r\n9\x000\x000\x001\x000\x001\x00-\x001\x002\x003\x004\x005\x006\x007\x00\r\n--B--\r\n"),
            ("utf16be-bom", b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain; name=a.txt\r\n\r\n\xfe\xff\x009\x000\x000\x001\x000\x001\x00-\x001\x002\x003\x004\x005\x006\x007\r\n--B--\r\n"),
            ("body-euc-kr-undeclared", b"Content-Type: text/plain\r\n\r\n\xc1\xd6\xb9\xce 900101\xa1\xaa1234567\r\n"),
            ("html-split-td", b"Content-Type: text/html\r\n\r\nrrn <span>900101</span><span style=x>-1234567</span>\r\n"),
            ("html-entity-fw", b"Content-Type: text/html\r\n\r\nrrn &#65305;00101-1234567\r\n"),
            ("html-hidden-span", b"Content-Type: text/html\r\n\r\n<div>rrn 900101<span style=\"display: none\">0</span>-1234567</div>\r\n"),
            ("html-hidden-attr", b"Content-Type: text/html\r\n\r\n<div>rrn 900101<b hidden>77</b>-1234567</div>\r\n"),
            ("encrypted-fake", b"Content-Type: multipart/encrypted; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nrrn 900101-1234567\r\n--B\r\nContent-Type: application/octet-stream\r\n\r\nrrn 900101-1234567\r\n--B--\r\n"),
            ("sigpart", b"Content-Type: multipart/signed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/pkcs7-signature; name=a.txt\r\n\r\nrrn 900101-1234567\r\n--B--\r\n"),
            ("uuencode-cte", b"Content-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nbegin 644 a.txt\r\n2<G)N(#DP,#$P,2TQ,C,T-38W\r\n`\r\nend\r\n"),
            ("uuencode-inline", b"Content-Type: text/plain\r\n\r\nsee\r\nbegin 644 a.txt\r\n2<G)N(#DP,#$P,2TQ,C,T-38W\r\n`\r\nend\r\n"),
            ("charset-utf7", b"Content-Type: text/plain; charset=utf-7\r\n\r\nrrn +ADk-00101-1234567\r\n"),
            ("charset-unknown", b"Content-Type: text/plain; charset=x-foo\r\nContent-Transfer-Encoding: base64\r\n\r\ncnJuIDkwMDEwMS0xMjM0NTY3\r\n"),
            ("rtf-hex", b"Content-Type: application/rtf; name=a.rtf\r\n\r\n{\\rtf1 rrn \\'39\\'30\\'30101-1234567}\r\n"),
        ];
        for (l, raw) in cases {
            assert_rrn(l, raw);
        }
    }

    /// uuencode variants Thunderbird decodes ("rrn 900101-1234567" as
    /// a.txt): a blank line after "begin", trailing characters on the first
    /// data line, a zero-length line right after "begin". yEnc without
    /// line=/size= and BinHex are reported as uninspectable.
    #[test]
    fn lenient_uuencode_variants_are_decoded() {
        const DATA: &str = "2<G)N(#DP,#$P,2TQ,C,T-38W";
        for (label, block) in [
            (
                "blank line",
                format!("begin 644 a.txt\r\n\r\n{DATA}\r\n`\r\nend\r\n"),
            ),
            (
                "trailing",
                format!("begin 644 a.txt\r\n{DATA} x\r\n`\r\nend\r\n"),
            ),
            (
                "zero-length",
                format!("begin 644 a.txt\r\n`\r\n{DATA}\r\n`\r\nend\r\n"),
            ),
            ("no end", format!("begin 644 a.txt\r\n\r\n{DATA}\r\n")),
        ] {
            let body = format!("Content-Type: text/plain\r\n\r\nsee\r\n{block}");
            assert_rrn(label, body.as_bytes());
        }
        // yEnc is decoded (any "=ybegin " line, no line=/size= needed);
        // BinHex is reported as uninspectable.
        let mut y = String::new();
        for &c in b"rrn 900101-1234567" {
            let mut e = c.wrapping_add(42);
            if matches!(e, 0 | b'\n' | b'\r' | b'=') {
                y.push('=');
                e = e.wrapping_add(64);
            }
            y.push(e as char);
        }
        for begin in [
            "=ybegin size=18 name=a.txt",
            "=ybegin line=128 name=a.txt",
            "=ybegin line=128",
        ] {
            let raw = format!(
                "Content-Type: text/plain\r\n\r\nsee\r\n{begin}\r\n{y}\r\n=yend size=18\r\n"
            );
            assert_rrn(begin, raw.as_bytes());
        }
        let raw = "Content-Type: text/plain\r\n\r\nsee\r\n(This file must be converted with BinHex 4.0)\r\n:abc:\r\n";
        let r = s().scan_message(raw.as_bytes());
        assert!(
            r.uninspectable.iter().any(|u| u.contains("BinHex")),
            "{:?}",
            r.uninspectable
        );
        // Prose: the text is scanned as text.
        assert_rrn(
            "prose",
            b"Content-Type: text/plain\r\n\r\nbegin 644 lines of text\r\nrrn 900101-1234567\r\n",
        );
        for line in [
            "begin 0600 Monday.",
            "begin 1000 sharp",
            "  begin 644 report.txt",
            "begin 2026 strong.",
            "begin 1200 units/week, see v1.2 notes",
            "begin 2025 with e.g. new hires",
        ] {
            let raw = format!("Content-Type: text/plain\r\n\r\nHi,\r\n{line}\r\nrrn 900101-1234567\r\n-- \r\nKim\r\n");
            assert_rrn(line, raw.as_bytes());
            assert!(
                s().scan_message(raw.as_bytes()).uninspectable.is_empty(),
                "{line}"
            );
        }
        // Text a decoded block swallows is scanned as text too.
        for block in [
            "begin 644 a.exe\r\n#35H*\r\nrrn 900101-1234567\r\n",
            "begin 644 a.exe\r\n`\r\nrrn 900101-1234567\r\nend\r\n",
            "begin 644 my file\r\n#35H*\r\n RRN 900101-1234567\r\nend\r\n",
        ] {
            let raw = format!("Content-Type: text/plain\r\n\r\nsee\r\n{block}");
            assert_rrn(block, raw.as_bytes());
        }
        assert_rrn(
            "html",
            b"Content-Type: text/html\r\n\r\n<p>We will</p>\r\nbegin 2026 Q1.</span></p>\r\n<p>rrn 900101-1234567</p>\r\n",
        );
    }

    /// Thunderbird's decoder ignores the character range (DEC(c) = (c -
    /// ' ') & 077): a csv uuencoded with its data lowercase-shifted
    /// decodes the same, and its RRN is found, whatever the begin line
    /// name.
    #[test]
    fn lowercase_shifted_uuencoded_csv_is_scanned() {
        // "name,rrn\r\nkim,rrn 900101-1234567\r\n" uuencoded.
        let data = "B;F%M92QR<FX-\"FMI;2QR<FX@.3`P,3`Q+3$R,S0U-C<-\"@";
        let shifted: String = data
            .chars()
            .map(|c| {
                if c > ' ' && c < '@' {
                    ((c as u8) + 64) as char
                } else {
                    c
                }
            })
            .collect();
        assert!(!shifted.chars().any(|c| c.is_ascii_digit()), "{shifted}");
        for name in ["list.csv", "list.csv .", "Q4 list.csv"] {
            let block = format!("begin 644 {name}\r\n{shifted}\r\n`\r\nend\r\n");
            let raw = format!("Content-Type: text/plain\r\n\r\nsee\r\n{block}");
            assert_rrn(name, raw.as_bytes());
            let att = format!("Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: text/plain; name=notes.txt\r\n\r\nnotes\r\n{block}--B--\r\n");
            assert_rrn(name, att.as_bytes());
        }
    }

    /// A decoded block is reported as uninspectable only when it is at
    /// least 16 bytes long and not text: prose begin lines are not.
    #[test]
    fn encoded_junk_is_not_uninspectable() {
        for body in [
            "Hi,\r\nbegin 0600 Monday.\r\nrrn 900101-1234567\r\n-- \r\nKim\r\n",
            "The meeting will\r\nbegin 1400 sharp.\r\n------\r\nAgenda\r\n",
            "Attached:\r\nbegin 2026 report.pdf\r\nThanks\r\n",
            "Hi team, the workshop will\r\nbegin 1400 sharp in room 3.\r\nPlease bring your laptop and the quarterly report printouts with you.\r\nThanks, Kim\r\n",
            "Note:\r\n=ybegin of the story\r\nPlease bring your laptop and the quarterly report printouts with you.\r\n",
            "Note:\r\n(This file must be converted with BinHex, they said)\r\nok\r\n",
        ] {
            let raw = format!("Content-Type: text/plain\r\n\r\n{body}");
            let r = s().scan_message(raw.as_bytes());
            assert!(
                r.uninspectable.is_empty(),
                "{body:?}: {:?}",
                r.uninspectable
            );
        }
        // 45 bytes of no known format: a file, uninspectable.
        let junk: Vec<u8> = (0..45u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(1))
            .collect();
        let enc = |v: u8| if v == 0 { '`' } else { (v + b' ') as char };
        let mut line = String::from(enc(45));
        for t in junk.chunks(3) {
            line.push(enc(t[0] >> 2));
            line.push(enc(((t[0] << 4) | (t[1] >> 4)) & 63));
            line.push(enc(((t[1] << 2) | (t[2] >> 6)) & 63));
            line.push(enc(t[2] & 63));
        }
        let raw = format!(
            "Content-Type: text/plain\r\n\r\nsee\r\nbegin 644 blob.bin\r\n{line}\r\n`\r\nend\r\n"
        );
        let r = s().scan_message(raw.as_bytes());
        assert!(!r.uninspectable.is_empty(), "{:?}", r.findings);
    }

    /// Bodies a strict decoder gives up on, untyped parts (raw lines) and
    /// headerless multipart/digest children (messages) are scanned as
    /// recipients' clients read them.
    #[test]
    fn lenient_and_untyped_readings_are_scanned() {
        use base64::Engine;
        let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        let text = b"hi\r\nrrn 900101-1234567\r\n";
        let enc = b64(text);
        let mut bang = enc.clone();
        bang.insert(8, '!');
        for (cte, body) in [
            ("base64", enc.trim_end_matches('=').to_string()),
            ("base64", bang),
            ("base64; x", enc.clone()),
            ("base64 (c)", enc.clone()),
            (
                "quoted-printable; x",
                "hi=ZZ\r\nrrn 900101-12=\r\n34567\r\n".into(),
            ),
        ] {
            let raw = format!(
                "Content-Type: text/plain\r\nContent-Transfer-Encoding: {cte}\r\n\r\n{body}\r\n"
            );
            assert_rrn(cte, raw.as_bytes());
        }
        // Untyped, base64 declared over a raw uuencoded csv.
        let uu = "begin 644 a.csv\r\n2<G)N(#DP,#$P,2TQ,C,T-38W\r\n`\r\nend\r\n";
        let raw = format!("Content-Transfer-Encoding: base64\r\n\r\n{uu}");
        assert_rrn("untyped raw uu", raw.as_bytes());
        let raw = "Content-Transfer-Encoding: base64\r\n\r\nrrn 900101-1234567\r\n";
        assert_rrn("untyped raw text", raw.as_bytes());
        // A digest child without headers is a message (its base64 text
        // decoded).
        let raw = format!(
            "Content-Type: multipart/digest; boundary=D\r\n\r\n--D\r\n\r\n\
Subject: inner\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n{enc}\r\n--D--\r\n"
        );
        assert_rrn("digest", raw.as_bytes());
    }

    /// Charsets whose decode hides ASCII data: WHATWG "replacement"
    /// labels (one U+FFFD) and UTF-16 declared on ASCII (CJK garbage).
    const HIDING_CHARSETS: &[&str] = &[
        "iso-2022-kr",
        "csiso2022kr",
        "hz-gb-2312",
        "iso-2022-cn",
        "iso-2022-cn-ext",
        "utf-16le",
        "utf-16be",
        "\"UTF-16LE\"",
    ];

    #[test]
    fn declared_charset_does_not_hide_text() {
        use base64::Engine;
        let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        let csv = b"name,rrn\r\nkim,900101-1234567\r\n";
        for cs in HIDING_CHARSETS {
            // text/csv attachment (base64 and plain).
            let raw = format!(
                "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n--B\r\n\
Content-Type: text/csv; charset={cs}; name=list.csv\r\n\
Content-Disposition: attachment; filename=list.csv\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--\r\n",
                b64(csv)
            );
            assert_rrn(&format!("csv {cs}"), raw.as_bytes());
            // Inline text/plain.
            let raw =
                format!("Content-Type: text/plain; charset={cs}\r\n\r\nrrn 900101-1234567\r\n");
            assert_rrn(&format!("inline {cs}"), raw.as_bytes());
            // Subject encoded word.
            let raw = format!(
                "Subject: =?{}?Q?rrn_900101-1234567?=\r\nContent-Type: text/plain\r\n\r\nhi\r\n",
                cs.trim_matches('"')
            );
            let r = s().scan_message(raw.as_bytes());
            assert!(
                r.findings
                    .iter()
                    .any(|f| f.detector == "kr_rrn" && f.location == "제목"),
                "subject {cs}"
            );
            // A nested report.eml whose csv is base64 in the declared
            // charset, attached as a file or as message/rfc822.
            let inner = format!(
                "From: a@b.c\r\nSubject: report\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\n\
Content-Type: text/plain\r\n\r\nsee attached\r\n--I\r\n\
Content-Type: text/csv; charset={cs}; name=a.csv\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--I--\r\n",
                b64(csv)
            );
            for (ct, cte, body) in [
                (
                    "application/octet-stream; name=report.eml",
                    "base64",
                    b64(inner.as_bytes()),
                ),
                ("message/rfc822", "7bit", inner.clone()),
            ] {
                let raw = format!(
                    "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {ct}\r\n\
Content-Disposition: attachment; filename=report.eml\r\n\
Content-Transfer-Encoding: {cte}\r\n\r\n{body}\r\n--B--\r\n"
                );
                assert_rrn(&format!("nested {ct} {cs}"), raw.as_bytes());
            }
        }
        use crate::mimeproc::{decode_header, decode_text, Decoded};
        assert_eq!(
            decode_text(b"rrn 1", Some("iso-2022-kr")),
            Decoded::UnknownCharset("rrn 1".into())
        );
        assert_eq!(
            decode_text(b"ab12", Some("utf-16le")),
            Decoded::Text("ab12".into())
        );
        assert_eq!(decode_header("=?hz-gb-2312?Q?abc?="), "abc");
    }

    #[test]
    fn ordinary_charsets_decode_once_without_extra_findings() {
        let body = "주민등록번호 900101-1234567, 연락처 010-1234-5678\r\n";
        let utf16: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain(body.encode_utf16().flat_map(|u| u.to_le_bytes()))
            .collect();
        let euc = encoding_rs::EUC_KR.encode(body).0.into_owned();
        let cases: [(&str, Vec<u8>); 4] = [
            ("euc-kr", euc.clone()),
            ("ks_c_5601-1987", euc),
            ("utf-8", body.as_bytes().to_vec()),
            ("utf-16", utf16),
        ];
        let expect = s().scan_text("x", body);
        for (cs, data) in cases {
            use crate::mimeproc::decode_text_all;
            // The declared reading first; the plain readings that follow
            // (lossy UTF-8 / CP949 of the bytes) add no value of their own.
            let all = decode_text_all(&data, Some(cs)).into_string();
            assert!(all.starts_with(body), "{cs}: {all:?}");
            let raw = [
                format!("Subject: =?{cs}?B?").as_bytes(),
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, body.trim_end())
                    .as_bytes(),
                b"?=\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n",
                format!("Content-Type: text/plain; charset={cs}\r\n").as_bytes(),
                b"Content-Transfer-Encoding: base64\r\n\r\n",
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &data)
                    .as_bytes(),
                b"\r\n--B\r\n",
                format!("Content-Type: text/csv; charset={cs}; name=a.csv\r\n").as_bytes(),
                b"Content-Transfer-Encoding: base64\r\n\r\n",
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &data)
                    .as_bytes(),
                b"\r\n--B--\r\n",
            ]
            .concat();
            let r = s().scan_message(&raw);
            // Body and attachment each counted like the plain text.
            for loc in ["본문", "첨부 a.csv"] {
                for e in &expect {
                    let f = r
                        .findings
                        .iter()
                        .find(|f| f.location == loc && f.detector == e.detector);
                    assert_eq!(
                        f.map(|f| f.count),
                        Some(e.count),
                        "{cs} {loc} {}",
                        e.detector
                    );
                }
            }
            assert_eq!(
                r.findings.iter().filter(|f| f.location != "제목").count(),
                2 * expect.len(),
                "{cs}: {:?}",
                r.findings
            );
            assert!(r.uninspectable.is_empty(), "{cs}: {:?}", r.uninspectable);
        }
        // Readings that differ (Latin-1 text) still count each match once.
        let raw = b"Content-Type: text/plain; charset=iso-8859-1\r\n\r\n\
caf\xe9 \xe0 r\xe9sum\xe9 rrn 900101-1234567 010-1234-5678 900101-1234567\r\n";
        let r = s().scan_message(raw);
        let plain = s().scan_text(
            "x",
            "café à résumé rrn 900101-1234567 010-1234-5678 900101-1234567",
        );
        let n = |v: &[Finding]| {
            v.iter()
                .map(|f| (f.detector.clone(), f.count))
                .collect::<Vec<_>>()
        };
        assert!(!plain.is_empty());
        assert_eq!(n(&r.findings), n(&plain));
    }

    /// Deterministic xorshift for the synthetic corpora.
    struct Rng(u64);
    impl Rng {
        fn r(&mut self, m: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % m
        }
    }

    /// Accounting-style rows (dates next to amounts, unrelated 6+7 digit
    /// pairs) must never be reported as resident registration numbers:
    /// only a literal dash between the groups is accepted without the
    /// checksum, and any other separator needs the checksum plus an RRN
    /// keyword nearby.
    #[test]
    fn tax_invoice_corpus_no_rrn() {
        let sc = s();
        let mut rng = Rng(0xbeef);
        let mut hits = Vec::new();
        for i in 0..2000 {
            let date = format!(
                "{:02}{:02}{:02}",
                20 + rng.r(6),
                1 + rng.r(12),
                1 + rng.r(28)
            );
            let amt = 1_000_000 + rng.r(9_000_000);
            let corp = format!("1{:05}", rng.r(100_000));
            let t = match i % 3 {
                0 => format!("사업자등록번호: 123-45-67890\n{date} {amt}원"),
                1 => format!("법인등록번호 {corp} {}", 1_000_000 + rng.r(9_000_000)),
                _ => format!("법인등록번호 {corp}-{}", 1_000_000 + rng.r(9_000_000)),
            };
            if sc
                .scan_text("x", &normalize_text(&t, false))
                .iter()
                .any(|f| f.detector == "kr_rrn")
            {
                hits.push(t);
            }
        }
        // A checksum-valid corporate number can still collide (~10%); the
        // shape/date-only acceptance must not fire.
        let rate = hits.len() as f64 / 2000.0;
        eprintln!("tax-invoice RRN FP: {}/2000", hits.len());
        assert!(
            rate < 0.12,
            "tax-invoice RRN FP rate {rate}: {:?}",
            &hits[..hits.len().min(3)]
        );
        // Each hit must be a checksum-valid 13-digit number.
        for h in &hits {
            let d: String = h
                .rsplit(|c: char| !c.is_ascii_digit() && c != ' ' && c != '-')
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| c.is_ascii_digit())
                .collect();
            assert!(
                d.len() != 13 || super::super::detectors::valid_rrn(&d),
                "{h}"
            );
        }
        // Spaced / punctuated corporate-number labels suppress unchecked
        // 6-7 numbers too.
        for label in [
            "법인 등록번호",
            "법인(등록)번호",
            "Corp. Reg. No.",
            "법인명 (주)가나 등록번호",
            "공급자 등록번호",
        ] {
            assert!(
                !sc.scan_text(
                    "x",
                    &normalize_text(&format!("{label} 110111-4138561"), false)
                )
                .iter()
                .any(|f| f.detector == "kr_rrn"),
                "{label}"
            );
        }
        // One-word Korean labels still count as RRN keywords.
        for t in [
            "법인명: 에이스상사 대표자주민번호 210315-4123450",
            "공급받는자 본인주민등록번호 210315-4123450",
        ] {
            assert!(
                sc.scan_text("x", &normalize_text(t, false))
                    .iter()
                    .any(|f| f.detector == "kr_rrn"),
                "{t}"
            );
        }
        for t in [
            "공급자등록번호 110111-4138561",
            "공급받는자등록번호 110111-4138561",
        ] {
            assert!(
                !sc.scan_text("x", &normalize_text(t, false))
                    .iter()
                    .any(|f| f.detector == "kr_rrn"),
                "{t}"
            );
        }
        // Token boundaries: "법인 명단" / "공급 자료" are not labels, and
        // "President No." is not an RRN keyword.
        for t in [
            "법인 명단 홍길동 210315-4123450",
            "상품 공급 자료 첨부합니다. 자녀 210315-4123450",
            "Acme Corp. Regards 210315-4123450",
        ] {
            assert!(
                sc.scan_text("x", &normalize_text(t, false))
                    .iter()
                    .any(|f| f.detector == "kr_rrn"),
                "{t}"
            );
        }
        assert!(!sc
            .scan_text(
                "x",
                &normalize_text("법인번호 210315-4123450 President No. 3", false)
            )
            .iter()
            .any(|f| f.detector == "kr_rrn"));
        // "방법인" is not "법인": a dashed post-2020 RRN (no checksum) counts.
        assert!(sc
            .scan_text(
                "x",
                &normalize_text("이게 확인 방법인데 200301-3999999 입니다", false)
            )
            .iter()
            .any(|f| f.detector == "kr_rrn"));
        // "president" is not "resident": no positive keyword is invented.
        assert!(!sc
            .scan_text(
                "x",
                &normalize_text("president 법인등록번호 110111 4138561", false)
            )
            .iter()
            .any(
                |f| f.detector == "kr_rrn" && !super::super::detectors::valid_rrn("1101114138561")
            ));
        // A real RRN next to a business number is still found.
        assert!(sc
            .scan_text(
                "x",
                &normalize_text(
                    "사업자등록번호 123-45-67890 대표자 주민등록번호 900101-1234568",
                    false
                )
            )
            .iter()
            .any(|f| f.detector == "kr_rrn"));
    }

    #[test]
    fn rrn_keywords_tables_and_post_2020() {
        fn with_checksum(first12: &str) -> String {
            let w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
            let sum: u32 = first12
                .bytes()
                .zip(w)
                .map(|(b, m)| (b - b'0') as u32 * m)
                .sum();
            format!("{first12}{}", (11 - sum % 11) % 10)
        }
        let sc = s();
        let count = |t: &str| {
            sc.scan_text("x", &normalize_text(t, false))
                .iter()
                .find(|f| f.detector == "kr_rrn")
                .map(|f| f.count)
                .unwrap_or(0)
        };
        // Foreigner keyword.
        let fr = with_checksum("900101523456");
        assert_eq!(
            count(&format!("외국인등록번호: {} {}", &fr[..6], &fr[6..])),
            1
        );
        // A 50-row table under one header counts every row.
        let mut t = String::from(
            "성명	주민등록번호
",
        );
        for i in 0..50 {
            let n = with_checksum(&format!(
                "8{:01}0{}0{}1{:05}",
                i % 10,
                1 + i % 9,
                1 + i % 2,
                i
            ));
            t.push_str(&format!(
                "홍길동{i}	{} {}
",
                &n[..6],
                &n[6..]
            ));
        }
        assert_eq!(count(&t), 50);
        // Post-2020 number (no checksum) with the keyword nearby.
        assert_eq!(count("주민번호 200301 3999999"), 1);
        // ...but not without it.
        assert_eq!(count("주문 200301 3999999"), 0);
    }

    #[test]
    fn rrn_false_positive_corpus() {
        let sc = s();
        let mut rng = Rng(0x1234567);
        type Gen = Box<dyn Fn(&mut Rng) -> String>;
        let date = |r: &mut Rng| format!("{:02}{:02}{:02}", r.r(26), 1 + r.r(12), 1 + r.r(28));
        let gens: Vec<(&str, Gen)> = vec![
            (
                "date<TAB>amount",
                Box::new(move |r: &mut Rng| {
                    format!("일자\t금액\n{}\t{}\n", date(r), 1_000_000 + r.r(9_000_000))
                }),
            ),
            (
                "(주)name<TAB>date<TAB>amount",
                Box::new(move |r: &mut Rng| {
                    format!("(주)한빛\t{}\t{}\r\n", date(r), 1_000_000 + r.r(9_000_000))
                }),
            ),
            (
                "date amount원",
                Box::new(move |r: &mut Rng| {
                    format!("{} {}원", date(r), 1_000_000 + r.r(9_000_000))
                }),
            ),
            (
                "date / amount",
                Box::new(move |r: &mut Rng| {
                    format!("{} / {}", date(r), 1_000_000 + r.r(9_000_000))
                }),
            ),
            (
                "date.amount",
                Box::new(move |r: &mut Rng| {
                    format!("value={}.{}", date(r), 1_000_000 + r.r(9_000_000))
                }),
            ),
            (
                "date<NL>amount",
                Box::new(move |r: &mut Rng| {
                    format!("{}\n{}\n", date(r), 1_000_000 + r.r(9_000_000))
                }),
            ),
            (
                "date<NBSP>amount",
                Box::new(move |r: &mut Rng| {
                    format!("{}\u{a0}{}", date(r), 1_000_000 + r.r(9_000_000))
                }),
            ),
            (
                "order 6 7",
                Box::new(|r: &mut Rng| {
                    format!("주문번호 {:06} {:07}", r.r(1_000_000), r.r(10_000_000))
                }),
            ),
            (
                "random 6/7",
                Box::new(|r: &mut Rng| format!("{:06}/{:07}", r.r(1_000_000), r.r(10_000_000))),
            ),
        ];
        let mut total = 0;
        let mut report = Vec::new();
        for (label, g) in &gens {
            let mut hits = 0;
            let mut ex = String::new();
            for _ in 0..2000 {
                let t = g(&mut rng);
                let f = sc.scan_text("x", &normalize_text(&t, false));
                if f.iter().any(|f| f.detector == "kr_rrn") {
                    hits += 1;
                    if ex.is_empty() {
                        ex = t;
                    }
                }
            }
            report.push(format!("{label}: {hits}/2000 {ex:?}"));
            // (Two numbers with a space between them are one when the check digit
            // is right, about one in ten.)
            if !matches!(*label, "date amount원" | "date<NBSP>amount" | "order 6 7") {
                total += hits;
            }
        }
        eprintln!("RRN-FP\n{}", report.join("\n"));
        // Non-dash separators still detect with the checksum and a keyword
        // (but not without either).
        let rrn = |t: &str| {
            sc.scan_text("x", &normalize_text(t, false))
                .iter()
                .any(|f| f.detector == "kr_rrn")
        };
        // A tab separates table cells in extracted documents: never bridged.
        assert!(!rrn("주민번호: 900101\t1234568"));
        for sep in [" ", "\n", " / ", ".", "\u{a0}", "\u{3000}"] {
            assert!(rrn(&format!("주민번호: 900101{sep}1234568")), "{sep:?}");
            assert!(
                rrn(&format!("Resident Registration No 900101{sep}1234568")),
                "{sep:?}"
            );
            // With the keyword right there, the checksum-less shape counts
            // (RRNs issued since 2020 carry no checksum).
            assert!(rrn(&format!("주민번호: 900101{sep}1234567")), "{sep:?}");
            assert!(!rrn(&format!("주문번호: 900101{sep}1234567")), "{sep:?}");
            let space = matches!(sep, " " | "\u{a0}" | "\u{3000}");
            let order = format!("주문번호: 900101{sep}1234568");
            assert_eq!(rrn(&order), space, "{sep:?}");
        }
        assert!(rrn("JUMIN 900101 1234568"));
        assert!(rrn("생년월일 900101 1234568"));
        // A dash (or dash variant) needs neither.
        assert!(rrn("900101-1234567"));
        assert!(rrn("900101\u{2013}1234567"));
        assert!(rrn("９００１０１－１２３４５６７"));
        assert!(rrn("9 0 0 1 0 1 - 1 2 3 4 5 6 7"));
        assert_eq!(total, 0, "{report:#?}");
        // The whole TSV message does not trigger a hold.
        let mut body = String::from("일자\t거래처\t금액\r\n");
        for i in 0..10 {
            body.push_str(&format!(
                "(주)한빛\t2511{:02}\t{}\r\n",
                10 + i,
                1_250_000 + i * 31_000
            ));
        }
        let raw = format!("From: a@corp.kr\r\nSubject: 11월 정산\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}");
        let rep = sc.scan_message(raw.as_bytes());
        assert!(
            !rep.findings.iter().any(|f| f.detector == "kr_rrn"),
            "{:?}",
            rep.findings
        );
        assert_ne!(crate::outbound::decide(&rep, &policy()), "hold");
    }

    #[test]
    fn decode_text_heuristics() {
        use crate::mimeproc::{decode_text, Decoded};
        assert_eq!(
            decode_text(b"\xc7\xd1\xb1\xdb", None),
            Decoded::Text("한글".into())
        );
        assert_eq!(
            decode_text(b"\xc7\xd1\xb1\xdb", Some("euc-kr")),
            Decoded::Text("한글".into())
        );
        assert_eq!(
            decode_text("한글".as_bytes(), Some("us-ascii")),
            Decoded::Text("한글".into())
        );
        assert_eq!(
            decode_text(b"\xef\xbb\xbfabc", Some("euc-kr")),
            Decoded::Text("abc".into())
        );
        assert_eq!(
            decode_text(b"a\x00b\x00c\x00d\x00", None),
            Decoded::Text("abcd".into())
        );
        assert!(matches!(
            decode_text(b"\xff\xff\x00\x01\xff\xff\x02\x03", None),
            Decoded::Lossy(_)
        ));
    }
}

/// Plain readings (BOM / NUL padding), HTML5 tokenization, format=flowed
/// and uuencoded transfer encodings.
#[cfg(test)]
mod r3_tests {
    use super::*;
    use base64::Engine;

    fn s() -> Scanner {
        Scanner::new(Options {
            combine_pii: true,
            ..Default::default()
        })
        .unwrap()
    }

    fn b64(d: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(d)
    }

    fn has_rrn(raw: &[u8], loc: Option<&str>) -> bool {
        let r = s().scan_message(raw);
        r.findings
            .iter()
            .any(|f| f.detector == "kr_rrn" && loc.is_none_or(|l| f.location == l))
    }

    fn assert_rrn(label: &str, raw: &[u8], loc: Option<&str>) {
        let r = s().scan_message(raw);
        assert!(
            r.findings
                .iter()
                .any(|f| f.detector == "kr_rrn" && loc.is_none_or(|l| f.location == l)),
            "{label}: findings={:?} unins={:?}",
            r.findings
                .iter()
                .map(|f| (&f.detector, &f.location))
                .collect::<Vec<_>>(),
            r.uninspectable
        );
    }

    /// A multipart/mixed with a text body and one attachment part.
    fn with_attachment(head: &str, body: &str) -> Vec<u8> {
        format!(
            "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n--B\r\n{head}\r\n\r\n{body}\r\n--B--\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn bom_prefix_does_not_defeat_declared_charset() {
        let data = b"\xff\xferrn 900101-1234567\r\n";
        for cs in ["utf-8", "us-ascii", "euc-kr", "iso-8859-1"] {
            // 8bit and base64 bodies.
            let mut raw = format!("Content-Type: text/plain; charset={cs}\r\n\r\n").into_bytes();
            raw.extend_from_slice(data);
            assert_rrn(&format!("body 8bit {cs}"), &raw, Some("본문"));
            let raw = format!(
                "Content-Type: text/plain; charset={cs}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                b64(data)
            );
            assert_rrn(&format!("body b64 {cs}"), raw.as_bytes(), Some("본문"));
            // csv attachment.
            let raw = with_attachment(
                &format!(
                    "Content-Type: text/csv; charset={cs}; name=a.csv\r\n\
Content-Disposition: attachment; filename=a.csv\r\nContent-Transfer-Encoding: base64"
                ),
                &b64(data),
            );
            assert_rrn(&format!("csv {cs}"), &raw, Some("첨부 a.csv"));
        }
        // UTF-16BE BOM bytes in front of ASCII, no charset.
        let raw = with_attachment(
            "Content-Type: application/octet-stream; name=a.txt\r\nContent-Transfer-Encoding: base64",
            &b64(b"\xfe\xffrrn 900101-1234567\r\n"),
        );
        assert_rrn("txt BE BOM", &raw, Some("첨부 a.txt"));
    }

    #[test]
    fn subject_bom_bytes_follow_the_declared_charset() {
        use crate::mimeproc::decode_header;
        assert_eq!(decode_header("=?iso-8859-1?Q?=FF=FEabc?="), "ÿþabc");
        assert_eq!(decode_header("=?utf-8?B?77u/YWJj?="), "\u{feff}abc");
        let raw = b"Subject: =?iso-8859-1?Q?=FF=FErrn_900101-1234567?=\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n";
        assert_rrn("subject latin1", raw, Some("제목"));
        // A charset that does not fit (UTF-8 with UTF-16 BOM bytes) still
        // has its plain reading.
        let raw = b"Subject: =?utf-8?Q?=FF=FErrn_900101-1234567?=\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n";
        assert_rrn("subject utf-8", raw, Some("제목"));
    }

    #[test]
    fn nul_padding_does_not_force_utf16() {
        let mut data = b"rrn 900101-1234567 see the list below\r\n".to_vec();
        for _ in 0..40 {
            data.extend_from_slice(b" \0");
        }
        for ct in [
            "",
            "Content-Type: text/plain\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "Content-Type: text/plain; charset=us-ascii\r\n",
        ] {
            let mut raw = format!("{ct}\r\n").into_bytes();
            raw.extend_from_slice(&data);
            assert_rrn(&format!("body {ct:?}"), &raw, Some("본문"));
        }
        // Declared UTF-8 that is valid UTF-8 (NULs aside) is read as such.
        use crate::mimeproc::{decode_text, Decoded};
        match decode_text(&data, Some("utf-8")) {
            Decoded::Text(t) => assert!(t.starts_with("rrn 900101-1234567"), "{t:?}"),
            d => panic!("{d:?}"),
        }
        // A csv whose head is UTF-16-like NUL padding.
        let mut csv = b"a\0".repeat(40_000);
        csv.extend_from_slice(b"\r\nname,rrn\r\nkim,900101-1234567\r\n");
        for cs in ["", "; charset=utf-8", "; charset=us-ascii"] {
            let raw = with_attachment(
                &format!(
                    "Content-Type: text/csv{cs}; name=a.csv\r\n\
Content-Disposition: attachment; filename=a.csv\r\nContent-Transfer-Encoding: base64"
                ),
                &b64(&csv),
            );
            assert_rrn(&format!("csv {cs:?}"), &raw, Some("첨부 a.csv"));
        }
    }

    #[test]
    fn utf16le_without_bom_declared_is_read() {
        let csv = "name,rrn\r\nkim,900101-1234567\r\n";
        let le: Vec<u8> = csv.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let raw = with_attachment(
            "Content-Type: text/csv; charset=utf-16le; name=a.csv\r\n\
Content-Disposition: attachment; filename=a.csv\r\nContent-Transfer-Encoding: base64",
            &b64(&le),
        );
        assert_rrn("utf-16le csv", &raw, Some("첨부 a.csv"));
        let raw = format!(
            "Content-Type: text/plain; charset=utf-16le\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            b64(&le)
        );
        assert_rrn("utf-16le body", raw.as_bytes(), Some("본문"));
    }

    #[test]
    fn plain_readings_add_no_findings_to_ordinary_text() {
        // Korean EUC-KR text: the lossy reading repeats the same values.
        let body = "주민등록번호 900101-1234567, 연락처 010-1234-5678\r\n";
        let euc = encoding_rs::EUC_KR.encode(body).0.into_owned();
        let mut raw = b"Content-Type: text/plain; charset=euc-kr\r\n\r\n".to_vec();
        raw.extend_from_slice(&euc);
        let key = |fs: &[Finding]| {
            let mut v: Vec<(String, usize)> =
                fs.iter().map(|f| (f.detector.clone(), f.count)).collect();
            v.sort();
            v
        };
        let r = s().scan_message(&raw);
        let expect = s().scan_text_report("본문", body);
        assert!(!expect.findings.is_empty());
        assert_eq!(key(&r.findings), key(&expect.findings));
    }

    #[test]
    fn html5_comment_ends_are_honoured() {
        for (l, h) in [
            ("abrupt", "<!-->rrn 900101-1234567"),
            ("abrupt-dash", "<!--->rrn 900101-1234567"),
            ("bang", "<!-- x --!>rrn 900101-1234567"),
            ("bogus", "<!x \"> rrn 900101-1234567 <\"y>"),
            ("pi", "<?x \"> rrn 900101-1234567 <\"?>"),
            ("end-bogus", "</ x \"> rrn 900101-1234567 <\">"),
            ("quote-in-name", "<p x\"> rrn 900101-1234567 <a\">"),
        ] {
            let t = html_to_text(h);
            let first = t.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
            assert!(first.contains("rrn 900101-1234567"), "{l}: {t:?}");
            let raw = format!("Content-Type: text/html\r\n\r\n{h}\r\n");
            assert_rrn(l, raw.as_bytes(), Some("본문"));
        }
        // Ordinary comments still hide nothing from the rendered text, and
        // their contents are read too.
        assert_eq!(html_to_text("a<!-- b -->c").lines().next(), Some("ac"));
        assert!(html_to_text("a<!-- b -->c").contains(" b "));
        assert_rrn(
            "comment content",
            b"Content-Type: text/html\r\n\r\n<p>hi<!-- rrn 900101-1234567 --></p>\r\n",
            Some("본문"),
        );
        // Unterminated comment: its content is still read.
        assert_rrn(
            "comment eof",
            b"Content-Type: text/html\r\n\r\n<p>hi<!-- rrn 900101-1234567\r\n",
            Some("본문"),
        );
    }

    #[test]
    fn html_unquoted_attributes_and_text_lt() {
        for (l, h) in [
            ("input", "주민등록번호 <input value=900101-1234567>"),
            ("title", "주민등록번호 <span title=900101-1234567>x</span>"),
            ("alt", "주민등록번호 <img alt=900101-1234567 src=x>"),
            ("ws-eq", "주민등록번호 <img alt = 900101-1234567>"),
            ("lt-text", "1 <2 rrn 900101-1234567"),
            ("lt-digit", "a <9 rrn 900101-1234567 >"),
        ] {
            let raw = format!("Content-Type: text/html\r\n\r\n{h}\r\n");
            assert_rrn(l, raw.as_bytes(), Some("본문"));
        }
        let t = html_to_text("<input value=abc title='x y' alt=\"q\">");
        for v in ["abc", "x y", "q"] {
            assert!(t.lines().any(|l| l == v), "{v}: {t:?}");
        }
        assert_eq!(html_to_text("a<b>c</b>d"), "acd");
        assert_eq!(html_to_text("a</>b"), "ab");
    }

    #[test]
    fn many_ampersands_without_semicolons_are_linear() {
        let html = "R&D ".repeat(250_000); // 1 MB, no ';'
        let t = crate::cputime::Cpu::now();
        let out = html_to_text(&html);
        assert!(out.contains("R&D"));
        let lim = if cfg!(debug_assertions) { 20 } else { 2 };
        assert!(t.elapsed().as_secs() < lim, "{:?}", t.elapsed());
    }

    #[test]
    fn html_character_references() {
        for (l, h) in [
            ("dec", "rrn 900101&#45;1234567"),
            ("hex", "rrn 900101&#x2d;1234567"),
            ("hex-upper", "rrn 900101&#X2D;1234567"),
            ("named", "rrn 900101&minus;1234567"),
            ("c1-endash", "rrn 900101&#150;1234567"),
            ("shy-legacy", "rrn 900101&shy-1234567"),
            ("digits", "rrn &#57;&#48;0101-1234567"),
            ("attr", "주민등록번호 <input value=900101&#45;1234567>"),
        ] {
            let raw = format!("Content-Type: text/html\r\n\r\n{h}\r\n");
            assert_rrn(l, raw.as_bytes(), Some("본문"));
        }
        assert_eq!(decode_entities("&#150;&AMP;&ltx"), "\u{2013}&<x");
    }

    /// Everything in a page is read, wherever it stands.
    #[test]
    fn html_hides_nothing() {
        for h in [
            "<p>a</p x 900101-1234567>",
            "<900101-1234567>",
            "<x900101-1234567>",
            "<x 900101-1234567>",
            "<b>900101-<script>if (a < 1) b()</script>1234567",
            "900101-<style>p > a {}</STYLE >1234567",
            "<script>x = \"<!--\"; y = '900101-1234567'</script>",
            "<script>900101-1234567</scripts>",
            "<style>900101-1234567",
        ] {
            let raw = format!("From: a@x\r\nContent-Type: text/html\r\n\r\n{h}\r\n");
            assert!(has_rrn(raw.as_bytes(), None), "{h}");
        }
    }

    #[test]
    fn html_rules_apply_to_attachments_and_nested_messages() {
        let h = "<html><!-->rrn 900101-1234567</html>";
        for head in [
            "Content-Type: text/html; name=a.html",
            "Content-Type: application/octet-stream; name=a.htm",
            "Content-Type: text/plain; name=a.html",
        ] {
            let raw = with_attachment(&format!("{head}\r\nContent-Disposition: attachment"), h);
            assert!(has_rrn(&raw, None), "{head}");
        }
        let inner = String::from(
            "From: a@b.c\r\nSubject: fwd\r\nMIME-Version: 1.0\r\n\
Content-Type: text/html\r\n\r\n<p>hi</p><input value=900101-1234567> 주민등록번호\r\n",
        );
        for (head, cte, body) in [
            ("Content-Type: message/rfc822", "7bit", inner.clone()),
            (
                "Content-Type: application/octet-stream; name=fwd.eml",
                "base64",
                b64(inner.as_bytes()),
            ),
        ] {
            let raw = with_attachment(
                &format!("{head}\r\nContent-Transfer-Encoding: {cte}"),
                &body,
            );
            assert!(has_rrn(&raw, None), "{head}");
        }
        // An .html member of a zip.
        let z = super::super::extract::tests::build_zip(&[("x/a.html", h.as_bytes())]);
        let raw = with_attachment(
            "Content-Type: application/zip; name=a.zip\r\nContent-Transfer-Encoding: base64",
            &b64(&z),
        );
        assert!(has_rrn(&raw, None), "zip html");
    }

    #[test]
    fn format_flowed_delsp_is_unwrapped() {
        let raw = b"Content-Type: text/plain; charset=utf-8; format=flowed; delsp=yes\r\n\r\n\
rrn 900101-123 \r\n4567\r\n";
        assert_rrn("delsp", raw, Some("본문"));
        let raw = b"Content-Type: text/plain; format=\"Flowed\"; DelSp=\"yes\"\r\n\r\n\
> rrn 900101- \r\n> 1234 \r\n>567\r\n";
        assert_rrn("delsp quoted", raw, Some("본문"));
        // Without format=flowed quoted lines stay apart.
        let raw = b"Content-Type: text/plain; charset=utf-8; delsp=yes\r\n\r\n\
> rrn 900101- \r\n> 1234 \r\n>567\r\n";
        assert!(!has_rrn(raw, None));
        use crate::mimeproc::unflow;
        assert_eq!(unflow("a \r\nb\r\n-- \r\nsig", false), "a b\n-- \nsig\n");
        assert_eq!(unflow("a \r\nb\r\n", true), "ab\n\n");
        assert_eq!(unflow(">a \r\n>>b\r\n", true), "a\nb\n\n");
        assert_eq!(unflow(" From x", false), "From x\n");
    }

    #[test]
    fn uuencode_transfer_encoding_is_a_named_file() {
        // "rrn 900101-1234567" uuencoded, saved as a.csv.
        let uu = "begin 644 a.csv\r\n2<G)N(#DP,#$P,2TQ,C,T-38W\r\n`\r\nend\r\n";
        for ct in ["application/octet-stream", "text/plain"] {
            let raw = format!(
                "Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
Content-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: {ct}\r\n\
Content-Transfer-Encoding: x-uuencode\r\n\r\n{uu}--B--\r\n"
            );
            assert_rrn(ct, raw.as_bytes(), Some("첨부 a.csv"));
        }
        // A zip inside: unpacked like any attachment.
        let z = super::super::extract::tests::build_zip(&[("a.txt", b"rrn 900101-1234567")]);
        let mut uu = String::from("begin 644 a.zip\r\n");
        for c in z.chunks(45) {
            let mut line = vec![b' ' + c.len() as u8];
            for t in c.chunks(3) {
                let t = [t[0], *t.get(1).unwrap_or(&0), *t.get(2).unwrap_or(&0)];
                for v in [
                    t[0] >> 2,
                    (t[0] << 4 | t[1] >> 4) & 63,
                    (t[1] << 2 | t[2] >> 6) & 63,
                    t[2] & 63,
                ] {
                    line.push(if v == 0 { b'`' } else { b' ' + v });
                }
            }
            uu.push_str(&String::from_utf8(line).unwrap());
            uu.push_str("\r\n");
        }
        uu.push_str("`\r\nend\r\n");
        let raw = format!(
            "Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: x-uue\r\n\r\n{uu}"
        );
        let r = s().scan_message(raw.as_bytes());
        assert!(
            r.findings
                .iter()
                .any(|f| f.detector == "kr_rrn" && f.location.contains("a.zip")),
            "{:?}",
            r.findings
        );
    }
}
