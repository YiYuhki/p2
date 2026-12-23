//! Compiles detector patterns with the meaning Go's regexp package gives them.
//!
//! Rules are written for RE2 syntax, which the regex crate mostly shares. The
//! differences are silent: `\d \w \s \b` are ASCII in Go, `[a&&b]` and `--` in a
//! class are plain characters, `\Q..\E`, `A{,3}` and `[[]` are accepted. So a
//! pattern is parsed here by Go's rules (regexp/syntax/parse.go) and written
//! anew in a form the crate has only one reading of. What Go refuses is
//! refused, with the same words.

use std::fmt::Write;
use std::iter::Peekable;
use std::str::Chars;

use regex::{Regex, RegexBuilder};

/// Scripts Go knows by name (those of two words it does not find).
const SCRIPTS: &str =
    "Adlam Ahom Arabic Armenian Avestan Balinese Bamum Batak Bengali Bhaiksuki Bopomofo \
    Brahmi Braille Buginese Buhid Carian Chakma Cham Cherokee Chorasmian Common Coptic \
    Cuneiform Cypriot Cyrillic Deseret Devanagari Dogra Duployan Elbasan Elymaic Ethiopic \
    Georgian Glagolitic Gothic Grantha Greek Gujarati Gurmukhi Han Hangul Hanunoo Hatran \
    Hebrew Hiragana Inherited Javanese Kaithi Kannada Katakana Kawi Kharoshthi Khmer Khojki \
    Khudawadi Lao Latin Lepcha Limbu Lisu Lycian Lydian Mahajani Makasar Malayalam Mandaic \
    Manichaean Marchen Medefaidrin Miao Modi Mongolian Mro Multani Myanmar Nabataean \
    Nandinagari Newa Nko Nushu Ogham Oriya Osage Osmanya Palmyrene Phoenician Rejang Runic \
    Samaritan Saurashtra Sharada Shavian Siddham Sinhala Sogdian Soyombo Sundanese Syriac \
    Tagalog Tagbanwa Takri Tamil Tangsa Tangut Telugu Thaana Thai Tibetan Tifinagh Tirhuta \
    Toto Ugaritic Vai Vithkuqi Wancho Yezidi Yi";

/// Other names of general categories.
const CATEGORIES: &str =
    "Casedletter=LC Closepunctuation=Pe Cntrl=Cc Combiningmark=M Connectorpunctuation=Pc \
    Control=Cc Currencysymbol=Sc Dashpunctuation=Pd Decimalnumber=Nd Digit=Nd \
    Enclosingmark=Me Finalpunctuation=Pf Format=Cf Initialpunctuation=Pi Letter=L \
    Letternumber=Nl Lineseparator=Zl Lowercaseletter=Ll Mark=M Mathsymbol=Sm \
    Modifierletter=Lm Modifiersymbol=Sk Nonspacingmark=Mn Number=N Openpunctuation=Ps \
    Other=C Otherletter=Lo Othernumber=No Otherpunctuation=Po Othersymbol=So \
    Paragraphseparator=Zp Privateuse=Co Punct=P Punctuation=P Separator=Z Spaceseparator=Zs \
    Spacingmark=Mc Surrogate=Cs Symbol=S Titlecaseletter=Lt Unassigned=Cn Uppercaseletter=Lu";

/// Compiles a pattern.
pub(super) fn compile(pattern: &str) -> Result<Regex, String> {
    let ours = translate(pattern)?;
    RegexBuilder::new(&ours)
        .nest_limit(4 * MAX_HEIGHT as u32)
        .size_limit(64 << 20)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => bad("expression too large", pattern),
            _ => format!("cannot be used here: {pattern:?}"),
        })
}

fn bad(code: &str, what: &str) -> String {
    format!("error parsing regexp: {code}: `{what}`")
}

const MISSING_ARGUMENT: &str = "missing argument to repetition operator";
const BAD_REPEAT: &str = "invalid nested repetition operator";
const BAD_COUNT: &str = "invalid repeat count";
const BAD_ESCAPE: &str = "invalid escape sequence";
const BAD_RANGE: &str = "invalid character class range";

/// Expressions nested deeper are refused.
const MAX_HEIGHT: usize = 200;
/// How often the innermost thing may be repeated, by all that repeats it.
const MAX_REPEAT: u64 = 1000;

#[derive(Clone, Copy)]
struct Flags {
    fold: bool,
    multi_line: bool,
    dot_nl: bool,
    swap_greed: bool,
}

/// A translated part.
struct Node {
    src: String,
    height: usize,
    /// How often it repeats what is in it.
    repeats: u64,
}

/// A group (or the whole) that is being read.
struct Open {
    done: Vec<Node>,
    current: Vec<Node>,
    capture: bool,
    /// Those to return to.
    flags: Flags,
}

struct Parser<'a> {
    rest: &'a str,
    flags: Flags,
    open: Vec<Open>,
}

/// The pattern in the syntax of the regex crate.
fn translate(pattern: &str) -> Result<String, String> {
    let flags = Flags {
        fold: false,
        multi_line: false,
        dot_nl: false,
        swap_greed: false,
    };
    let mut p = Parser {
        rest: pattern,
        flags,
        open: Vec::new(),
    };
    p.enter(false, flags);
    p.run(pattern)?;
    match (p.open.pop(), p.open.is_empty()) {
        (Some(whole), true) => Ok(whole.close()?.src),
        _ => Err(bad("missing closing )", pattern)),
    }
}

impl Open {
    fn close(mut self) -> Result<Node, String> {
        self.bar();
        let height = self.done.iter().map(|n| n.height).max().unwrap_or(0) + 1;
        if height > MAX_HEIGHT {
            return Err("error parsing regexp: expression nests too deeply".into());
        }
        let all: Vec<&str> = self.done.iter().map(|n| n.src.as_str()).collect();
        let open = if self.capture { "(" } else { "(?:" };
        Ok(Node {
            src: format!("{open}{})", all.join("|")),
            height,
            repeats: self.done.iter().map(|n| n.repeats).max().unwrap_or(1),
        })
    }

    /// Ends an alternative.
    fn bar(&mut self) {
        let parts = std::mem::take(&mut self.current);
        self.done.push(Node {
            height: parts.iter().map(|n| n.height).max().unwrap_or(0),
            repeats: parts.iter().map(|n| n.repeats).max().unwrap_or(1),
            src: parts.into_iter().map(|n| n.src).collect(),
        });
    }
}

/// `c` as itself, also in a class.
fn literal(out: &mut String, c: u32) {
    // (Writing to a string does not fail.)
    let _ = write!(out, r"\x{{{c:X}}}");
}

/// Matches nothing.
const NOTHING: &str = r"[^\x{0}-\x{10FFFF}]";

/// Adds the characters from `lo` to `hi` to a class: all but surrogates, which
/// no text holds.
fn range(out: &mut String, lo: u32, hi: u32) {
    for (lo, hi) in [(lo, hi.min(0xD7FF)), (lo.max(0xE000), hi)] {
        if lo <= hi {
            literal(out, lo);
            out.push('-');
            literal(out, hi);
        }
    }
}

/// The characters of a class like \d (without its negation).
fn perl_class(c: char) -> Option<&'static str> {
    Some(match c.to_ascii_lowercase() {
        'd' => "0-9",
        's' => r"\t\n\x0C\r\x20",
        'w' => "0-9A-Za-z_",
        _ => return None,
    })
}

fn posix_class(name: &str) -> Option<&'static str> {
    Some(match name {
        "alnum" => "0-9A-Za-z",
        "alpha" => "A-Za-z",
        "ascii" => r"\x00-\x7F",
        "blank" => r"\t\x20",
        "cntrl" => r"\x00-\x1F\x7F",
        "digit" => "0-9",
        "graph" => r"\x21-\x7E",
        "lower" => "a-z",
        "print" => r"\x20-\x7E",
        "punct" => r"\x21-\x2F\x3A-\x40\x5B-\x60\x7B-\x7E",
        "space" => r"\t\n\x0B\x0C\r\x20",
        "upper" => "A-Z",
        "word" => "0-9A-Za-z_",
        "xdigit" => "0-9A-Fa-f",
        _ => return None,
    })
}

/// What \p{name} stands for: the inside of a class, and whether it is negated.
fn unicode_class(name: &str) -> Option<(String, bool)> {
    let mut key: String = name.chars().filter(|c| !"_- ".contains(*c)).collect();
    key.make_ascii_lowercase();
    if let Some(first) = key.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let alias = CATEGORIES.split(' ').filter_map(|a| a.split_once('='));
    let known = |c: &&str| c.eq_ignore_ascii_case(&key);
    let category = alias
        .clone()
        .find(|(n, _)| *n == key)
        .map(|(_, c)| c)
        .or_else(|| alias.map(|(_, c)| c).chain(["C", "P", "Z"]).find(known));
    Some(match key.as_str() {
        "Any" => (r"\x{0}-\x{10FFFF}".into(), false),
        "Ascii" => (r"\x00-\x7F".into(), false),
        "Assigned" => (r"\p{Cn}".into(), true),
        _ => match category {
            Some("Cs") => (String::new(), false),
            Some(c) => (format!(r"\p{{{c}}}"), false),
            None if SCRIPTS.split(' ').any(|s| s == key) => (format!(r"\p{{sc={key}}}"), false),
            None => return None,
        },
    })
}

/// A class in a class.
fn class(inside: &str, negated: bool) -> String {
    match (inside, negated) {
        ("", false) => NOTHING.into(),
        ("", true) => r"[\x{0}-\x{10FFFF}]".into(),
        (s, false) => format!("[{s}]"),
        (s, true) => format!("[^{s}]"),
    }
}

impl<'a> Parser<'a> {
    fn enter(&mut self, capture: bool, flags: Flags) {
        self.open.push(Open {
            done: Vec::new(),
            current: Vec::new(),
            capture,
            flags,
        });
    }

    fn push(&mut self, src: String) {
        // (A pattern starts with an open group, which only the end closes.)
        if let Some(o) = self.open.last_mut() {
            o.current.push(Node {
                src,
                height: 1,
                repeats: 1,
            });
        }
    }

    /// Adds what upper and lower case are the same for if the flag says so.
    fn push_folding(&mut self, src: &str) {
        self.push(if self.flags.fold {
            format!("(?i:{src})")
        } else {
            src.into()
        });
    }

    fn literal(&mut self, c: u32) {
        let mut s = String::new();
        if (0xD800..0xE000).contains(&c) {
            s.push_str(NOTHING);
        } else {
            literal(&mut s, c);
        }
        self.push_folding(&s);
    }

    /// Drops the text before `to` (what follows), and returns it.
    fn used(&mut self, from: &'a str, to: &Peekable<Chars<'a>>) -> &'a str {
        let left: usize = to.clone().map(char::len_utf8).sum();
        self.rest = &from[from.len() - left..];
        &from[..from.len() - left]
    }

    fn run(&mut self, pattern: &'a str) -> Result<(), String> {
        // The repetition right before, with what follows it.
        let mut last: Option<&str> = None;
        while let Some(c) = self.rest.chars().next() {
            let before = self.rest;
            let after = &before[c.len_utf8()..];
            self.rest = after;
            let mut repeated = None;
            match c {
                '(' if after.starts_with('?') => self.group(before)?,
                '(' => self.enter(true, self.flags),
                '|' => {
                    if let Some(o) = self.open.last_mut() {
                        o.bar();
                    }
                }
                ')' => {
                    if self.open.len() < 2 {
                        return Err(bad("unexpected )", pattern));
                    }
                    if let (Some(o), n) = (self.open.pop(), self.open.len()) {
                        self.flags = o.flags;
                        let node = o.close()?;
                        self.open[n - 1].current.push(node);
                    }
                }
                '^' if self.flags.multi_line => self.push("(?m:^)".into()),
                '^' => self.push(r"\A".into()),
                '$' if self.flags.multi_line => self.push("(?m:$)".into()),
                '$' => self.push(r"\z".into()),
                '.' if self.flags.dot_nl => self.push(class("", true)),
                '.' => self.push(r"[^\n]".into()),
                '[' => self.class(before)?,
                '*' | '+' | '?' => {
                    let (min, max) = match c {
                        '*' => (0, None),
                        '+' => (1, None),
                        _ => (0, Some(1)),
                    };
                    self.repeat(c.to_string(), min, max, before, last)?;
                    repeated = Some(before);
                }
                '{' => match counts(after) {
                    None => self.literal(c.into()),
                    Some((min, max, rest)) => {
                        self.rest = rest;
                        let too_many = |n: &u64| *n > MAX_REPEAT;
                        if too_many(&min) || max.is_some_and(|m| too_many(&m) || min > m) {
                            let op = &before[..before.len() - rest.len()];
                            return Err(bad(BAD_COUNT, op));
                        }
                        let op = match max {
                            Some(m) => format!("{{{min},{m}}}"),
                            None => format!("{{{min},}}"),
                        };
                        self.repeat(op, min, max, before, last)?;
                        repeated = Some(before);
                    }
                },
                '\\' => self.escape(before)?,
                c => self.literal(c.into()),
            }
            last = repeated;
        }
        Ok(())
    }

    /// Repeats the last part.
    fn repeat(
        &mut self,
        mut op: String,
        min: u64,
        max: Option<u64>,
        before: &str,
        last: Option<&str>,
    ) -> Result<(), String> {
        let lazy = self.rest.strip_prefix('?');
        self.rest = lazy.unwrap_or(self.rest);
        if let Some(last) = last {
            let ops = &last[..last.len() - self.rest.len()];
            return Err(bad(BAD_REPEAT, ops));
        }
        let what = &before[..before.len() - self.rest.len()];
        let node = self.open.last_mut().and_then(|o| o.current.last_mut());
        let node = node.ok_or_else(|| bad(MISSING_ARGUMENT, what))?;
        if lazy.is_some() != self.flags.swap_greed {
            op.push('?');
        }
        node.src = format!("(?:{}){op}", node.src);
        node.height += 1;
        if node.height > MAX_HEIGHT {
            return Err("error parsing regexp: expression nests too deeply".into());
        }
        if op.starts_with('{') {
            node.repeats *= max.unwrap_or(min).max(1);
            if max == Some(0) {
                node.repeats = 1;
            }
            if node.repeats > MAX_REPEAT && (min >= 2 || max.is_some_and(|m| m >= 2)) {
                return Err(bad(BAD_COUNT, what));
            }
        }
        Ok(())
    }

    /// "(?": a named group, or flags with or without a group.
    fn group(&mut self, before: &'a str) -> Result<(), String> {
        let name = before
            .strip_prefix("(?P<")
            .or_else(|| before.strip_prefix("(?<"));
        if let Some(name) = name {
            const BAD_NAME: &str = "invalid named capture";
            let (name, rest) = name.split_once('>').ok_or_else(|| bad(BAD_NAME, before))?;
            let word = |c: char| c == '_' || c.is_ascii_alphanumeric();
            if name.is_empty() || !name.chars().all(word) {
                return Err(bad(BAD_NAME, &before[..before.len() - rest.len()]));
            }
            // (Names are not used, and may start with a digit.)
            self.rest = rest;
            self.enter(true, self.flags);
            return Ok(());
        }
        let mut flags = self.flags;
        let mut on = true;
        let mut saw = false;
        let mut s = before[2..].chars().peekable();
        while let Some(c) = s.next() {
            match c {
                'i' => flags.fold = on,
                'm' => flags.multi_line = on,
                's' => flags.dot_nl = on,
                'U' => flags.swap_greed = on,
                '-' if on => {
                    (on, saw) = (false, false);
                    continue;
                }
                ':' | ')' if on || saw => {
                    self.used(before, &s);
                    if c == ':' {
                        self.enter(false, self.flags);
                    }
                    self.flags = flags;
                    return Ok(());
                }
                _ => break,
            }
            saw = true;
        }
        let what = self.used(before, &s);
        Err(bad("invalid or unsupported Perl syntax", what))
    }

    /// A backslash outside a class.
    fn escape(&mut self, before: &'a str) -> Result<(), String> {
        let c = self.rest.chars().next();
        let after = self.rest.get(1..).unwrap_or("");
        let simple = match c {
            Some('A') => r"\A",
            Some('z') => r"\z",
            Some('b') => r"(?-u:\b)",
            Some('B') => r"(?-u:\B)",
            Some('Q') => {
                let (text, rest) = after.split_once(r"\E").unwrap_or((after, ""));
                self.rest = rest;
                text.chars().for_each(|c| self.literal(c.into()));
                return Ok(());
            }
            _ => {
                self.rest = before;
                if let Some(s) = self.class_escape()? {
                    self.push_folding(&s);
                } else {
                    let c = self.char_escape()?;
                    self.literal(c);
                }
                return Ok(());
            }
        };
        self.rest = after;
        self.push(simple.into());
        Ok(())
    }

    /// A class like \d, \pL or \p{Greek} at the start of the rest.
    fn class_escape(&mut self) -> Result<Option<String>, String> {
        let all = self.rest;
        let mut s = all.chars().peekable();
        let (Some('\\'), Some(c)) = (s.next(), s.next()) else {
            return Ok(None);
        };
        if let Some(inside) = perl_class(c) {
            self.used(all, &s);
            return Ok(Some(class(inside, c.is_ascii_uppercase())));
        }
        if !matches!(c, 'p' | 'P') {
            return Ok(None);
        }
        let first = s.next().ok_or_else(|| bad(BAD_RANGE, all))?;
        let name = if first == '{' {
            let (name, rest) = all[3..]
                .split_once('}')
                .ok_or_else(|| bad(BAD_RANGE, all))?;
            self.rest = rest;
            name
        } else {
            &self.used(all, &s)[2..]
        };
        let bare = name.strip_prefix('^');
        let negated = (c == 'P') != bare.is_some();
        let (inside, not) = unicode_class(bare.unwrap_or(name))
            .ok_or_else(|| bad(BAD_RANGE, &all[..all.len() - self.rest.len()]))?;
        Ok(Some(class(&inside, not != negated)))
    }

    /// The character a backslash at the start of the rest stands for.
    fn char_escape(&mut self) -> Result<u32, String> {
        let all = self.rest;
        let mut s = all.chars().peekable();
        s.next();
        let Some(c) = s.next() else {
            return Err("error parsing regexp: trailing backslash at end of expression: ``".into());
        };
        let octal = |s: &mut Peekable<Chars<'a>>| s.next_if(|c| matches!(c, '0'..='7'));
        let value = match c {
            'a' => Some(7),
            'f' => Some(0xC),
            'n' => Some(0xA),
            'r' => Some(0xD),
            't' => Some(9),
            'v' => Some(0xB),
            '0'..='7' => {
                let mut r = c as u32 - '0' as u32;
                let mut n = 0;
                while let Some(d) = (n < 2).then(|| octal(&mut s)).flatten() {
                    r = r * 8 + d as u32 - '0' as u32;
                    n += 1;
                }
                // One digit but 0 is a reference to a group: not supported.
                (c == '0' || n > 0).then_some(r)
            }
            'x' => match s.next() {
                Some('{') => {
                    let mut r = None;
                    loop {
                        match s.next().map(|c| (c, c.to_digit(16))) {
                            Some(('}', _)) => break r,
                            Some((_, Some(d))) => {
                                let n = r.unwrap_or(0) * 16 + d;
                                if n > char::MAX as u32 {
                                    break None;
                                }
                                r = Some(n);
                            }
                            _ => break None,
                        }
                    }
                }
                Some(a) => {
                    let b = s.next().and_then(|b| b.to_digit(16));
                    a.to_digit(16).zip(b).map(|(a, b)| a * 16 + b)
                }
                None => None,
            },
            c if c.is_ascii() && !c.is_ascii_alphanumeric() => Some(c as u32),
            _ => None,
        };
        let what = self.used(all, &s);
        value.ok_or_else(|| bad(BAD_ESCAPE, what))
    }

    /// A character in a class.
    fn class_char(&mut self, whole: &str) -> Result<u32, String> {
        let c = self.rest.chars().next();
        let c = c.ok_or_else(|| bad("missing closing ]", whole))?;
        if c == '\\' {
            return self.char_escape();
        }
        self.rest = &self.rest[c.len_utf8()..];
        Ok(c.into())
    }

    /// A class; `whole` starts with its "[".
    fn class(&mut self, whole: &'a str) -> Result<(), String> {
        let negated = self.rest.strip_prefix('^');
        self.rest = negated.unwrap_or(self.rest);
        let mut inside = String::new();
        let mut first = true;
        while first || !self.rest.starts_with(']') {
            first = false;
            if let Some((name, rest)) = self
                .rest
                .strip_prefix("[:")
                .and_then(|s| s.split_once(":]"))
            {
                let bare = name.strip_prefix('^');
                let set = posix_class(bare.unwrap_or(name))
                    .ok_or_else(|| bad(BAD_RANGE, &format!("[:{name}:]")))?;
                self.rest = rest;
                inside.push_str(&class(set, bare.is_some()));
                continue;
            }
            if let Some(s) = self.class_escape()? {
                inside.push_str(&s);
                continue;
            }
            let start = self.rest;
            let lo = self.class_char(whole)?;
            let mut hi = lo;
            // ("[a-]" is an a or a hyphen.)
            let to = self.rest.strip_prefix('-');
            if let Some(to) = to.filter(|t| !t.is_empty() && !t.starts_with(']')) {
                self.rest = to;
                hi = self.class_char(whole)?;
                if hi < lo {
                    let what = &start[..start.len() - self.rest.len()];
                    return Err(bad(BAD_RANGE, what));
                }
            }
            range(&mut inside, lo, hi);
        }
        self.rest = &self.rest[1..];
        self.push_folding(&class(&inside, negated.is_some()));
        Ok(())
    }
}

/// The numbers of "{2}", "{2,}" or "{2,3}" after its brace, and what follows;
/// None if the brace is an ordinary character.
fn counts(s: &str) -> Option<(u64, Option<u64>, &str)> {
    let int = |s: &'_ str| -> Option<(u64, usize)> {
        let n = s.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 || n > 1 && s.starts_with('0') {
            return None;
        }
        Some((s[..n].parse().unwrap_or(u64::MAX), n))
    };
    let (min, n) = int(s)?;
    let s = &s[n..];
    let (max, s) = match s.strip_prefix(',') {
        None => (Some(min), s),
        Some(s) if s.starts_with('}') => (None, s),
        Some(s) => {
            let (max, n) = int(s)?;
            (Some(max), &s[n..])
        }
    };
    Some((min, max, s.strip_prefix('}')?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_mean_what_they_do_in_go() {
        // Pattern, text, the matches.
        let cases: &[(&str, &str, &[&str])] = &[
            (
                r"\bORION-\d{3}\b",
                "ORION-123을 사내ORION-456",
                &["ORION-123", "ORION-456"],
            ),
            (r"\d+", "٣4", &["4"]),
            (r"\s", "a\u{A0}\u{0B} ", &[" "]),
            (r"\w+", "사번ab_1번", &["ab_1"]),
            (r"\Qa.b*\E+", "a.b**", &["a.b**"]),
            ("A{,3}", "AA{,3}", &["A{,3}"]),
            ("PRJ{x", "PRJ{x", &["PRJ{x"]),
            ("[[]a", "[a", &["[a"]),
            (r"[\d-x]+", "1-x", &["1-x"]),
            ("[a&&b]+", "a&b", &["a&b"]),
            ("[a--b]+", "a", &[]),
            ("[+--b]+", "+,-b", &["+,-b"]),
            ("[a~~b]+", "a~b", &["a~b"]),
            ("a(?i)b|c", "aB C", &["aB", "C"]),
            ("(?U)a+", "aaa", &["a", "a", "a"]),
            (r"(?i)k\w", "\u{212A}\u{17F}", &["\u{212A}\u{17F}"]),
            (r"\Bn", "번n nn", &["n"]),
            ("(?<1a>x)", "x", &["x"]),
            (r"\p{Hangul}+", "a한글b", &["한글"]),
            (r"[^\P{L}a]+", "ab한1", &["b한"]),
        ];
        for (p, text, want) in cases {
            if *p == "[a--b]+" {
                assert!(compile(p).is_err()); // from a to -
                continue;
            }
            let re = compile(p).unwrap_or_else(|e| panic!("{p}: {e}"));
            let got: Vec<&str> = re.find_iter(text).map(|m| m.as_str()).collect();
            assert_eq!(&got, want, "{p} -> {}", re.as_str());
        }
        for (p, why) in [
            ("a**", "invalid nested repetition operator: `**`"),
            ("a|*", "missing argument to repetition operator: `*`"),
            ("(a", "missing closing ): `(a`"),
            ("a)", "unexpected ): `a)`"),
            ("[a", "missing closing ]: `[a`"),
            (r"\1", r"invalid escape sequence: `\1`"),
            ("(?=a)", "invalid or unsupported Perl syntax: `(?=`"),
            ("(?x)a", "invalid or unsupported Perl syntax: `(?x`"),
            ("a{1001}", "invalid repeat count: `{1001}`"),
            (
                r"\p{Alphabetic}",
                r"invalid character class range: `\p{Alphabetic}`",
            ),
            (r"\", "trailing backslash at end of expression: ``"),
        ] {
            assert_eq!(
                compile(p).unwrap_err(),
                format!("error parsing regexp: {why}")
            );
        }
    }

    #[derive(serde::Deserialize)]
    struct Go {
        texts: Vec<String>,
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        pattern: String,
        #[serde(default)]
        error: String,
        #[serde(default)]
        groups: usize,
        /// For each text the ranges of the matches, and of their first group.
        #[serde(default)]
        matches: Vec<Vec<String>>,
    }

    /// A thousand patterns that Go's regexp compiled and matched, or refused.
    #[test]
    fn same_as_go() {
        let own = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/dlp/patterns.json");
        let file = std::env::var("DLP_PATTERNS").unwrap_or(own.into());
        let go: Go = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert!(go.cases.len() > 900);
        let mut failed = Vec::new();
        for c in &go.cases {
            let re = match compile(&c.pattern) {
                Ok(re) => re,
                Err(e) => {
                    if e != c.error {
                        failed.push(format!("{:?}: {e}, Go: {:?}", c.pattern, c.error));
                    }
                    continue;
                }
            };
            if !c.error.is_empty() || re.captures_len() != c.groups + 1 {
                failed.push(format!("{:?}: accepted, Go: {:?}", c.pattern, c.error));
                continue;
            }
            for (t, want) in go.texts.iter().zip(&c.matches) {
                let got: Vec<String> = re
                    .captures_iter(t)
                    .map(|m| {
                        let whole = m.get(0).unwrap();
                        let mut s = format!("{}-{}", whole.start(), whole.end());
                        if c.groups > 0 {
                            let g = m
                                .get(1)
                                .map_or("-1--1".into(), |g| format!("{}-{}", g.start(), g.end()));
                            s = format!("{s} {g}");
                        }
                        s
                    })
                    .collect();
                if &got != want {
                    failed.push(format!(
                        "{:?} ({}) on {t:?}: {got:?}, Go: {want:?}",
                        c.pattern,
                        re.as_str()
                    ));
                    break;
                }
            }
        }
        let shown = failed[..failed.len().min(40)].join("\n");
        assert!(failed.is_empty(), "{} in all\n{shown}", failed.len());
    }
}
