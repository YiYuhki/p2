//! Reads the configuration's YAML the way Go's yaml.v3 decodes into typed
//! fields: the parser is the same (libyaml), a key without a value keeps the
//! default, text fields take any scalar as written (`password: 0123`), booleans
//! may be spelled yes/no/on/off, anchors and `<<` work, a key given twice is an
//! error and unknown keys are reported with their line. Nesting and what
//! anchors expand to are bounded: a slip in the file is an error at startup.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::rc::Rc;

use serde::de::value::StrDeserializer;
use serde::de::{DeserializeOwned, DeserializeSeed, Deserializer, IntoDeserializer, Visitor};
use serde::forward_to_deserialize_any;

#[derive(Debug)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
impl serde::de::Error for Error {
    fn custom<T: fmt::Display>(m: T) -> Self {
        Error(m.to_string())
    }
}

type Result<T> = std::result::Result<T, Error>;

/// Decodes `text`; also returns the unknown keys, as "a.b\[0\].c (line n)".
pub fn from_str<T: DeserializeOwned + Default>(text: &str) -> Result<(T, Vec<String>)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Some(root) = Loader::load(text)? else {
        return Ok((T::default(), Vec::new()));
    };
    if root.is_null() {
        return Ok((T::default(), Vec::new()));
    }
    let unknown = RefCell::default();
    let v = T::deserialize(De {
        node: &root,
        path: String::new(),
        unknown: &unknown,
    })?;
    Ok((v, unknown.into_inner()))
}

// ---- the document ----

struct Node {
    line: u64,
    tag: String,
    kind: Kind,
    /// Values in it, those behind anchors counted each time.
    size: usize,
}

/// Lists and mappings inside one another.
const MAX_DEPTH: usize = 64;
/// Values of the whole file, anchors expanded.
const MAX_VALUES: usize = 1_000_000;

enum Kind {
    Scalar {
        text: String,
        plain: bool,
    },
    Seq(Vec<Rc<Node>>),
    /// Without the merge keys: what they stand for is included.
    Map(Vec<(String, u64, Rc<Node>)>),
}

impl Node {
    fn is_null(&self) -> bool {
        match &self.kind {
            Kind::Scalar { text, plain } => {
                self.tag == "tag:yaml.org,2002:null"
                    || *plain
                        && self.tag.is_empty()
                        && matches!(text.as_str(), "" | "~" | "null" | "Null" | "NULL")
            }
            _ => false,
        }
    }

    fn what(&self) -> &'static str {
        match &self.kind {
            Kind::Scalar { .. } => "a single value",
            Kind::Seq(_) => "a list",
            Kind::Map(_) => "a mapping",
        }
    }

    fn fail<T>(&self, m: impl fmt::Display) -> Result<T> {
        Err(Error(format!("line {}: {m}", self.line)))
    }

    /// The text of an unquoted scalar, which may be a number or boolean.
    fn plain(&self) -> Option<&str> {
        match &self.kind {
            Kind::Scalar { text, plain: true } => Some(text),
            _ => None,
        }
    }
}

enum Event {
    Skip,
    End,
    Alias(String),
    Scalar(Node),
    SeqStart,
    MapStart,
    Close,
}

struct Next {
    event: Event,
    anchor: String,
    tag: String,
    line: u64,
}

struct Loader {
    parser: parser::Parser,
    anchors: HashMap<String, Rc<Node>>,
    /// Entries looked at for merges.
    merged: usize,
}

impl Loader {
    /// The first document (yaml.Unmarshal ignores others), if there is one.
    fn load(text: &str) -> Result<Option<Rc<Node>>> {
        let mut l = Loader {
            parser: parser::Parser::new(text),
            anchors: HashMap::new(),
            merged: 0,
        };
        loop {
            let n = l.parser.next()?;
            match n.event {
                Event::Skip => {}
                Event::End => return Ok(None),
                _ => return l.node(n, 0).map(Some),
            }
        }
    }

    fn node(&mut self, n: Next, depth: usize) -> Result<Rc<Node>> {
        let line = n.line;
        let bad = |m: String| Err(Error(format!("line {line}: {m}")));
        if depth > MAX_DEPTH {
            return bad(format!("nested more than {MAX_DEPTH} levels deep"));
        }
        let kind = match n.event {
            Event::Alias(a) => {
                return match self.anchors.get(&a) {
                    Some(n) => Ok(n.clone()),
                    None => bad(format!("unknown anchor '{a}'")),
                }
            }
            Event::Scalar(s) => s.kind,
            Event::SeqStart => {
                let mut v = Vec::new();
                loop {
                    let n = self.parser.next()?;
                    if matches!(n.event, Event::Close) {
                        break Kind::Seq(v);
                    }
                    v.push(self.node(n, depth + 1)?);
                }
            }
            Event::MapStart => {
                let mut v: Vec<(String, u64, Rc<Node>)> = Vec::new();
                let mut merge = Vec::new();
                let mut seen: HashMap<String, u64> = HashMap::new();
                loop {
                    let k = self.parser.next()?;
                    if matches!(k.event, Event::Close) {
                        break;
                    }
                    let k = self.node(k, depth + 1)?;
                    let Kind::Scalar { text, plain } = &k.kind else {
                        return k.fail("a key must be a single value");
                    };
                    let value = self.parser.next()?;
                    let value = self.node(value, depth + 1)?;
                    if *plain && text == "<<" {
                        merge.push(value);
                    } else if let Some(first) = seen.insert(text.clone(), k.line) {
                        return k.fail(format!("key {text:?} already set at line {first}"));
                    } else {
                        v.push((text.clone(), k.line, value));
                    }
                }
                for m in merge {
                    let maps = match &m.kind {
                        Kind::Seq(list) => list.clone(),
                        _ => vec![m.clone()],
                    };
                    for m in maps {
                        let Kind::Map(entries) = &m.kind else {
                            return m.fail("map merge requires a map or list of maps");
                        };
                        self.merged += entries.len();
                        if self.merged > MAX_VALUES {
                            return m.fail(format!("merges of more than {MAX_VALUES} values"));
                        }
                        for e in entries {
                            if !seen.contains_key(&e.0) {
                                seen.insert(e.0.clone(), e.1);
                                v.push(e.clone());
                            }
                        }
                    }
                }
                Kind::Map(v)
            }
            Event::Skip | Event::End | Event::Close => return bad("unexpected end".into()),
        };
        let size = match &kind {
            Kind::Scalar { .. } => 1,
            Kind::Seq(v) => v.iter().fold(1, |n, v| v.size.saturating_add(n)),
            Kind::Map(v) => v.iter().fold(1, |n, (.., v)| v.size.saturating_add(n)),
        };
        if size > MAX_VALUES {
            return bad(format!("anchors expand to more than {MAX_VALUES} values"));
        }
        let node = Rc::new(Node {
            line,
            tag: n.tag,
            kind,
            size,
        });
        if !n.anchor.is_empty() {
            self.anchors.insert(n.anchor, node.clone());
        }
        Ok(node)
    }
}

mod parser {
    //! The events of the libyaml parser (its translation to Rust has the
    //! interface of the C library).
    #![allow(unsafe_code)]

    use super::{Error, Event, Kind, Next, Node, Result};
    use std::ffi::CStr;
    use std::mem::MaybeUninit;
    #[allow(clippy::unsafe_removed_from_name)]
    use unsafe_libyaml_norway as sys;

    pub struct Parser {
        /// Boxed: the library keeps pointers into it.
        sys: Box<MaybeUninit<sys::yaml_parser_t>>,
        _input: Box<[u8]>,
    }

    impl Parser {
        pub fn new(text: &str) -> Self {
            let input: Box<[u8]> = text.as_bytes().into();
            let mut sys = Box::new(MaybeUninit::uninit());
            // SAFETY: the parser is initialized before anything else uses it
            // and deleted once, in `drop`. The input lives as long as the
            // parser and does not move (it is boxed).
            unsafe {
                let p = sys.as_mut_ptr();
                assert!(!sys::yaml_parser_initialize(p).fail, "out of memory");
                sys::yaml_parser_set_encoding(p, sys::YAML_UTF8_ENCODING);
                sys::yaml_parser_set_input_string(p, input.as_ptr(), input.len() as u64);
            }
            Parser { sys, _input: input }
        }

        pub fn next(&mut self) -> Result<Next> {
            let p = self.sys.as_mut_ptr();
            let mut event = MaybeUninit::<sys::yaml_event_t>::uninit();
            // SAFETY: the parser is initialized. A successful parse fills the
            // event, of which only the variant its type names is read; its
            // strings are copied before it is deleted. After a failed parse
            // the parser is not used again: the error ends the load.
            unsafe {
                if sys::yaml_parser_parse(p, event.as_mut_ptr()).fail {
                    let p = &*p;
                    let problem = text(p.problem.cast());
                    let line = p.problem_mark.line + 1;
                    return Err(Error(format!("line {line}: {problem}")));
                }
                let e = event.assume_init_mut();
                let (mut anchor, mut tag) = (String::new(), String::new());
                let line = e.start_mark.line + 1;
                let kind = match e.type_ {
                    sys::YAML_STREAM_END_EVENT => Event::End,
                    sys::YAML_ALIAS_EVENT => Event::Alias(text(e.data.alias.anchor)),
                    sys::YAML_SCALAR_EVENT => {
                        let s = &e.data.scalar;
                        (anchor, tag) = (text(s.anchor), text(s.tag));
                        let v = std::slice::from_raw_parts(s.value, s.length as usize);
                        Event::Scalar(Node {
                            line,
                            tag: String::new(),
                            size: 1,
                            kind: Kind::Scalar {
                                text: String::from_utf8_lossy(v).into_owned(),
                                plain: s.style == sys::YAML_PLAIN_SCALAR_STYLE,
                            },
                        })
                    }
                    sys::YAML_SEQUENCE_START_EVENT => {
                        let s = &e.data.sequence_start;
                        (anchor, tag) = (text(s.anchor), text(s.tag));
                        Event::SeqStart
                    }
                    sys::YAML_MAPPING_START_EVENT => {
                        let s = &e.data.mapping_start;
                        (anchor, tag) = (text(s.anchor), text(s.tag));
                        Event::MapStart
                    }
                    sys::YAML_SEQUENCE_END_EVENT | sys::YAML_MAPPING_END_EVENT => Event::Close,
                    _ => Event::Skip,
                };
                sys::yaml_event_delete(e);
                Ok(Next {
                    event: kind,
                    anchor,
                    tag,
                    line,
                })
            }
        }
    }

    impl Drop for Parser {
        fn drop(&mut self) {
            // SAFETY: initialized in `new`, deleted only here.
            unsafe { sys::yaml_parser_delete(self.sys.as_mut_ptr()) }
        }
    }

    /// A string of the library, "" for NULL.
    ///
    /// # Safety
    /// `s` is NULL or a NUL-terminated string.
    unsafe fn text(s: *const u8) -> String {
        if s.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(s.cast()) }
            .to_string_lossy()
            .into_owned()
    }
}

// ---- into typed fields ----

struct De<'a> {
    node: &'a Node,
    path: String,
    unknown: &'a RefCell<Vec<String>>,
}

enum Number {
    Int(i128),
    Float(f64),
}

/// A number as yaml.v3 resolves it (0x, 0o, 0b, a leading 0 for octal).
fn number(s: &str) -> Option<Number> {
    let first = s.bytes().next()?;
    if !(first.is_ascii_digit() || matches!(first, b'+' | b'-' | b'.')) {
        return None;
    }
    let plain = s.replace('_', "");
    let (neg, abs) = match plain.strip_prefix('-') {
        Some(a) => (true, a),
        None => (false, plain.strip_prefix('+').unwrap_or(&plain)),
    };
    let digits = |s: &str, radix| {
        let ok = !s.is_empty() && !s.starts_with(['+', '-']);
        ok.then(|| i128::from_str_radix(s, radix).ok()).flatten()
    };
    let lower = abs.to_ascii_lowercase();
    let int = if let Some(h) = lower.strip_prefix("0x") {
        digits(h, 16)
    } else if let Some(o) = lower.strip_prefix("0o") {
        digits(o, 8)
    } else if let Some(b) = lower.strip_prefix("0b") {
        digits(b, 2)
    } else if abs.len() > 1 && abs.starts_with('0') && digits(abs, 10).is_some() {
        digits(abs, 8)
    } else {
        digits(abs, 10)
    };
    if let Some(i) = int {
        return Some(Number::Int(if neg { -i } else { i }));
    }
    match abs {
        ".inf" | ".Inf" | ".INF" => {
            return Some(Number::Float(if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }))
        }
        _ => {}
    }
    let numeric = |c: u8| c.is_ascii_digit() || matches!(c, b'.' | b'e' | b'E' | b'+' | b'-');
    abs.bytes()
        .all(numeric)
        .then(|| plain.parse().ok())
        .flatten()
        .map(Number::Float)
}

impl<'a> De<'a> {
    fn int<'de, V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let n = match self.node.plain().and_then(number) {
            Some(Number::Int(i)) => i,
            // As yaml.v3: a float loses its fraction.
            Some(Number::Float(f)) if f.is_finite() => f as i128,
            _ => return self.wrong("a whole number"),
        };
        let r = match (i64::try_from(n), u64::try_from(n)) {
            (Ok(i), _) => v.visit_i64(i),
            (_, Ok(u)) => v.visit_u64(u),
            _ => return self.wrong("a whole number of 64 bits"),
        };
        self.context(r)
    }

    fn wrong<T>(&self, want: &str) -> Result<T> {
        let got = match &self.node.kind {
            // (The value may be a secret.)
            Kind::Scalar { .. } => "this value".into(),
            _ => self.node.what().to_string(),
        };
        self.node
            .fail(format!("{}: {got} is not {want}", self.path))
    }

    fn context<T>(&self, r: Result<T>) -> Result<T> {
        r.or_else(|e| match e.0.starts_with("line ") {
            true => Err(e),
            false => self.node.fail(format!("{}: {e}", self.path)),
        })
    }

    fn child(&self, node: &'a Node, path: String) -> De<'a> {
        De {
            node,
            path,
            unknown: self.unknown,
        }
    }

    fn map<'de, V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let Kind::Map(entries) = &self.node.kind else {
            return self.wrong("a mapping");
        };
        // A key without a value leaves the default.
        let entries = entries.iter().filter(|(.., v)| !v.is_null());
        v.visit_map(Entries {
            de: &self,
            entries: entries.collect::<Vec<_>>().into_iter(),
            value: None,
        })
    }
}

impl<'de> Deserializer<'de> for De<'_> {
    type Error = Error;

    /// For fields without a type of their own: none in the configuration.
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        match &self.node.kind {
            Kind::Scalar { .. } => self.deserialize_str(v),
            Kind::Seq(_) => self.deserialize_seq(v),
            Kind::Map(_) => self.map(v),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        match self.node.plain().unwrap_or("") {
            "true" | "True" | "TRUE" | "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => {
                v.visit_bool(true)
            }
            "false" | "False" | "FALSE" | "n" | "N" | "no" | "No" | "NO" | "off" | "Off"
            | "OFF" => v.visit_bool(false),
            _ => self.wrong("true or false"),
        }
    }

    fn deserialize_i32<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.int(v)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.int(v)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.int(v)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.int(v)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        match self.node.plain().and_then(number) {
            Some(Number::Int(i)) => v.visit_f64(i as f64),
            Some(Number::Float(f)) => v.visit_f64(f),
            None => self.wrong("a number"),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let Kind::Scalar { text, .. } = &self.node.kind else {
            return self.wrong("a single value");
        };
        let r = v.visit_str(text);
        self.context(r)
    }
    fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.deserialize_str(v)
    }

    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        if self.node.is_null() {
            return v.visit_none();
        }
        let (node, path, unknown) = (self.node, self.path.clone(), self.unknown);
        let r = v.visit_some(De {
            node,
            path,
            unknown,
        });
        self.context(r)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        let Kind::Seq(items) = &self.node.kind else {
            return self.wrong("a list");
        };
        v.visit_seq(Items {
            de: &self,
            items,
            next: 0,
        })
    }

    fn deserialize_map<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.map(v)
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value> {
        self.map(v)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        v: V,
    ) -> Result<V::Value> {
        v.visit_newtype_struct(self)
    }

    /// A struct skips the value of a key it does not have.
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value> {
        self.unknown.borrow_mut().push(self.path);
        v.visit_unit()
    }

    forward_to_deserialize_any! {
        i8 i16 i128 u8 u16 u128 f32 char bytes byte_buf unit unit_struct
        tuple tuple_struct enum identifier
    }
}

struct Items<'b, 'a> {
    de: &'b De<'a>,
    items: &'a [Rc<Node>],
    next: usize,
}

impl<'de> serde::de::SeqAccess<'de> for Items<'_, '_> {
    type Error = Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>> {
        // Go leaves out an entry without a value.
        while self.items.get(self.next).is_some_and(|n| n.is_null()) {
            self.next += 1;
        }
        let Some(n) = self.items.get(self.next) else {
            return Ok(None);
        };
        let path = format!("{}[{}]", self.de.path, self.next);
        self.next += 1;
        let r = seed.deserialize(self.de.child(n, path.clone()));
        self.de.child(n, path).context(r).map(Some)
    }
}

struct Entries<'b, 'a, I> {
    de: &'b De<'a>,
    entries: I,
    value: Option<&'a (String, u64, Rc<Node>)>,
}

impl<'de, 'a, I> serde::de::MapAccess<'de> for Entries<'_, 'a, I>
where
    I: Iterator<Item = &'a (String, u64, Rc<Node>)>,
{
    type Error = Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>> {
        self.value = self.entries.next();
        let Some((k, ..)) = self.value else {
            return Ok(None);
        };
        let key: StrDeserializer<'_, Error> = k.as_str().into_deserializer();
        seed.deserialize(key).map(Some)
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value> {
        let (k, line, node) = self.value.take().expect("a key before its value");
        let path = match self.de.path.as_str() {
            "" => k.clone(),
            p => format!("{p}.{k}"),
        };
        let known = self.de.unknown.borrow().len();
        let r = seed.deserialize(self.de.child(node, path.clone()));
        let v = self.de.child(node, path.clone()).context(r)?;
        // The key's line, not that of a value below it.
        if let Some(p) = self.de.unknown.borrow_mut().get_mut(known) {
            if *p == path {
                *p = format!("{path} (line {line})");
            }
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(default)]
    struct T {
        s: String,
        b: bool,
        i: i64,
        u: usize,
        f: f64,
        o: Option<bool>,
        list: Vec<String>,
        subs: Vec<Sub>,
        counts: std::collections::BTreeMap<String, usize>,
        sub: Sub,
    }

    #[derive(Debug, Deserialize, PartialEq, Clone)]
    #[serde(default)]
    struct Sub {
        a: String,
        n: i32,
    }

    impl Default for T {
        fn default() -> Self {
            T {
                s: "default".into(),
                b: true,
                i: 7,
                u: 8,
                f: 0.5,
                o: None,
                list: vec![],
                subs: vec![],
                counts: Default::default(),
                sub: Sub::default(),
            }
        }
    }

    impl Default for Sub {
        fn default() -> Self {
            Sub {
                a: "sub".into(),
                n: 3,
            }
        }
    }

    fn load(s: &str) -> T {
        let (t, unknown) = from_str(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        assert!(unknown.is_empty(), "{s}: {unknown:?}");
        t
    }

    #[test]
    fn keys_without_a_value_keep_the_default() {
        let all = "s:\nb: ~\ni: null\nu:\nf:\no:\nlist:\nsubs:\ncounts:\nsub:\n";
        for s in ["", "# nothing\n", "---\n", all, "sub:\n  a:\n  n: null\n"] {
            assert_eq!(load(s), T::default(), "{s}");
        }
        assert_eq!(load("s: ''").s, "");
        assert_eq!(load("s: 'null'").s, "null");
    }

    #[test]
    fn scalars() {
        for (y, want) in [
            ("s: 0123", "0123"),
            ("s: 1e3", "1e3"),
            ("s: true", "true"),
            ("s: \"a\\tb\"", "a\tb"),
            ("s: 'it''s'", "it's"),
            ("s: |\n  a\n  b\n", "a\nb\n"),
            ("s: a # comment", "a"),
        ] {
            assert_eq!(load(y).s, want, "{y}");
        }
        for v in ["false", "no", "No", "off", "n"] {
            assert!(!load(&format!("b: {v}")).b, "{v}");
        }
        for v in ["true", "YES", "on", "y"] {
            assert!(load(&format!("b: {v}\no: {v}")).o.unwrap(), "{v}");
        }
        for (v, want) in [
            ("-5", -5),
            ("+5", 5),
            ("0x1F", 31),
            ("0o17", 15),
            ("017", 15),
            ("0b11", 3),
            ("1_000", 1000),
            ("5e2", 500),
            ("2.9", 2),
        ] {
            assert_eq!(load(&format!("i: {v}")).i, want, "{v}");
        }
        assert_eq!(load("f: 3").f, 3.0);
        assert_eq!(load("f: .25").f, 0.25);
    }

    #[test]
    fn collections_anchors_and_merges() {
        let t = load(
            "list: [a, 1, yes]\ncounts: {x: 1, 2: 3}\nsubs:\n  - &one {a: x, n: 1}\n  - *one\n\
             \x20 - {<<: *one, n: 2}\n  - <<: [*one, {a: never}]\nsub: *one\n",
        );
        let sub = |a: &str, n| Sub { a: a.into(), n };
        assert_eq!(t.list, ["a", "1", "yes"]);
        assert_eq!(t.counts["2"], 3);
        assert_eq!(t.subs, [sub("x", 1), sub("x", 1), sub("x", 2), sub("x", 1)]);
        assert_eq!(t.sub, sub("x", 1));
    }

    #[test]
    fn errors_name_the_line() {
        for (y, want) in [
            (
                "s: x\nb: maybe",
                "line 2: b: this value is not true or false",
            ),
            ("b: 'true'", "line 1: b: this value is not true or false"),
            ("i: x", "line 1: i: this value is not a whole number"),
            ("\nu: -1", "line 2: u: invalid value"),
            ("sub: {n: 99999999999}", "line 1: sub.n: invalid value"),
            ("list: a", "line 1: list: this value is not a list"),
            ("sub: [a]", "line 1: sub: a list is not a mapping"),
            ("s: [a]", "line 1: s: a list is not a single value"),
            ("s: a\ns: b", "line 2: key \"s\" already set at line 1"),
            ("s: *x", "line 1: unknown anchor 'x'"),
            ("s: [a", "line 2: did not find expected ',' or ']'"),
            ("a: b: c", "line 1: mapping values are not allowed"),
        ] {
            let e = from_str::<T>(y).unwrap_err().to_string();
            assert!(e.starts_with(want), "{y}: {e}");
        }
    }

    #[test]
    fn nesting_and_anchors_are_bounded() {
        let e = |y: &str| from_str::<T>(y).unwrap_err().to_string();
        for n in [100, 100_000] {
            let y = format!("x: {}", "[".repeat(n));
            assert!(e(&y).contains("nested more than 64 levels"), "{}", e(&y));
            let y = "- ".repeat(n);
            assert!(e(&y).contains("nested more than 64 levels"), "{}", e(&y));
        }
        // Each list stands for ten times the one before.
        let mut y = "x0: &x0 [a, a, a, a, a, a, a, a, a, a]\n".to_string();
        for i in 1..30 {
            let refs = vec![format!("*x{}", i - 1); 10].join(", ");
            y.push_str(&format!("x{i}: &x{i} [{refs}]\n"));
        }
        let t0 = std::time::Instant::now();
        assert!(e(&y).starts_with("line 6: anchors expand to more than"));
        // The same through merges.
        let mut y = "x0: &x0 {k: v}\n".to_string();
        for i in 1..2000 {
            y.push_str(&format!(
                "x{i}: &x{i} {{<<: [*x{0}, *x{0}], k{i}: v}}\n",
                i - 1
            ));
        }
        assert!(e(&y).contains("merges of more than"), "{}", e(&y));
        assert!(t0.elapsed().as_secs() < 20);
    }

    #[test]
    fn unknown_keys() {
        let y = "x: 1\nsub:\n  a: b\n  y:\n    z: 1\nsubs:\n  - a: b\n  - q: 1\n";
        let (_, unknown) = from_str::<T>(y).unwrap();
        assert_eq!(
            unknown,
            ["x (line 1)", "sub.y (line 4)", "subs[1].q (line 8)"]
        );
    }
}
