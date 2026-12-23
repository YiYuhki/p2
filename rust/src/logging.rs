//! Writes `tracing` events in the format of Go's `slog.NewJSONHandler`, which
//! the Go gateway used: one JSON object per line on standard output with
//! `time` (local time, RFC 3339), `level` (`INFO`, `WARN`, `ERROR`), `msg` and
//! then the fields in the order given. Messages and field names are the Go ones
//! wherever the event is the same, so log searches keep working. The level is
//! INFO, as in Go. Only events of this program are written, not those of the
//! libraries it uses.
//!
//! Log errors with `err = %e`, lists of strings with `rcpt = ?list` (written as
//! an array) and durations with [`nanos`], as slog writes them.

use std::fmt::{self, Write as _};
use std::io::Write as _;

use serde_json::Value;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// A duration as slog writes a `time.Duration`.
pub fn nanos(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// Starts logging to standard output.
pub fn init() {
    let _ = tracing::subscriber::set_global_default(Slog { out: stdout });
}

fn stdout(line: &str) {
    // One write per line; a closed standard output must not stop the mail.
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.flush();
}

struct Slog {
    out: fn(&str),
}

impl Subscriber for Slog {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        let own = m.target().split("::").next() == Some("secmail");
        own && *m.level() <= Level::INFO
    }
    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::INFO)
    }
    fn event(&self, e: &Event<'_>) {
        let mut l = Line::default();
        e.record(&mut l);
        let time = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
        (self.out)(&format!(
            "{{\"time\":{},\"level\":\"{}\",\"msg\":{}{}}}\n",
            Value::from(time),
            e.metadata().level(),
            Value::from(l.msg),
            l.fields
        ));
    }
    // Spans are not used.
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[derive(Default)]
struct Line {
    msg: String,
    fields: String,
}

impl Line {
    fn add(&mut self, f: &Field, v: Value) {
        // (`r#type = ...` names the field "type".)
        let name = f.name().strip_prefix("r#").unwrap_or(f.name());
        let _ = write!(self.fields, ",{}:{v}", Value::from(name));
    }
}

impl Visit for Line {
    fn record_debug(&mut self, f: &Field, v: &dyn fmt::Debug) {
        let text = format!("{v:?}");
        if f.name() == "message" {
            self.msg = text;
        } else {
            let v = list(&text).unwrap_or_else(|| text.into());
            self.add(f, v);
        }
    }
    fn record_str(&mut self, f: &Field, v: &str) {
        if f.name() == "message" {
            self.msg = v.into();
        } else {
            self.add(f, v.into());
        }
    }
    fn record_i64(&mut self, f: &Field, v: i64) {
        self.add(f, v.into());
    }
    fn record_u64(&mut self, f: &Field, v: u64) {
        self.add(f, v.into());
    }
    fn record_f64(&mut self, f: &Field, v: f64) {
        self.add(f, v.into());
    }
    fn record_bool(&mut self, f: &Field, v: bool) {
        self.add(f, v.into());
    }
}

/// The array that the debug form of a list of strings stands for.
fn list(text: &str) -> Option<Value> {
    if !text.starts_with('[') {
        return None;
    }
    // Rust's escapes that JSON does not have.
    let mut json = String::with_capacity(text.len());
    let mut it = text.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            json.push(c);
            continue;
        }
        match it.next()? {
            'u' => {
                let hex: String = it.by_ref().skip(1).take_while(|c| *c != '}').collect();
                let c = char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?;
                for u in c.encode_utf16(&mut [0; 2]) {
                    let _ = write!(json, "\\u{u:04x}");
                }
            }
            '\'' => json.push('\''),
            '0' => json.push_str("\\u0000"),
            c => json.extend(['\\', c]),
        }
    }
    let v: Vec<String> = serde_json::from_str(&json).ok()?;
    Some(v.into())
}

/// The events logged by the tests of this process.
#[cfg(test)]
pub(crate) mod capture {
    use std::sync::{Mutex, Once};

    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// Keeps the events logged from now on.
    pub(crate) fn start() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let out = |l: &str| LINES.lock().unwrap().push(l.to_string());
            tracing::subscriber::set_global_default(super::Slog { out }).unwrap();
        });
    }

    /// The events whose line contains `needle` (tests run in parallel: use
    /// something only this test logs).
    pub(crate) fn matching(needle: &str) -> Vec<serde_json::Value> {
        let lines = LINES.lock().unwrap();
        let found = lines.iter().filter(|l| l.contains(needle));
        found
            .map(|l| serde_json::from_str(l).expect("a log line is JSON"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_those_of_slog() {
        static LINE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
        let out = |l: &str| LINE.lock().unwrap().push_str(l);
        tracing::subscriber::with_default(Slog { out }, || {
            let rcpt = vec!["x@y.z".to_string(), "<&>\n\u{1}\u{7f}한'\"\\".to_string()];
            tracing::info!(
                from = "a@b.c",
                rcpt = ?rcpt,
                in_bytes = 12usize,
                tls = true,
                timeout = nanos(std::time::Duration::from_secs(1)),
                err = %std::io::Error::other("[boom"),
                r#type = "t",
                "relayed"
            );
            tracing::debug!("not written");
            tracing::error!(target: "hyper", "not written");
        });
        let l = LINE.lock().unwrap().clone();
        let (time, rest) = l.split_once(',').unwrap();
        // {"time":"2026-01-02T03:04:05.123456789+09:00"
        let t = time.strip_prefix("{\"time\":\"").unwrap();
        chrono::DateTime::parse_from_rfc3339(t.trim_end_matches('"')).unwrap();
        assert_eq!(
            rest,
            "\"level\":\"INFO\",\"msg\":\"relayed\",\"from\":\"a@b.c\",\
             \"rcpt\":[\"x@y.z\",\"<&>\\n\\u0001\u{7f}한'\\\"\\\\\"],\"in_bytes\":12,\"tls\":true,\
             \"timeout\":1000000000,\"err\":\"[boom\",\"type\":\"t\"}\n"
        );
    }
}
