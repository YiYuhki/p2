//! Structured logs in the format of Go's `slog.NewJSONHandler`, which the Go
//! gateway wrote: one JSON object per line on standard output with `time`
//! (local time, RFC 3339), `level` (`INFO`, `WARN`, `ERROR`), `msg` and then
//! the attributes in the order given. Messages and attribute names are the
//! Go ones wherever the event is the same, so log searches keep working.
//! Nothing below INFO is written (as in Go, where the level is fixed).
//!
//! ```
//! secmail::slog::info!("relayed", "from" => "a@example.com", "in_bytes" => 3);
//! ```

use std::io::Write;

use serde::Serialize;
use serde_json::Value;

/// An attribute value. Errors and other displayable things are logged as
/// text ([`text`]), durations in nanoseconds ([`nanos`]), as slog does.
pub fn value(v: impl Serialize) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// The text of `v` as an attribute value.
pub fn text(v: impl std::fmt::Display) -> String {
    v.to_string()
}

/// A duration as slog writes a `time.Duration`.
pub fn nanos(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// The line of a record, with its newline.
fn line(level: &str, msg: &str, attrs: &[(&str, Value)]) -> String {
    let time = chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    let mut out = format!(
        "{{\"time\":{},\"level\":\"{level}\",\"msg\":{}",
        Value::from(time),
        Value::from(msg)
    );
    for (k, v) in attrs {
        out.push_str(&format!(",{}:{v}", Value::from(*k)));
    }
    out.push_str("}\n");
    out
}

/// Writes a record. Use the macros [`info!`], [`warn!`] and [`error!`].
pub fn write(level: &str, msg: &str, attrs: &[(&str, Value)]) {
    let line = line(level, msg, attrs);
    #[cfg(test)]
    capture::push(&line);
    // One write per line; a closed standard output must not stop the mail.
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(line.as_bytes());
    let _ = out.flush();
}

#[macro_export]
#[doc(hidden)]
macro_rules! __slog {
    ($level:literal, $msg:expr $(, $k:expr => $v:expr)* $(,)?) => {
        $crate::slog::write($level, ::std::convert::AsRef::<str>::as_ref(&$msg),
            &[$(($k, $crate::slog::value(&$v))),*])
    };
}

/// Logs a record at level INFO: `info!("msg", "key" => value, ...)`.
#[macro_export]
#[doc(hidden)]
macro_rules! __slog_info { ($($t:tt)*) => { $crate::__slog!("INFO", $($t)*) }; }
/// Logs a record at level WARN.
#[macro_export]
#[doc(hidden)]
macro_rules! __slog_warn { ($($t:tt)*) => { $crate::__slog!("WARN", $($t)*) }; }
/// Logs a record at level ERROR.
#[macro_export]
#[doc(hidden)]
macro_rules! __slog_error { ($($t:tt)*) => { $crate::__slog!("ERROR", $($t)*) }; }

pub use crate::{__slog_error as error, __slog_info as info, __slog_warn as warn};

/// The records written by the tests of this process.
#[cfg(test)]
pub(crate) mod capture {
    use std::sync::Mutex;

    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pub(super) fn push(line: &str) {
        LINES.lock().unwrap().push(line.to_string());
    }

    /// The records whose line contains `needle` (tests run in parallel: use
    /// something only this test logs).
    pub(crate) fn matching(needle: &str) -> Vec<serde_json::Value> {
        LINES
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(needle))
            .map(|l| serde_json::from_str(l).expect("a log line is JSON"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_those_of_slog() {
        let l = line(
            "INFO",
            "relayed",
            &[
                ("from", value("a@b.c")),
                ("rcpt", value(["x@y.z", "<&>\n\u{1}한"])),
                ("in_bytes", value(12)),
                ("tls", value(true)),
                ("timeout", value(nanos(std::time::Duration::from_secs(1)))),
            ],
        );
        let (time, rest) = l.split_once(",").unwrap();
        // {"time":"2026-01-02T03:04:05.123456789+09:00"
        let t = time
            .strip_prefix("{\"time\":\"")
            .unwrap()
            .trim_end_matches('"');
        chrono::DateTime::parse_from_rfc3339(t).unwrap();
        // What slog.NewJSONHandler writes for the same record.
        assert_eq!(
            rest,
            "\"level\":\"INFO\",\"msg\":\"relayed\",\"from\":\"a@b.c\",\
             \"rcpt\":[\"x@y.z\",\"<&>\\n\\u0001한\"],\"in_bytes\":12,\"tls\":true,\
             \"timeout\":1000000000}\n"
        );
    }

    #[test]
    fn macros_write_records() {
        let id = uuid::Uuid::new_v4().to_string();
        warn!("slog: test", "id" => id, "err" => text(std::io::Error::other("boom")));
        let got = capture::matching(&id);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0]["level"], "WARN");
        assert_eq!(got[0]["msg"], "slog: test");
        assert_eq!(got[0]["err"], "boom");
    }
}
