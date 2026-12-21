//! Posts security events (DLP decisions, malware verdicts) to an external
//! endpoint (SIEM/chat-ops) as JSON, with HMAC-SHA256 signing, bounded retries
//! and a dead-letter sink. Port of the Go `internal/webhook`.
//!
//! Signing: when a secret is configured each attempt carries
//! `X-Secmail-Timestamp: <unix seconds>` and
//! `X-Secmail-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`, so a
//! receiver can reject stale or replayed deliveries (check the timestamp is
//! within a few minutes, then verify the MAC over `timestamp + "." + body`).
//!
//! The HTTP transport is behind the [`Transport`] trait so the retry/backoff/DLQ
//! logic is testable without a network; [`HttpTransport`] is the production
//! HTTP/1.1 (and HTTPS) client. Deliveries block (retries sleep), so
//! [`Notifier::send`] runs them on the blocking pool.

use std::time::Duration;

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::Sha256;

/// JSON payload delivered to the webhook. Unset fields are omitted.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Event {
    #[serde(rename = "type")]
    pub kind: String,
    pub at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub severity: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mail_from: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rcpt_to: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub subject: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub threat: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub attachment: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hold_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
}

/// One delivery attempt's outcome.
pub enum PostOutcome {
    /// 2xx — delivered.
    Ok,
    /// Network error or 429/5xx — caller backs off and retries.
    Retryable(String),
    /// 4xx (other than 429) — will never succeed.
    Terminal(String),
}

/// Header carrying the signing timestamp (unix seconds).
pub const TIMESTAMP_HEADER: &str = "X-Secmail-Timestamp";
/// Header carrying the HMAC signature.
pub const SIGNATURE_HEADER: &str = "X-Secmail-Signature";

/// The signing headers of one delivery attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// Value of [`TIMESTAMP_HEADER`].
    pub timestamp: String,
    /// Value of [`SIGNATURE_HEADER`] (`sha256=<hex>`).
    pub signature: String,
}

/// HTTP transport for a single POST attempt.
pub trait Transport: Send + Sync {
    /// Posts `body` to `url`. With `signature`, sends its timestamp and
    /// signature as the [`TIMESTAMP_HEADER`] / [`SIGNATURE_HEADER`] headers.
    fn post(&self, url: &str, body: &[u8], signature: Option<&Signature>) -> PostOutcome;
}

/// Receives an event that could not be delivered after every attempt.
pub trait DeadLetter: Send + Sync {
    fn fail(&self, event: &Event, body: &[u8], last_err: &str);
}

/// Posts events to a configured URL. Construct with [`Notifier::new`]; a
/// disabled notifier (empty URL) is represented as `None`.
pub struct Notifier {
    url: String,
    secret: Vec<u8>,
    retries: u32,
    backoff: Duration,
    transport: Box<dyn Transport>,
    dlq: Option<Box<dyn DeadLetter>>,
    sleep: Box<dyn Fn(Duration) + Send + Sync>,
}

/// Tuning options (zero values give fire-and-forget: one attempt, no DLQ).
pub struct Options {
    pub retries: u32,
    pub backoff: Duration,
    pub dlq: Option<Box<dyn DeadLetter>>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            retries: 0,
            backoff: Duration::from_secs(1),
            dlq: None,
        }
    }
}

impl Notifier {
    /// Returns a Notifier, or `None` when `url` is empty (disabled).
    pub fn new(
        url: &str,
        secret: &str,
        transport: Box<dyn Transport>,
        opts: Options,
    ) -> Option<Self> {
        if url.is_empty() {
            return None;
        }
        let backoff = if opts.backoff.is_zero() {
            Duration::from_secs(1)
        } else {
            opts.backoff
        };
        Some(Notifier {
            url: url.to_string(),
            secret: secret.as_bytes().to_vec(),
            retries: opts.retries,
            backoff,
            transport,
            dlq: opts.dlq,
            sleep: Box::new(std::thread::sleep),
        })
    }

    #[cfg(test)]
    pub fn with_sleep(mut self, sleep: Box<dyn Fn(Duration) + Send + Sync>) -> Self {
        self.sleep = sleep;
        self
    }

    /// Delivers `event`, attempting up to `1 + retries` times with exponential
    /// backoff; on final failure it hands the event to the dead-letter sink.
    pub fn deliver(&self, mut event: Event) {
        if event.at.is_none() {
            event.at = Some(Utc::now());
        }
        let body = match serde_json::to_vec(&event) {
            Ok(b) => b,
            Err(_) => return,
        };
        let mut delay = self.backoff;
        let mut last_err = String::new();
        for attempt in 0..=self.retries {
            if attempt > 0 {
                (self.sleep)(delay);
                delay *= 2;
            }
            // Signed per attempt so a retry carries a fresh timestamp.
            let sig = if self.secret.is_empty() {
                None
            } else {
                let ts = Utc::now().timestamp();
                Some(Signature {
                    timestamp: ts.to_string(),
                    signature: sign(&self.secret, ts, &body),
                })
            };
            match self.transport.post(&self.url, &body, sig.as_ref()) {
                PostOutcome::Ok => return,
                PostOutcome::Terminal(e) => {
                    last_err = e;
                    break;
                }
                PostOutcome::Retryable(e) => {
                    last_err = e;
                }
            }
        }
        if let Some(dlq) = &self.dlq {
            dlq.fail(&event, &body, &last_err);
        }
    }
}

impl Notifier {
    /// Delivers `event` in the background (blocking pool when inside a
    /// Tokio runtime, a thread otherwise): never delays the caller.
    pub fn send(self: &std::sync::Arc<Self>, event: Event) {
        let n = self.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                h.spawn_blocking(move || n.deliver(event));
            }
            Err(_) => {
                std::thread::spawn(move || n.deliver(event));
            }
        }
    }
}

/// Builds the configured notifier (`webhook.*`), or `None` when no URL is
/// set.
pub fn from_config(cfg: &crate::config::Webhook) -> Option<Notifier> {
    let transport = HttpTransport::new(if cfg.timeout.is_zero() {
        Duration::from_secs(5)
    } else {
        cfg.timeout
    });
    let dlq: Option<Box<dyn DeadLetter>> =
        FileDeadLetter::new(&cfg.dead_letter_file).map(|d| Box::new(d) as Box<dyn DeadLetter>);
    Notifier::new(
        &cfg.url,
        &cfg.secret,
        Box::new(transport),
        Options {
            retries: u32::try_from(cfg.retries).unwrap_or(0),
            backoff: cfg.backoff,
            dlq,
        },
    )
}

/// A parsed `http(s)://host[:port][/path]` URL.
#[derive(Debug, PartialEq, Eq)]
pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// Path and query ("/" when empty).
    pub path: String,
}

pub fn parse_url(u: &str) -> Result<Url, String> {
    let (tls, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("webhook url {u:?}: must be http:// or https://"));
    };
    let (auth, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    if auth.is_empty()
        || auth.contains('@')
        || path.contains('#')
        || u.contains(char::is_whitespace)
    {
        return Err(format!(
            "webhook url {u:?}: needs a host, no credentials, fragment or spaces"
        ));
    }
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(h) = auth.strip_prefix('[') {
        // [v6]:port
        let (h, after) = h.split_once(']').ok_or("webhook url: bad IPv6 host")?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "webhook url: bad port")?,
            None if after.is_empty() => default_port,
            None => return Err("webhook url: bad host".into()),
        };
        (h.to_string(), port)
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse().map_err(|_| "webhook url: bad port".to_string())?,
            ),
            None => (auth.to_string(), default_port),
        }
    };
    Ok(Url {
        tls,
        host,
        port,
        path,
    })
}

/// Minimal blocking HTTP/1.1 POST client (`Connection: close`), with TLS
/// verified against the web PKI roots for `https://` URLs.
pub struct HttpTransport {
    timeout: Duration,
}

impl HttpTransport {
    pub fn new(timeout: Duration) -> Self {
        HttpTransport { timeout }
    }

    fn connect(&self, u: &Url) -> std::io::Result<std::net::TcpStream> {
        use std::net::ToSocketAddrs;
        let mut last = std::io::Error::other("no address");
        for addr in (u.host.as_str(), u.port).to_socket_addrs()? {
            match std::net::TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(s) => {
                    s.set_read_timeout(Some(self.timeout))?;
                    s.set_write_timeout(Some(self.timeout))?;
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn exchange(&self, u: &Url, body: &[u8], signature: Option<&Signature>) -> Result<u16, String> {
        let host_hdr = if (u.tls && u.port == 443) || (!u.tls && u.port == 80) {
            u.host.clone()
        } else if u.host.contains(':') {
            format!("[{}]:{}", u.host, u.port)
        } else {
            format!("{}:{}", u.host, u.port)
        };
        let mut req = format!(
            "POST {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: secmail-webhook\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            u.path,
            body.len()
        );
        if let Some(sig) = signature {
            req.push_str(&format!(
                "{TIMESTAMP_HEADER}: {}\r\n{SIGNATURE_HEADER}: {}\r\n",
                sig.timestamp, sig.signature
            ));
        }
        req.push_str("\r\n");
        let tcp = self.connect(u).map_err(|e| format!("connect: {e}"))?;
        let mut head = Vec::new();
        let rw = |s: &mut dyn ReadWrite, head: &mut Vec<u8>| -> std::io::Result<()> {
            s.write_all(req.as_bytes())?;
            s.write_all(body)?;
            s.flush()?;
            // The status line is all that is needed.
            let mut buf = [0u8; 512];
            while !head.windows(2).any(|w| w == b"\r\n") && head.len() < 4096 {
                let n = s.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..n]);
            }
            Ok(())
        };
        if u.tls {
            let name = rustls::pki_types::ServerName::try_from(u.host.clone())
                .map_err(|e| format!("tls name: {e}"))?;
            let conn = rustls::ClientConnection::new(crate::tls::client_config(false), name)
                .map_err(|e| format!("tls: {e}"))?;
            let mut s = rustls::StreamOwned::new(conn, tcp);
            rw(&mut s, &mut head).map_err(|e| format!("https: {e}"))?;
        } else {
            let mut s = tcp;
            rw(&mut s, &mut head).map_err(|e| format!("http: {e}"))?;
        }
        parse_status(&head).ok_or_else(|| "malformed HTTP response".to_string())
    }
}

trait ReadWrite: std::io::Read + std::io::Write {}
impl<T: std::io::Read + std::io::Write> ReadWrite for T {}

/// Status code of an "HTTP/1.x NNN ..." status line.
fn parse_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut it = line.split_whitespace();
    if !it.next()?.starts_with("HTTP/1.") {
        return None;
    }
    it.next()?.parse().ok()
}

/// Maps an HTTP status to a delivery outcome (as the Go notifier does).
pub(crate) fn classify(code: u16) -> PostOutcome {
    match code {
        200..=299 => PostOutcome::Ok,
        429 | 500..=599 => PostOutcome::Retryable(format!("HTTP {code}")),
        _ => PostOutcome::Terminal(format!("HTTP {code}")),
    }
}

impl Transport for HttpTransport {
    fn post(&self, url: &str, body: &[u8], signature: Option<&Signature>) -> PostOutcome {
        let u = match parse_url(url) {
            Ok(u) => u,
            Err(e) => return PostOutcome::Terminal(e),
        };
        match self.exchange(&u, body, signature) {
            Ok(code) => classify(code),
            Err(e) => PostOutcome::Retryable(e),
        }
    }
}

/// Computes the `sha256=<hex>` HMAC signature over `"<timestamp>.<body>"`.
pub fn sign(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac key");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(7 + tag.len() * 2);
    hex.push_str("sha256=");
    for b in tag {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Appends one JSON line per permanently-failed event to a file.
pub struct FileDeadLetter {
    path: std::path::PathBuf,
    lock: std::sync::Mutex<()>,
}

impl FileDeadLetter {
    /// Returns a sink writing to `path`, or `None` when `path` is empty.
    pub fn new(path: &str) -> Option<Self> {
        if path.is_empty() {
            return None;
        }
        Some(FileDeadLetter {
            path: path.into(),
            lock: std::sync::Mutex::new(()),
        })
    }
}

impl DeadLetter for FileDeadLetter {
    fn fail(&self, event: &Event, _body: &[u8], last_err: &str) {
        use std::io::Write;
        #[derive(Serialize)]
        struct Record<'a> {
            failed_at: DateTime<Utc>,
            last_err: &'a str,
            event: &'a Event,
        }
        let line = match serde_json::to_string(&Record {
            failed_at: Utc::now(),
            last_err,
            event,
        }) {
            Ok(l) => l,
            Err(_) => return,
        };
        let _g = self.lock.lock().unwrap();
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Records every posted event (tests).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Capture(pub std::sync::Mutex<Vec<serde_json::Value>>);

#[cfg(test)]
impl Capture {
    /// A notifier posting into `self`.
    pub(crate) fn notifier(self: &std::sync::Arc<Self>) -> std::sync::Arc<Notifier> {
        std::sync::Arc::new(
            Notifier::new(
                "http://hook.test/",
                "",
                Box::new(self.clone()),
                Options::default(),
            )
            .unwrap(),
        )
    }

    /// Waits up to a second for `n` posts.
    pub(crate) async fn wait(&self, n: usize) -> Vec<serde_json::Value> {
        for _ in 0..100 {
            if self.0.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.0.lock().unwrap().clone()
    }
}

#[cfg(test)]
impl Transport for std::sync::Arc<Capture> {
    fn post(&self, _url: &str, body: &[u8], _s: Option<&Signature>) -> PostOutcome {
        self.0
            .lock()
            .unwrap()
            .push(serde_json::from_slice(body).unwrap_or_default());
        PostOutcome::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    struct Seq {
        // Outcomes to return per call (then repeat the last).
        outcomes: Vec<u16>, // status codes; 0 = network error
        hits: Arc<AtomicU32>,
    }
    impl Transport for Seq {
        fn post(&self, _url: &str, _body: &[u8], _sig: Option<&Signature>) -> PostOutcome {
            let i = self.hits.fetch_add(1, Ordering::SeqCst) as usize;
            let code = *self
                .outcomes
                .get(i)
                .unwrap_or(self.outcomes.last().unwrap());
            classify(code)
        }
    }
    fn classify(code: u16) -> PostOutcome {
        match code {
            0 => PostOutcome::Retryable("network".into()),
            200..=299 => PostOutcome::Ok,
            429 | 500..=599 => PostOutcome::Retryable(format!("status {code}")),
            _ => PostOutcome::Terminal(format!("status {code}")),
        }
    }

    struct CapDlq {
        n: Arc<AtomicU32>,
    }
    impl DeadLetter for CapDlq {
        fn fail(&self, _e: &Event, _b: &[u8], _err: &str) {
            self.n.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn retry_then_succeed() {
        let hits = Arc::new(AtomicU32::new(0));
        let t = Seq {
            outcomes: vec![503, 503, 200],
            hits: hits.clone(),
        };
        let n = Notifier::new(
            "http://x",
            "",
            Box::new(t),
            Options {
                retries: 3,
                ..Default::default()
            },
        )
        .unwrap()
        .with_sleep(Box::new(|_| {}));
        n.deliver(Event {
            kind: "t".into(),
            ..Default::default()
        });
        assert_eq!(hits.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn exhausted_goes_to_dead_letter() {
        let hits = Arc::new(AtomicU32::new(0));
        let dn = Arc::new(AtomicU32::new(0));
        let t = Seq {
            outcomes: vec![502],
            hits: hits.clone(),
        };
        let n = Notifier::new(
            "http://x",
            "",
            Box::new(t),
            Options {
                retries: 2,
                dlq: Some(Box::new(CapDlq { n: dn.clone() })),
                ..Default::default()
            },
        )
        .unwrap()
        .with_sleep(Box::new(|_| {}));
        n.deliver(Event {
            kind: "t".into(),
            action: "block".into(),
            ..Default::default()
        });
        assert_eq!(hits.load(Ordering::SeqCst), 3); // 1 + 2 retries
        assert_eq!(dn.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn client_error_not_retried_but_dead_lettered() {
        let hits = Arc::new(AtomicU32::new(0));
        let dn = Arc::new(AtomicU32::new(0));
        let t = Seq {
            outcomes: vec![400],
            hits: hits.clone(),
        };
        let n = Notifier::new(
            "http://x",
            "",
            Box::new(t),
            Options {
                retries: 5,
                dlq: Some(Box::new(CapDlq { n: dn.clone() })),
                ..Default::default()
            },
        )
        .unwrap()
        .with_sleep(Box::new(|_| {}));
        n.deliver(Event {
            kind: "t".into(),
            ..Default::default()
        });
        assert_eq!(hits.load(Ordering::SeqCst), 1, "4xx is terminal");
        assert_eq!(dn.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn signature_is_hmac_over_timestamp_and_body() {
        let body = b"{\"type\":\"t\"}";
        let s = sign(b"s3cr3t", 1_700_000_000, body);
        assert!(s.starts_with("sha256="));
        assert_eq!(s, sign(b"s3cr3t", 1_700_000_000, body));
        // Known value: HMAC-SHA256("s3cr3t", "1700000000." + body).
        let mut m = Hmac::<Sha256>::new_from_slice(b"s3cr3t").unwrap();
        m.update(b"1700000000.{\"type\":\"t\"}");
        let want: String = m
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(s, format!("sha256={want}"));
        // A different timestamp (replay with a new time) changes the MAC.
        assert_ne!(s, sign(b"s3cr3t", 1_700_000_001, body));
    }

    #[test]
    fn deliveries_carry_timestamp_and_signature() {
        struct Cap(std::sync::Mutex<Vec<(Vec<u8>, Option<Signature>)>>);
        impl Transport for Arc<Cap> {
            fn post(&self, _u: &str, b: &[u8], s: Option<&Signature>) -> PostOutcome {
                self.0.lock().unwrap().push((b.to_vec(), s.cloned()));
                PostOutcome::Ok
            }
        }
        let cap = Arc::new(Cap(Default::default()));
        let n =
            Notifier::new("http://x", "k3y", Box::new(cap.clone()), Options::default()).unwrap();
        n.deliver(Event {
            kind: "t".into(),
            ..Default::default()
        });
        let got = cap.0.lock().unwrap();
        let (body, sig) = &got[0];
        let sig = sig.as_ref().expect("signed");
        let ts: i64 = sig.timestamp.parse().unwrap();
        assert!((Utc::now().timestamp() - ts).abs() < 60);
        assert_eq!(sig.signature, sign(b"k3y", ts, body));
        // Unsigned without a secret.
        let cap2 = Arc::new(Cap(Default::default()));
        Notifier::new("http://x", "", Box::new(cap2.clone()), Options::default())
            .unwrap()
            .deliver(Event::default());
        assert!(cap2.0.lock().unwrap()[0].1.is_none());
    }

    #[test]
    fn disabled_without_url() {
        struct Nop;
        impl Transport for Nop {
            fn post(&self, _u: &str, _b: &[u8], _s: Option<&Signature>) -> PostOutcome {
                PostOutcome::Ok
            }
        }
        assert!(Notifier::new("", "", Box::new(Nop), Options::default()).is_none());
    }

    #[test]
    fn file_dead_letter_appends() {
        assert!(FileDeadLetter::new("").is_none());
        let dir = std::env::temp_dir().join(format!("secmail-dlq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dlq.jsonl");
        let f = FileDeadLetter::new(path.to_str().unwrap()).unwrap();
        f.fail(
            &Event {
                kind: "dlp_outbound".into(),
                action: "block".into(),
                ..Default::default()
            },
            b"",
            "status 502",
        );
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("\"action\":\"block\"") && content.contains("status 502"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn url_parsing() {
        let u = parse_url("https://siem.internal/secmail?x=1").unwrap();
        assert_eq!(
            u,
            Url {
                tls: true,
                host: "siem.internal".into(),
                port: 443,
                path: "/secmail?x=1".into()
            }
        );
        let u = parse_url("http://127.0.0.1:8088").unwrap();
        assert_eq!((u.tls, u.port, u.path.as_str()), (false, 8088, "/"));
        let u = parse_url("http://[::1]:9/h").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("::1", 9));
        for bad in [
            "ftp://x/",
            "http://",
            "http://u:p@x/",
            "http://x/#f",
            "http://x:port/",
            "x/y",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
    }

    /// One-shot HTTP server answering `status`; returns the raw request.
    fn serve_once(status: u16) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&req);
                if let Some(i) = text.find("\r\n\r\n") {
                    let len: usize = text
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .and_then(|v| v.trim().parse().ok())
                        .unwrap_or(0);
                    if req.len() >= i + 4 + len {
                        break;
                    }
                }
            }
            let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n");
            String::from_utf8_lossy(&req).into_owned()
        });
        (addr, h)
    }

    #[test]
    fn http_transport_posts_signed_json_and_classifies() {
        let (addr, h) = serve_once(204);
        let t = HttpTransport::new(Duration::from_secs(5));
        let sig = Signature {
            timestamp: "1700000000".into(),
            signature: "sha256=ab".into(),
        };
        let out = t.post(&format!("http://{addr}/hook"), b"{\"a\":1}", Some(&sig));
        assert!(matches!(out, PostOutcome::Ok));
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /hook HTTP/1.1\r\n"), "{req}");
        assert!(req.contains(&format!("Host: {addr}\r\n")), "{req}");
        assert!(req.contains("Content-Type: application/json\r\n"));
        assert!(req.contains("X-Secmail-Timestamp: 1700000000\r\n"));
        assert!(req.contains("X-Secmail-Signature: sha256=ab\r\n"));
        assert!(req.ends_with("\r\n\r\n{\"a\":1}"), "{req}");

        for (code, retry) in [(503, true), (429, true), (404, false)] {
            let (addr, h) = serve_once(code);
            match t.post(&format!("http://{addr}/"), b"{}", None) {
                PostOutcome::Retryable(_) => assert!(retry, "{code}"),
                PostOutcome::Terminal(_) => assert!(!retry, "{code}"),
                PostOutcome::Ok => panic!("{code} delivered"),
            }
            h.join().unwrap();
        }
        // Nothing listening: a network error is retryable.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead = l.local_addr().unwrap();
        drop(l);
        assert!(matches!(
            t.post(&format!("http://{dead}/"), b"{}", None),
            PostOutcome::Retryable(_)
        ));
    }

    #[test]
    fn from_config_builds_only_with_url() {
        let mut c = crate::config::Webhook::default();
        assert!(from_config(&c).is_none());
        c.url = "http://127.0.0.1:1/x".into();
        c.retries = 2;
        assert!(from_config(&c).is_some());
    }
}
