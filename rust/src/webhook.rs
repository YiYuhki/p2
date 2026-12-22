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
//! [`Notifier::send`] queues them for a few dedicated delivery threads
//! (bounded queue; never the Tokio blocking pool).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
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

/// Events waiting for delivery, beyond which new events are dropped.
pub const QUEUE_CAPACITY: usize = 1000;
/// Delivery worker threads per notifier.
pub const WORKERS: usize = 4;
/// Retries per event, whatever `webhook.retries` says.
pub const MAX_RETRIES: u32 = 10;
/// Longest single backoff sleep.
pub const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Total backoff per event; retries stop once it would be exceeded.
pub const MAX_TOTAL_BACKOFF: Duration = Duration::from_secs(300);

/// Posts events to a configured URL. Construct with [`Notifier::new`]; a
/// disabled notifier (empty URL) is represented as `None`.
///
/// [`Notifier::send`] only queues: a bounded queue ([`QUEUE_CAPACITY`]) is
/// drained by a fixed number of dedicated delivery threads ([`WORKERS`]),
/// so retries and their backoff never occupy the Tokio blocking pool. When
/// the queue is full the event is dropped, counted and dead-lettered.
pub struct Notifier {
    d: std::sync::Arc<Delivery>,
    capacity: usize,
    workers: usize,
    queue: std::sync::OnceLock<std::sync::mpsc::SyncSender<Event>>,
    dropped: std::sync::atomic::AtomicU64,
    dropped_metric: Option<prometheus::IntCounter>,
}

/// The delivery half shared with the worker threads.
struct Delivery {
    url: String,
    secret: Vec<u8>,
    retries: u32,
    backoff: Duration,
    transport: Box<dyn Transport>,
    dlq: Option<Box<dyn DeadLetter>>,
    /// Instead of [`Delivery::pause`] (tests).
    sleep: Option<Box<dyn Fn(Duration) + Send + Sync>>,
    /// Events queued or being delivered.
    pending: AtomicUsize,
    /// No more attempts: dead-letter what is left. Its waiters are woken.
    closing: Mutex<bool>,
    closed: Condvar,
}

/// How long [`Notifier::close`] waits for the events it gave up on to reach
/// the dead-letter sink.
const DEAD_LETTER_GRACE: Duration = Duration::from_millis(500);

/// Tuning options (zero values give fire-and-forget: one attempt, no DLQ).
pub struct Options {
    /// Retries after the first attempt (capped at [`MAX_RETRIES`]).
    pub retries: u32,
    pub backoff: Duration,
    pub dlq: Option<Box<dyn DeadLetter>>,
    /// Queue length (0 = [`QUEUE_CAPACITY`]).
    pub queue_capacity: usize,
    /// Delivery threads (0 = [`WORKERS`]).
    pub workers: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            retries: 0,
            backoff: Duration::from_secs(1),
            dlq: None,
            queue_capacity: QUEUE_CAPACITY,
            workers: WORKERS,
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
            opts.backoff.min(MAX_BACKOFF)
        };
        let nonzero = |v: usize, d: usize| if v == 0 { d } else { v };
        Some(Notifier {
            d: std::sync::Arc::new(Delivery {
                url: url.to_string(),
                secret: secret.as_bytes().to_vec(),
                retries: opts.retries.min(MAX_RETRIES),
                backoff,
                transport,
                dlq: opts.dlq,
                sleep: None,
                pending: AtomicUsize::new(0),
                closing: Mutex::new(false),
                closed: Condvar::new(),
            }),
            capacity: nonzero(opts.queue_capacity, QUEUE_CAPACITY),
            workers: nonzero(opts.workers, WORKERS),
            queue: std::sync::OnceLock::new(),
            dropped: std::sync::atomic::AtomicU64::new(0),
            dropped_metric: None,
        })
    }

    /// Counts dropped events (queue full) in `c` as well.
    pub fn with_dropped_counter(mut self, c: prometheus::IntCounter) -> Self {
        self.dropped_metric = Some(c);
        self
    }

    #[cfg(test)]
    pub fn with_sleep(mut self, sleep: Box<dyn Fn(Duration) + Send + Sync>) -> Self {
        std::sync::Arc::get_mut(&mut self.d)
            .expect("with_sleep before the first send")
            .sleep = Some(sleep);
        self
    }

    /// Events dropped so far because the delivery queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Delivers `event` on the calling thread, attempting up to
    /// `1 + retries` times with exponential backoff (each sleep at most
    /// [`MAX_BACKOFF`], all of them at most [`MAX_TOTAL_BACKOFF`]); on final
    /// failure it hands the event to the dead-letter sink.
    pub fn deliver(&self, event: Event) {
        self.d.deliver(event)
    }

    /// Queues `event` for background delivery: never blocks the caller.
    /// A full queue drops the event (counted and dead-lettered). Returns
    /// whether the event was queued.
    pub fn send(self: &std::sync::Arc<Self>, mut event: Event) -> bool {
        if event.at.is_none() {
            event.at = Some(Utc::now());
        }
        let tx = self.queue.get_or_init(|| self.start());
        self.d.pending.fetch_add(1, Ordering::AcqRel);
        match tx.try_send(event) {
            Ok(()) => true,
            Err(std::sync::mpsc::TrySendError::Full(ev))
            | Err(std::sync::mpsc::TrySendError::Disconnected(ev)) => {
                self.d.pending.fetch_sub(1, Ordering::AcqRel);
                let n = self
                    .dropped
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                if let Some(c) = &self.dropped_metric {
                    c.inc();
                }
                if n.is_power_of_two() {
                    eprintln!("webhook: delivery queue full; {n} event(s) dropped so far");
                }
                if let Some(dlq) = &self.d.dlq {
                    let body = serde_json::to_vec(&ev).unwrap_or_default();
                    dlq.fail(&ev, &body, "webhook delivery queue full");
                }
                false
            }
        }
    }

    /// Waits until every queued event is delivered or `max` elapses; then the
    /// queued ones go to the dead-letter sink, if any. Returns the number of
    /// events still being delivered.
    pub async fn close(&self, max: Duration) -> usize {
        if !self.wait(max).await {
            *self.d.is_closing() = true;
            self.d.closed.notify_all();
            self.wait(DEAD_LETTER_GRACE).await;
        }
        self.d.pending.load(Ordering::Acquire)
    }

    async fn wait(&self, max: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + max;
        while self.d.pending.load(Ordering::Acquire) > 0 {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    /// Starts the delivery threads; they exit once the notifier (the
    /// queue's sender) is dropped and the queue is drained.
    fn start(&self) -> std::sync::mpsc::SyncSender<Event> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Event>(self.capacity);
        let rx = std::sync::Arc::new(std::sync::Mutex::new(rx));
        for i in 0..self.workers {
            let (d, rx) = (self.d.clone(), rx.clone());
            let spawned = std::thread::Builder::new()
                .name(format!("secmail-webhook-{i}"))
                .spawn(move || loop {
                    let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    match next {
                        Ok(ev) => {
                            d.deliver(ev);
                            d.pending.fetch_sub(1, Ordering::AcqRel);
                        }
                        Err(_) => return,
                    }
                });
            if let Err(e) = spawned {
                eprintln!("webhook: cannot start delivery thread: {e}");
            }
        }
        tx
    }
}

impl Delivery {
    fn is_closing(&self) -> std::sync::MutexGuard<'_, bool> {
        self.closing.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits for `d`, or until [`Notifier::close`] gives up.
    fn pause(&self, d: Duration) {
        if let Some(sleep) = &self.sleep {
            return sleep(d);
        }
        let _ = self
            .closed
            .wait_timeout_while(self.is_closing(), d, |closing| !*closing);
    }

    fn deliver(&self, mut event: Event) {
        if event.at.is_none() {
            event.at = Some(Utc::now());
        }
        let body = match serde_json::to_vec(&event) {
            Ok(b) => b,
            Err(_) => return,
        };
        let mut delay = self.backoff;
        let mut slept = Duration::ZERO;
        let mut last_err = String::from("shutting down");
        for attempt in 0..=self.retries {
            if attempt > 0 {
                if slept + delay > MAX_TOTAL_BACKOFF {
                    break;
                }
                self.pause(delay);
                slept += delay;
                delay = (delay * 2).min(MAX_BACKOFF);
            }
            if *self.is_closing() {
                break;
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
            ..Default::default()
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
    // (A user name and password go into a header, see `basic_auth`; error
    // messages must not show them.)
    let (u, auth) = match auth.rsplit_once('@') {
        Some((cred, host)) => (u.replacen(cred, "***", 1), host),
        None => (u.to_string(), auth),
    };
    if auth.is_empty() || path.contains('#') || u.contains(char::is_whitespace) {
        return Err(format!(
            "webhook url {u:?}: needs a host, no fragment or spaces"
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

/// The Authorization header of a URL with `user:password@`.
fn basic_auth(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let cred = rest.split(['/', '?']).next()?.rsplit_once('@')?.0;
    let (user, password) = cred.split_once(':').unwrap_or((cred, ""));
    use base64::Engine;
    let decode = crate::httpclient::pct;
    let plain = format!("{}:{}", decode(user), decode(password));
    Some(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(plain)
    ))
}

/// `scheme://host[:port]` of a webhook URL, for logs: the path and query
/// (which may carry a token) are left out.
pub fn redacted_url(u: &str) -> String {
    match parse_url(u) {
        Ok(p) => {
            let scheme = if p.tls { "https" } else { "http" };
            let host = if p.host.contains(':') {
                format!("[{}]", p.host)
            } else {
                p.host
            };
            let default = if p.tls { 443 } else { 80 };
            if p.port == default {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{host}:{}", p.port)
            }
        }
        Err(_) => "(invalid url)".into(),
    }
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

    fn exchange(
        &self,
        u: &Url,
        auth: Option<String>,
        body: &[u8],
        signature: Option<&Signature>,
    ) -> Result<u16, String> {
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
        if let Some(a) = auth {
            req.push_str(&format!("Authorization: {a}\r\n"));
        }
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
        match self.exchange(&u, basic_auth(url), body, signature) {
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

    /// Shutdown waits for the queued events, and hands what it gives up on to
    /// the dead-letter sink.
    #[tokio::test]
    async fn close_drains_the_queue_within_a_bound() {
        struct Slow(Arc<AtomicU32>, Duration, u16);
        impl Transport for Slow {
            fn post(&self, _u: &str, _b: &[u8], _s: Option<&Signature>) -> PostOutcome {
                std::thread::sleep(self.1);
                self.0.fetch_add(1, Ordering::SeqCst);
                classify(self.2)
            }
        }
        let run = |delay: u64, code: u16, max: Duration| async move {
            let (hits, dead) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
            let n = Arc::new(
                Notifier::new(
                    "http://x",
                    "",
                    Box::new(Slow(hits.clone(), Duration::from_millis(delay), code)),
                    Options {
                        workers: 1,
                        retries: 1,
                        backoff: Duration::from_millis(100),
                        dlq: Some(Box::new(CapDlq { n: dead.clone() })),
                        ..Default::default()
                    },
                )
                .unwrap(),
            );
            for _ in 0..5 {
                assert!(n.send(Event::default()));
            }
            let left = n.close(max).await;
            (
                left,
                hits.load(Ordering::SeqCst),
                dead.load(Ordering::SeqCst),
            )
        };
        assert_eq!(run(50, 200, Duration::from_secs(30)).await, (0, 5, 0));
        let (left, hits, dead) = run(100, 503, Duration::from_millis(50)).await;
        assert_eq!((left, dead), (0, 5));
        assert!(hits < 5, "{hits} attempts after the bound");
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
    fn retries_and_total_backoff_are_capped() {
        let hits = Arc::new(AtomicU32::new(0));
        let slept = Arc::new(std::sync::Mutex::new(Vec::<Duration>::new()));
        let t = Seq {
            outcomes: vec![503],
            hits: hits.clone(),
        };
        let rec = slept.clone();
        let n = Notifier::new(
            "http://x",
            "",
            Box::new(t),
            Options {
                retries: 1000,
                backoff: Duration::from_secs(30),
                ..Default::default()
            },
        )
        .unwrap()
        .with_sleep(Box::new(move |d| rec.lock().unwrap().push(d)));
        n.deliver(Event::default());
        let hits = hits.load(Ordering::SeqCst);
        assert!(hits <= 1 + MAX_RETRIES, "{hits} attempts");
        let slept = slept.lock().unwrap();
        assert!(slept.iter().all(|d| *d <= MAX_BACKOFF), "{slept:?}");
        assert!(slept.iter().sum::<Duration>() <= MAX_TOTAL_BACKOFF);
        assert_eq!(hits as usize, slept.len() + 1);
    }

    /// Blocks every post until released; records the delivering thread.
    struct Gate {
        open: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        threads: Arc<std::sync::Mutex<Vec<String>>>,
    }
    impl Transport for Gate {
        fn post(&self, _u: &str, _b: &[u8], _s: Option<&Signature>) -> PostOutcome {
            self.threads.lock().unwrap().push(
                std::thread::current()
                    .name()
                    .unwrap_or_default()
                    .to_string(),
            );
            let (m, c) = &*self.open;
            let mut g = m.lock().unwrap();
            while !*g {
                g = c.wait(g).unwrap();
            }
            PostOutcome::Ok
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn send_is_bounded_and_uses_dedicated_threads() {
        let open = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let threads = Arc::new(std::sync::Mutex::new(Vec::new()));
        let dn = Arc::new(AtomicU32::new(0));
        let m = crate::metrics::Metrics::new();
        let n = Arc::new(
            Notifier::new(
                "http://x",
                "",
                Box::new(Gate {
                    open: open.clone(),
                    threads: threads.clone(),
                }),
                Options {
                    queue_capacity: 5,
                    workers: 2,
                    dlq: Some(Box::new(CapDlq { n: dn.clone() })),
                    ..Default::default()
                },
            )
            .unwrap()
            .with_dropped_counter(m.webhook_dropped.with_label_values(&["queue_full"])),
        );
        // Two in flight (both workers stuck), five queued, the rest dropped.
        for _ in 0..2 {
            n.send(Event::default());
        }
        for _ in 0..100 {
            if threads.lock().unwrap().len() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        for _ in 0..10 {
            n.send(Event::default());
        }
        assert_eq!(n.dropped(), 5);
        assert_eq!(dn.load(Ordering::SeqCst), 5, "dropped events dead-lettered");
        assert!(m
            .render()
            .contains(r#"secmail_webhook_events_dropped_total{reason="queue_full"} 5"#));
        // Release: everything queued is delivered, on the webhook threads.
        *open.0.lock().unwrap() = true;
        open.1.notify_all();
        for _ in 0..200 {
            if threads.lock().unwrap().len() == 7 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let t = threads.lock().unwrap();
        assert_eq!(t.len(), 7);
        assert!(t.iter().all(|n| n.starts_with("secmail-webhook-")), "{t:?}");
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
    fn redacted_url_keeps_only_scheme_and_host() {
        assert_eq!(
            redacted_url("https://hooks.example.com/services/T0/B0/s3cr3tT0ken?k=v"),
            "https://hooks.example.com"
        );
        assert_eq!(
            redacted_url("http://10.0.0.5:8088/hook/abc"),
            "http://10.0.0.5:8088"
        );
        assert_eq!(redacted_url("http://[::1]:9/x"), "http://[::1]:9");
        assert_eq!(redacted_url("ftp://x/secret"), "(invalid url)");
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
        let u = parse_url("https://us%40er:p%3Aw@siem:8443/h").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.path.as_str()),
            ("siem", 8443, "/h")
        );
        assert_eq!(
            basic_auth("https://us%40er:p%3Aw@siem:8443/h").as_deref(),
            Some("Basic dXNAZXI6cDp3")
        );
        assert_eq!(basic_auth("https://siem/a@b"), None);
        assert_eq!(redacted_url("http://u:p@x/"), "http://x");
        let e = parse_url("http://u:secret@x/ y").unwrap_err();
        assert!(!e.contains("secret"), "{e}");
        for bad in [
            "ftp://x/",
            "http://",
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

    /// Close wakes the events waiting to be tried again, so that they reach
    /// the dead letter.
    #[tokio::test]
    async fn close_wakes_retries() {
        struct Down(std::sync::Arc<AtomicUsize>);
        impl Transport for Down {
            fn post(&self, _: &str, _: &[u8], _: Option<&Signature>) -> PostOutcome {
                self.0.fetch_add(1, Ordering::SeqCst);
                PostOutcome::Retryable("down".into())
            }
        }
        struct Dead(std::sync::Arc<AtomicUsize>);
        impl DeadLetter for Dead {
            fn fail(&self, _: &Event, _: &[u8], _: &str) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (posts, dead) = (std::sync::Arc::default(), std::sync::Arc::default());
        let opts = Options {
            retries: 3,
            backoff: MAX_BACKOFF,
            dlq: Some(Box::new(Dead(std::sync::Arc::clone(&dead)))),
            workers: 2,
            ..Default::default()
        };
        let down = Box::new(Down(std::sync::Arc::clone(&posts)));
        let n = Notifier::new("http://hook.test/", "", down, opts).unwrap();
        let n = std::sync::Arc::new(n);
        for _ in 0..5 {
            assert!(n.send(Event::default()));
        }
        for _ in 0..1000 {
            if posts.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(n.close(Duration::from_millis(50)).await, 0);
        assert_eq!(dead.load(Ordering::SeqCst), 5);
    }
}
