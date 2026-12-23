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
                    tracing::warn!(
                        "type" = ev.kind,
                        dropped = n,
                        "webhook: queue full, event dropped"
                    );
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
                tracing::error!(err = %e, "webhook: cannot start delivery thread");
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
        let mut attempts = 0u32;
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
            attempts += 1;
            let (err, again) = match self.transport.post(&self.url, &body, sig.as_ref()) {
                PostOutcome::Ok => return,
                PostOutcome::Terminal(e) => (e, false),
                PostOutcome::Retryable(e) => (e, true),
            };
            match err.strip_prefix("HTTP ") {
                Some(status) => {
                    tracing::warn!("type" = event.kind, status, "webhook: non-2xx response")
                }
                None => tracing::warn!("type" = event.kind, err, "webhook: deliver failed"),
            }
            last_err = err;
            if !again {
                break;
            }
        }
        if let Some(dlq) = &self.dlq {
            dlq.fail(&event, &body, &last_err);
        }
        tracing::warn!(
            "type" = event.kind,
            attempts,
            err = last_err,
            "webhook: giving up"
        );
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

/// The proxies the environment names, read as Go's net/http does:
/// `HTTPS_PROXY` / `HTTP_PROXY` by the scheme of the target, `NO_PROXY` for
/// the hosts reached directly (the lower-case names too, after the others).
#[derive(Clone, Debug, Default)]
struct ProxyEnv {
    http: String,
    https: String,
    no: String,
}

/// A proxy to go through.
#[derive(Debug, PartialEq, Eq)]
struct Proxy {
    /// `http(s)://`: how the proxy itself is spoken to. False for SOCKS 5.
    http: bool,
    at: Url,
    /// "user:password".
    credentials: Option<String>,
}

impl ProxyEnv {
    fn from_env() -> Self {
        let var = |name: &str| {
            [name.to_string(), name.to_lowercase()]
                .iter()
                .find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
                .unwrap_or_default()
        };
        ProxyEnv {
            http: var("HTTP_PROXY"),
            https: var("HTTPS_PROXY"),
            no: var("NO_PROXY"),
        }
    }

    /// The proxy for `u`, if any. This host is always reached directly.
    fn for_url(&self, u: &Url) -> Result<Option<Proxy>, String> {
        let proxy = if u.tls { &self.https } else { &self.http };
        if proxy.is_empty() || self.bypassed(&u.host, u.port) {
            return Ok(None);
        }
        let (scheme, rest) = proxy.split_once("://").unwrap_or(("http", proxy));
        let (http, tls, port) = match scheme {
            "http" => (true, false, 80),
            "https" => (true, true, 443),
            "socks5" | "socks5h" => (false, false, 1080),
            _ => return Err(format!("proxy: unsupported scheme {scheme:?}")),
        };
        let bad = || "proxy: malformed URL".to_string();
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (credentials, rest) = match rest[..end].rfind('@') {
            Some(i) => (
                Some(proxy_auth(&rest[..i]).ok_or_else(bad)?),
                &rest[i + 1..],
            ),
            None => (None, rest),
        };
        let as_url = format!("{}{rest}", if tls { "https://" } else { "http://" });
        let mut at = parse_url(&as_url).map_err(|_| bad())?;
        if !http && at.port == 80 && !rest.trim_end_matches('/').ends_with(":80") {
            at.port = port;
        }
        Ok(Some(Proxy {
            http,
            at,
            credentials,
        }))
    }

    fn bypassed(&self, host: &str, port: u16) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let ip = host.parse::<std::net::IpAddr>().ok();
        if host == "localhost" || ip.is_some_and(|i| i.to_canonical().is_loopback()) {
            return true;
        }
        self.no.split(',').any(|entry| {
            let e = entry.trim().to_ascii_lowercase();
            if e.is_empty() {
                return false;
            }
            if e == "*" {
                return true;
            }
            if e.contains('/') {
                let net = crate::gateway::IpNet::parse(&e);
                return ip.is_some_and(|i| net.is_ok_and(|n| n.contains(i)));
            }
            // host[:port], [v6][:port], v6
            let (e, only) = match e.strip_prefix('[').and_then(|r| r.split_once(']')) {
                Some((h, p)) => (h.to_string(), p.strip_prefix(':').map(str::to_string)),
                None => match e.split_once(':') {
                    Some((h, p)) if !p.contains(':') => (h.to_string(), Some(p.to_string())),
                    _ => (e.clone(), None),
                },
            };
            if only.is_some_and(|p| p != port.to_string()) {
                return false;
            }
            if let Ok(e) = e.parse::<std::net::IpAddr>() {
                return ip.is_some_and(|i| i.to_canonical() == e.to_canonical());
            }
            // "example.com" also stands for what is below it, ".example.com"
            // and "*.example.com" only for that.
            let e = e.strip_prefix('*').unwrap_or(&e);
            match e.strip_prefix('.') {
                Some(_) => host.ends_with(e),
                None => host == e || host.ends_with(&format!(".{e}")),
            }
        })
    }
}

/// "host:port", an IPv6 address in brackets.
fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// A TCP connection on which everything must be done by `until`.
struct Timed {
    tcp: std::net::TcpStream,
    until: std::time::Instant,
}

impl Timed {
    fn left(&self) -> std::io::Result<Option<Duration>> {
        match self.until.checked_duration_since(std::time::Instant::now()) {
            Some(d) if !d.is_zero() => Ok(Some(d)),
            _ => Err(std::io::ErrorKind::TimedOut.into()),
        }
    }
}

impl std::io::Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.set_read_timeout(self.left()?)?;
        self.tcp.read(buf)
    }
}

impl std::io::Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(self.left()?)?;
        self.tcp.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// Minimal blocking HTTP/1.1 POST client (`Connection: close`), with TLS
/// verified against the system's CA certificates for `https://` URLs, going
/// through the proxy the environment names.
pub struct HttpTransport {
    /// For one attempt in all.
    timeout: Duration,
    proxy: ProxyEnv,
}

type Stream = Box<dyn ReadWrite>;

impl HttpTransport {
    pub fn new(timeout: Duration) -> Self {
        HttpTransport {
            timeout,
            proxy: ProxyEnv::from_env(),
        }
    }

    fn connect(&self, u: &Url, until: std::time::Instant) -> std::io::Result<Stream> {
        use std::net::ToSocketAddrs;
        let mut last = std::io::Error::other("no address");
        for addr in (u.host.as_str(), u.port).to_socket_addrs()? {
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            match std::net::TcpStream::connect_timeout(&addr, left) {
                Ok(tcp) => return Ok(Box::new(Timed { tcp, until })),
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
        let until = std::time::Instant::now() + self.timeout;
        let host_hdr = match (u.tls, u.port) {
            (true, 443) | (false, 80) if u.host.contains(':') => format!("[{}]", u.host),
            (true, 443) | (false, 80) => u.host.clone(),
            _ => authority(&u.host, u.port),
        };
        let proxy = self.proxy.for_url(u)?;
        let mut target = u.path.clone();
        // (For the receiver; a proxy that only tunnels never sees it.)
        let mut extra = auth.map_or(String::new(), |a| format!("Authorization: {a}\r\n"));
        let mut s = match proxy {
            None => self
                .connect(u, until)
                .map_err(|e| format!("connect: {e}"))?,
            Some(p) => {
                let mut s = self
                    .connect(&p.at, until)
                    .map_err(|e| format!("connect to proxy: {e}"))?;
                if p.at.tls {
                    s = start_tls(s, &p.at.host).map_err(|e| format!("proxy: {e}"))?;
                }
                let auth = p.credentials.as_deref();
                if !p.http {
                    socks5(&mut s, u, auth).map_err(|e| format!("socks proxy: {e}"))?;
                } else {
                    let auth = auth.map_or(String::new(), |c| {
                        format!("Proxy-Authorization: {}\r\n", basic(c))
                    });
                    if u.tls {
                        let to = authority(&u.host, u.port);
                        let req = format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n{auth}\r\n");
                        let head = round_trip(&mut s, &[req.as_bytes()], b"\r\n\r\n")
                            .map_err(|e| format!("proxy: {e}"))?;
                        match parse_status(&head) {
                            Some(200..=299) => {}
                            Some(c) => return Err(format!("proxy refused CONNECT: {c}")),
                            None => return Err("proxy: malformed HTTP response".into()),
                        }
                    } else {
                        target = format!("http://{host_hdr}{target}");
                        extra.push_str(&auth);
                    }
                }
                s
            }
        };
        if let Some(sig) = signature {
            extra.push_str(&format!(
                "{TIMESTAMP_HEADER}: {}\r\n{SIGNATURE_HEADER}: {}\r\n",
                sig.timestamp, sig.signature
            ));
        }
        let req = format!(
            "POST {target} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: secmail-webhook\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\
             {extra}\r\n",
            body.len()
        );
        if u.tls {
            s = start_tls(s, &u.host)?;
        }
        // The status line is all that is needed.
        let head = round_trip(&mut s, &[req.as_bytes(), body], b"\r\n")
            .map_err(|e| format!("{}: {e}", if u.tls { "https" } else { "http" }))?;
        parse_status(&head).ok_or_else(|| "malformed HTTP response".to_string())
    }
}

/// The Proxy-Authorization value for a proxy URL's userinfo
/// (`user:password`, percent-encoded).
fn proxy_auth(userinfo: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut it = userinfo.bytes();
    while let Some(b) = it.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let hex = [it.next()?, it.next()?];
        out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
    }
    if !userinfo.contains(':') {
        out.push(b':');
    }
    String::from_utf8(out).ok()
}

fn basic(credentials: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(credentials);
    format!("Basic {b64}")
}

fn start_tls(s: Stream, host: &str) -> Result<Stream, String> {
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("tls name: {e}"))?;
    let conn = rustls::ClientConnection::new(crate::tls::client_config(false), name)
        .map_err(|e| format!("tls: {e}"))?;
    Ok(Box::new(rustls::StreamOwned::new(conn, s)))
}

/// Sends `req` and reads until `end` was seen (or 4 KiB, or the end).
fn round_trip(s: &mut Stream, req: &[&[u8]], end: &[u8]) -> std::io::Result<Vec<u8>> {
    for part in req {
        s.write_all(part)?;
    }
    s.flush()?;
    let mut head = Vec::new();
    let mut buf = [0u8; 512];
    while !head.windows(end.len()).any(|w| w == end) && head.len() < 4096 {
        let n = s.read(&mut buf)?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    Ok(head)
}

/// Asks a SOCKS 5 proxy (RFC 1928, 1929) for a connection to `u`'s host,
/// which the proxy resolves.
fn socks5(s: &mut Stream, u: &Url, credentials: Option<&str>) -> std::io::Result<()> {
    let bad = |m: &str| Err(std::io::Error::other(m.to_string()));
    let method = if credentials.is_some() { 2 } else { 0 };
    s.write_all(&[5, 1, method])?;
    s.flush()?;
    let mut two = [0u8; 2];
    s.read_exact(&mut two)?;
    if two != [5, method] {
        return bad("authentication method refused");
    }
    if let Some((user, pass)) = credentials.and_then(|c| c.split_once(':')) {
        let (Ok(ul), Ok(pl)) = (u8::try_from(user.len()), u8::try_from(pass.len())) else {
            return bad("credentials too long");
        };
        let req = [&[1, ul], user.as_bytes(), &[pl], pass.as_bytes()].concat();
        s.write_all(&req)?;
        s.flush()?;
        s.read_exact(&mut two)?;
        if two[1] != 0 {
            return bad("credentials refused");
        }
    }
    let Ok(len) = u8::try_from(u.host.len()) else {
        return bad("host name too long");
    };
    let mut req = match u.host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => [&[5, 1, 0, 1][..], &a.octets()].concat(),
        Ok(std::net::IpAddr::V6(a)) => [&[5, 1, 0, 4][..], &a.octets()].concat(),
        Err(_) => [&[5, 1, 0, 3, len][..], u.host.as_bytes()].concat(),
    };
    req.extend_from_slice(&u.port.to_be_bytes());
    s.write_all(&req)?;
    s.flush()?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[1] != 0 {
        return bad(&format!("connection refused ({})", head[1]));
    }
    let rest = match head[3] {
        1 => 4,
        4 => 16,
        _ => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n)?;
            usize::from(n[0])
        }
    };
    s.read_exact(&mut vec![0; rest + 2])
}

trait ReadWrite: std::io::Read + std::io::Write + Send {}
impl<T: std::io::Read + std::io::Write + Send> ReadWrite for T {}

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
        let mut o = std::fs::OpenOptions::new();
        o.create(true).append(true);
        // Events carry addresses and subjects.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        if let Err(e) = o
            .open(&self.path)
            .and_then(|mut f| f.write_all(format!("{line}\n").as_bytes()))
        {
            tracing::error!(err = %e, "webhook: dead letter not written");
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
            .with_dropped_counter(m.webhook_dropped.clone()),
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
        assert!(m.render().contains(r#"secmail_webhook_dropped_total 5"#));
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
    fn proxy_selection() {
        let env = ProxyEnv {
            http: "proxy.test:3128".into(),
            https: "http://u:p%40@proxy.test:8080/".into(),
            no: "internal.test, .sub.test,10.0.0.0/8,192.0.2.1,port.test:8443,*.star.test".into(),
        };
        let proxy = |u: &str| env.for_url(&parse_url(u).unwrap()).unwrap();
        let p = proxy("https://siem.test/hook").unwrap();
        assert_eq!((p.http, p.at.tls, p.at.port), (true, false, 8080));
        assert_eq!(p.credentials.as_deref(), Some("u:p@"));
        assert_eq!(proxy("http://siem.test/").unwrap().at.port, 3128);
        for direct in [
            "https://localhost/",
            "https://127.0.0.1:9/",
            "https://[::1]/",
            "https://internal.test/",
            "https://a.INTERNAL.test/",
            "https://a.sub.test/",
            "https://10.1.2.3/",
            "https://192.0.2.1/",
            "https://port.test:8443/",
            "https://x.star.test/",
        ] {
            assert_eq!(proxy(direct), None, "{direct}");
        }
        for proxied in [
            "https://notinternal.test/",
            "https://sub.test/",
            "https://11.1.2.3/",
            "https://port.test/",
            "https://star.test/",
        ] {
            assert!(proxy(proxied).is_some(), "{proxied}");
        }
        let with = |https: &str, no: &str| ProxyEnv {
            https: https.into(),
            no: no.into(),
            ..Default::default()
        };
        let u = parse_url("https://siem.test/").unwrap();
        assert_eq!(with("", "").for_url(&u), Ok(None));
        assert_eq!(with("p:1", "*").for_url(&u), Ok(None));
        assert!(with("ftp://p", "").for_url(&u).is_err());
        let p = with("socks5://p", "").for_url(&u).unwrap().unwrap();
        assert_eq!((p.http, p.at.port), (false, 1080));
    }

    /// Accepts one connection and plays `script`: (read until, answer).
    fn play(
        script: Vec<(&'static [u8], &'static [u8])>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<u8>>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut got = Vec::new();
            for (until, answer) in script {
                let mut b = [0u8; 1];
                while !got.ends_with(until) {
                    if s.read(&mut b).unwrap() == 0 {
                        return got;
                    }
                    got.push(b[0]);
                }
                s.write_all(answer).unwrap();
            }
            got
        });
        (addr, h)
    }

    #[test]
    fn posts_through_proxies() {
        let t = |http: String, https: String| HttpTransport {
            timeout: Duration::from_secs(5),
            proxy: ProxyEnv {
                http,
                https,
                no: String::new(),
            },
        };
        const OK: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
        // Plain: the whole URL is asked of the proxy.
        let (p, h) = play(vec![(b"{}", OK)]);
        let out = t(format!("http://u:p@{p}"), String::new()).post(
            "http://siem.test:8088/h?x=1",
            b"{}",
            None,
        );
        assert!(matches!(out, PostOutcome::Ok));
        let req = String::from_utf8(h.join().unwrap()).unwrap();
        assert!(req.starts_with("POST http://siem.test:8088/h?x=1 HTTP/1.1\r\n"));
        assert!(req.contains("Host: siem.test:8088\r\n"), "{req}");
        assert!(req.contains("Proxy-Authorization: Basic dTpw\r\n"), "{req}");
        // TLS: a tunnel, then a handshake (which this proxy ends).
        let connected: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
        let (p, h) = play(vec![(b"\r\n\r\n", connected), (b"\x16\x03\x01", b"")]);
        let out = t(String::new(), p.to_string()).post("https://siem.test/h", b"{}", None);
        assert!(matches!(&out, PostOutcome::Retryable(e) if e.starts_with("https: ")));
        let req = h.join().unwrap();
        assert!(req.starts_with(b"CONNECT siem.test:443 HTTP/1.1\r\nHost: siem.test:443\r\n"));
        let (p, h) = play(vec![(b"\r\n\r\n", b"HTTP/1.1 403 No\r\n\r\n")]);
        let out = t(String::new(), p.to_string()).post("https://siem.test/h", b"{}", None);
        assert!(matches!(&out, PostOutcome::Retryable(e) if e.contains("CONNECT: 403")));
        h.join().unwrap();
        // SOCKS 5.
        let (p, h) = play(vec![
            (b"\x05\x01\x00", b"\x05\x00"),
            (b"\x00\x50", b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50"),
            (b"{}", OK),
        ]);
        let out = t(format!("socks5://{p}"), String::new()).post("http://siem.test/", b"{}", None);
        assert!(matches!(out, PostOutcome::Ok));
        let got = h.join().unwrap();
        assert!(got[3..].starts_with(b"\x05\x01\x00\x03\x09siem.test\x00\x50POST / HTTP/1.1"));
    }

    /// An answer that trickles in does not hold the attempt past its time.
    #[test]
    fn attempt_is_bounded_in_all() {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            while s.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let started = std::time::Instant::now();
        let t = HttpTransport::new(Duration::from_millis(400));
        let out = t.post(&format!("http://{addr}/"), b"{}", None);
        assert!(matches!(out, PostOutcome::Retryable(_)));
        assert!(started.elapsed() < Duration::from_secs(5));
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
