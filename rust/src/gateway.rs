//! The inbound SMTP proxy. Port of the Go `internal/gateway` server: a before-
//! queue, lock-step proxy — MAIL and RCPT are forwarded to the upstream mail
//! server immediately, and the (possibly rewritten) message is relayed during
//! DATA, so the gateway needs no local spool.
//!
//! Hardening: optional client allow-list (outbound listener open-relay
//! protection), global and per-IP connection caps, idle and whole-session
//! timeouts, bounded command lines, a recipient cap, a cap on concurrent DATA
//! phases, strict RFC 5321 path parsing and in-sync draining of oversize
//! messages.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::{timeout, Instant};

use crate::mailbox::valid_mailbox;

use crate::tls::BoxIo;

use crate::smtpclient::{self, Client, DataError, LineRead, Options as UpstreamOptions};

/// Default idle timeout waiting for a client command or DATA bytes.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Default timeout for writing one reply to the client.
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default limit on the whole SMTP session (slow-loris defense).
pub const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Default cap on concurrent connections per listener.
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
/// Default cap on concurrent connections per client IP (IPv6: per /64).
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 50;
/// Default cap on recipients per transaction.
pub const DEFAULT_MAX_RECIPIENTS: usize = 100;
/// Default cap on a command line, including CRLF.
pub const DEFAULT_MAX_LINE_LENGTH: usize = 2048;
/// Default cap on concurrent DATA phases (messages buffered in memory).
pub const DEFAULT_MAX_CONCURRENT_DATA: usize = 32;
/// Limit on one DATA phase (client upload).
pub const DEFAULT_DATA_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Concurrent DATA phases from one client IP (or IPv6 /64).
pub const DEFAULT_MAX_DATA_PER_IP: usize = 8;

/// Reply text while the upstream connection is unavailable or was lost.
const UPSTREAM_LOST: &str = "4.4.1 Upstream mail server unavailable, please retry";
/// How long DATA waits for a free slot before answering 451.
const DATA_SLOT_WAIT: Duration = Duration::from_secs(30);
/// How long a session waits for message processing before deferring.
const PROCESS_WAIT: Duration = Duration::from_secs(5 * 60);
/// Protocol errors tolerated before the session is dropped.
const MAX_ERRORS: u32 = 20;

/// SMTP error reply.
#[derive(Clone, Debug)]
pub struct SmtpError {
    pub code: u16,
    pub message: String,
}

impl SmtpError {
    pub fn new(code: u16, message: &str) -> Self {
        SmtpError {
            code,
            message: message.to_string(),
        }
    }
}

/// The message envelope handed to the processor.
#[derive(Clone, Debug, Default)]
pub struct Envelope {
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub remote_addr: String,
    pub helo: String,
    pub tls: bool,
}

/// Outcome of processing a message before relay.
#[derive(Debug)]
pub enum ProcessError {
    /// The processor kept the message (DLP hold): client gets 250, nothing relayed.
    Held,
    /// Reply with this SMTP error to the client.
    Reject(SmtpError),
    /// Transient failure: the client should retry (451).
    TempFail,
}

/// Transforms (inbound) or inspects (outbound) a message before it is relayed.
#[async_trait]
pub trait MessageProcessor: Send + Sync {
    async fn process(&self, env: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError>;

    /// Like [`Self::process`] on a shared buffer. The proxy calls this one:
    /// processors that can pass the DATA bytes through (or hand them to the
    /// blocking pool) without copying override it. The default copies.
    async fn process_shared(&self, env: &Envelope, raw: Bytes) -> Result<Bytes, ProcessError> {
        self.process(env, &raw).await.map(Bytes::from)
    }
}

/// Default global budget of DATA bytes being processed at once, all
/// listeners together (`smtp.max_inflight_bytes`).
pub const DEFAULT_MAX_INFLIGHT_BYTES: usize = 512 << 20;
/// How long a message waits for budget, per growth step while it is read,
/// before 452.
const BUDGET_WAIT: Duration = if cfg!(test) {
    Duration::from_millis(300)
} else {
    Duration::from_secs(5)
};
/// Smallest step by which a message's reservation grows while it is read.
const BUDGET_CHUNK: usize = 64 << 10;

/// A budget of message bytes in flight (received and being processed or
/// relayed). Processing makes a few copies of a message (MIME tree, rewritten
/// output, signature input), so peak memory is a small multiple of this.
/// Permits are KiB so budgets beyond 4 GiB fit the semaphore's u32 counts.
#[derive(Clone)]
pub struct ByteBudget {
    sem: Arc<Semaphore>,
    total_kib: u32,
}

impl ByteBudget {
    pub fn new(bytes: usize) -> Self {
        let kib = u32::try_from(bytes.div_ceil(1024))
            .unwrap_or(u32::MAX)
            .max(1);
        ByteBudget {
            sem: Arc::new(Semaphore::new(kib as usize)),
            total_kib: kib,
        }
    }

    fn kib(&self, bytes: usize) -> u32 {
        u32::try_from(bytes.div_ceil(1024))
            .unwrap_or(u32::MAX)
            .clamp(1, self.total_kib)
    }

    /// Reserves `bytes`, waiting up to `wait`. A message larger than the
    /// whole budget reserves all of it (it is still processed, alone).
    pub async fn acquire(
        &self,
        bytes: usize,
        wait: Duration,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let n = self.kib(bytes);
        match timeout(wait, self.sem.clone().acquire_many_owned(n)).await {
            Ok(Ok(p)) => Some(p),
            _ => None,
        }
    }

    /// Bytes currently free.
    pub fn available(&self) -> usize {
        self.sem.available_permits() * 1024
    }

    /// An empty reservation that grows as a message is read (see
    /// [`Reservation`]); `cap` (0 = none) bounds read-ahead growth.
    fn reservation(&self, cap: usize, wait: Duration) -> Reservation {
        Reservation {
            budget: self.clone(),
            permit: None,
            cap,
            wait,
        }
    }
}

/// A message's share of the [`ByteBudget`], reserved incrementally while
/// DATA is read so the budget bounds received bytes, not only processed
/// ones. Each growth step waits at most `wait` for room, so a slow large
/// message is not refused merely for having been read for a while.
struct Reservation {
    budget: ByteBudget,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    cap: usize,
    wait: Duration,
}

impl Reservation {
    fn held_kib(&self) -> u32 {
        self.permit
            .as_ref()
            .map(|p| p.num_permits() as u32)
            .unwrap_or(0)
    }

    /// Bytes covered (unbounded once the whole budget is held: a message
    /// larger than the budget is still processed, alone).
    fn covered(&self) -> usize {
        let held = self.held_kib();
        if held >= self.budget.total_kib {
            usize::MAX
        } else {
            held as usize * 1024
        }
    }

    fn add(&mut self, p: tokio::sync::OwnedSemaphorePermit) {
        match self.permit.as_mut() {
            Some(have) => have.merge(p),
            None => self.permit = Some(p),
        }
    }

    /// Grows the reservation to cover `bytes`, reading ahead (doubling, at
    /// least [`BUDGET_CHUNK`], within `cap`) when the budget has room now.
    async fn grow(&mut self, bytes: usize) -> Option<usize> {
        if bytes <= self.covered() {
            return Some(self.covered());
        }
        let held = self.held_kib();
        let mut ahead = bytes
            .max(held as usize * 2048)
            .max(bytes.saturating_add(BUDGET_CHUNK));
        if self.cap > 0 {
            ahead = ahead.min(self.cap.max(bytes));
        }
        let ahead = self.budget.kib(ahead);
        if ahead > held {
            if let Ok(p) = self.budget.sem.clone().try_acquire_many_owned(ahead - held) {
                self.add(p);
                return Some(self.covered());
            }
        }
        let need = self.budget.kib(bytes).saturating_sub(held);
        if need == 0 {
            return Some(self.covered());
        }
        match timeout(self.wait, self.budget.sem.clone().acquire_many_owned(need)).await {
            Ok(Ok(p)) => {
                self.add(p);
                Some(self.covered())
            }
            _ => None,
        }
    }

    /// Returns what was reserved beyond `bytes` (read-ahead) to the budget.
    fn trim_to(&mut self, bytes: usize) {
        let keep = self.budget.kib(bytes);
        if let Some(p) = self.permit.as_mut() {
            let held = p.num_permits() as u32;
            if held > keep {
                drop(p.split((held - keep) as usize));
            }
        }
    }
}

impl smtpclient::DataReserve for Reservation {
    async fn reserve(&mut self, bytes: usize) -> Option<usize> {
        self.grow(bytes).await
    }
}

/// Consulted at connection time (DNSBL). A `Some` rejects the connection.
#[async_trait]
pub trait ConnGate: Send + Sync {
    async fn gate(&self, ip: IpAddr) -> Option<SmtpError>;
}

/// Defers the first delivery of each unseen triplet (greylisting).
pub trait Greylister: Send + Sync {
    fn allow(&self, ip: &str, from: &str, to: &str) -> bool;
}

/// Caps the per-client-IP message rate.
pub trait RateLimiter: Send + Sync {
    fn allow(&self, key: &str) -> bool;
}

impl Greylister for crate::greylist::Greylist {
    fn allow(&self, ip: &str, from: &str, to: &str) -> bool {
        crate::greylist::Greylist::allow(self, ip, from, to)
    }
}
impl RateLimiter for crate::ratelimit::Limiter {
    fn allow(&self, key: &str) -> bool {
        crate::ratelimit::Limiter::allow(self, key)
    }
}

/// Backend configuration. Zero numeric/duration limits select the
/// `DEFAULT_*` constants of this module.
#[derive(Default)]
pub struct BackendOptions {
    pub recipient_domains: Vec<String>,
    pub sender_domains: Vec<String>,
    pub upstream: UpstreamOptions,
    pub name: String,
    pub hostname: String,
    /// Maximum message size in bytes (0 = unlimited).
    pub max_message_bytes: usize,
    pub conn_gate: Option<Arc<dyn ConnGate>>,
    pub greylist: Option<Arc<dyn Greylister>>,
    pub rate_limit: Option<Arc<dyn RateLimiter>>,
    /// Offer STARTTLS with this server configuration.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Refuse MAIL until the client has negotiated TLS.
    pub require_tls: bool,
    /// When non-empty, only peers inside these IPs/CIDRs may connect; others
    /// get 554 and are disconnected. Invalid entries are ignored (logged), and
    /// a non-empty list with no valid entry rejects everyone (fail closed).
    pub allowed_clients: Vec<String>,
    /// Idle timeout per client read (0 -> [`DEFAULT_READ_TIMEOUT`]).
    pub read_timeout: Duration,
    /// Timeout per client write (0 -> [`DEFAULT_WRITE_TIMEOUT`]).
    pub write_timeout: Duration,
    /// Limit on the whole session (0 -> [`DEFAULT_SESSION_TIMEOUT`]).
    pub session_timeout: Duration,
    /// Concurrent connections (0 -> [`DEFAULT_MAX_CONNECTIONS`]).
    pub max_connections: usize,
    /// Concurrent connections per IP / IPv6 /64
    /// (0 -> [`DEFAULT_MAX_CONNECTIONS_PER_IP`]).
    pub max_connections_per_ip: usize,
    /// Recipients per transaction (0 -> [`DEFAULT_MAX_RECIPIENTS`]).
    pub max_recipients: usize,
    /// Command line length incl. CRLF (0 -> [`DEFAULT_MAX_LINE_LENGTH`]).
    pub max_line_length: usize,
    /// Concurrent DATA phases (0 -> [`DEFAULT_MAX_CONCURRENT_DATA`]).
    pub max_concurrent_data: usize,
    /// Limit on one DATA upload (0 -> [`DEFAULT_DATA_TIMEOUT`]).
    pub data_timeout: Duration,
    /// Concurrent DATA phases per client IP (0 -> [`DEFAULT_MAX_DATA_PER_IP`]).
    pub max_data_per_ip: usize,
    /// Concurrent DATA phases per envelope sender (0 -> no limit). One over it
    /// waits for its turn before it takes a slot of `max_concurrent_data`.
    pub max_data_per_sender: usize,
    /// Message bytes in flight; share one budget between listeners for a
    /// global cap (None -> a private [`DEFAULT_MAX_INFLIGHT_BYTES`] budget).
    pub inflight: Option<ByteBudget>,
    /// Counts messages by result (`secmail_inbound_messages_total`): set it on
    /// the inbound listener only.
    pub metrics: Option<Arc<crate::metrics::Metrics>>,
}

/// An IP network (address + prefix length) from `allowed_clients`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// Parses "192.0.2.7", "192.0.2.0/24", "2001:db8::/32" or "[::1]".
    pub fn parse(s: &str) -> Result<IpNet, String> {
        let s = s.trim();
        let (a, p) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let a = a.trim_start_matches('[').trim_end_matches(']');
        let addr: IpAddr = a.parse().map_err(|_| format!("invalid IP/CIDR {s:?}"))?;
        let addr = addr.to_canonical();
        let max: u8 = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            None => max,
            Some(p) => {
                let mut n: u8 = p.parse().map_err(|_| format!("invalid prefix in {s:?}"))?;
                // An IPv4-mapped IPv6 CIDR (::ffff:a.b.c.d/120) maps onto IPv4.
                if addr.is_ipv4() && a.contains(':') {
                    n = n
                        .checked_sub(96)
                        .ok_or_else(|| format!("invalid prefix in {s:?}"))?;
                }
                if n > max {
                    return Err(format!("invalid prefix in {s:?}"));
                }
                n
            }
        };
        Ok(IpNet { addr, prefix })
    }

    /// Whether `ip` lies inside the network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(n) & mask == u32::from(i) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(i) & mask
            }
            _ => false,
        }
    }
}

/// The key connection caps, rate limits and greylisting use for a client:
/// the address itself for IPv4, its /64 for IPv6 (one end site).
fn ip_bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        v4 => v4,
    }
}

fn ip_key(ip: IpAddr) -> String {
    match ip_bucket(ip) {
        IpAddr::V6(v6) => format!("{v6}/64"),
        v4 => v4.to_string(),
    }
}

type ConnCounts = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// Takes one slot for `ip` (bucketed) from `counts` unless `max` are in use.
fn take_slot(counts: &ConnCounts, max: usize, ip: IpAddr) -> Option<IpSlot> {
    let key = ip_bucket(ip);
    let mut m = counts.lock().unwrap_or_else(|e| e.into_inner());
    let c = m.entry(key).or_insert(0);
    if *c >= max {
        if *c == 0 {
            m.remove(&key);
        }
        return None;
    }
    *c += 1;
    Some(IpSlot {
        counts: counts.clone(),
        key,
    })
}

/// Holds one per-IP connection slot; releases it on drop.
struct IpSlot {
    counts: ConnCounts,
    key: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut m = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = m.get_mut(&self.key) {
            *c -= 1;
            if *c == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// Effective limits after applying defaults.
#[derive(Clone, Copy)]
struct Limits {
    read: Duration,
    write: Duration,
    session: Duration,
    max_recipients: usize,
    max_line: usize,
    data: Duration,
}

/// The inbound/outbound backend.
pub struct Backend {
    proc: Arc<dyn MessageProcessor>,
    opts: BackendOptions,
    /// `None` = any client may connect.
    allowed: Option<Vec<IpNet>>,
    limits: Limits,
    conn_sem: Arc<Semaphore>,
    data_sem: Arc<Semaphore>,
    per_ip: ConnCounts,
    max_per_ip: usize,
    data_per_ip: ConnCounts,
    max_data_per_ip: usize,
    data_per_sender: SenderSlots,
    inflight: ByteBudget,
}

/// The slots of the envelope senders with messages in DATA (or waiting), and
/// how many messages those are.
type SenderSlots = Arc<Mutex<HashMap<String, (Arc<Semaphore>, usize)>>>;

/// The mailbox an envelope sender stands for: a tag ("user+tag@") does not
/// make another one.
fn sender_key(from: &str) -> String {
    let from = from.to_lowercase();
    match (from.find('+'), from.rfind('@')) {
        (Some(plus), Some(at)) if plus > 0 && plus < at => {
            format!("{}{}", &from[..plus], &from[at..])
        }
        _ => from,
    }
}

/// A slot of a sender (or the wait for one), given back when dropped.
struct SenderSlot {
    slots: SenderSlots,
    key: String,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl SenderSlot {
    /// Waits for one of `max` slots of `from`.
    async fn take(slots: &SenderSlots, max: usize, from: &str) -> Self {
        let key = sender_key(from);
        let sem = {
            let mut m = slots.lock().unwrap_or_else(|e| e.into_inner());
            let e = m
                .entry(key.clone())
                .or_insert_with(|| (Arc::new(Semaphore::new(max)), 0));
            e.1 += 1;
            e.0.clone()
        };
        let mut slot = SenderSlot {
            slots: slots.clone(),
            key,
            permit: None,
        };
        slot.permit = sem.acquire_owned().await.ok();
        slot
    }
}

impl Drop for SenderSlot {
    fn drop(&mut self) {
        self.permit = None;
        let mut m = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = m.get_mut(&self.key) {
            e.1 -= 1;
            if e.1 == 0 {
                m.remove(&self.key);
            }
        }
    }
}

fn or_default<T: PartialEq + Default>(v: T, d: T) -> T {
    if v == T::default() {
        d
    } else {
        v
    }
}

impl Backend {
    pub fn new(proc: Arc<dyn MessageProcessor>, mut opts: BackendOptions) -> Self {
        if opts.name.is_empty() {
            opts.name = "inbound".into();
        }
        if opts.hostname.is_empty() {
            opts.hostname = "localhost".into();
        }
        let allowed = if opts.allowed_clients.is_empty() {
            None
        } else {
            let mut nets = Vec::new();
            for c in &opts.allowed_clients {
                match IpNet::parse(c) {
                    Ok(n) => nets.push(n),
                    Err(e) => eprintln!("smtp {}: allowed_clients: {e} (ignored)", opts.name),
                }
            }
            Some(nets)
        };
        let limits = Limits {
            read: or_default(opts.read_timeout, DEFAULT_READ_TIMEOUT),
            write: or_default(opts.write_timeout, DEFAULT_WRITE_TIMEOUT),
            session: or_default(opts.session_timeout, DEFAULT_SESSION_TIMEOUT),
            max_recipients: or_default(opts.max_recipients, DEFAULT_MAX_RECIPIENTS),
            max_line: or_default(opts.max_line_length, DEFAULT_MAX_LINE_LENGTH),
            data: or_default(opts.data_timeout, DEFAULT_DATA_TIMEOUT),
        };
        let max_data_per_ip = or_default(opts.max_data_per_ip, DEFAULT_MAX_DATA_PER_IP);
        let max_conn = or_default(opts.max_connections, DEFAULT_MAX_CONNECTIONS);
        let max_data = or_default(opts.max_concurrent_data, DEFAULT_MAX_CONCURRENT_DATA);
        let max_per_ip = or_default(opts.max_connections_per_ip, DEFAULT_MAX_CONNECTIONS_PER_IP);
        let inflight = opts
            .inflight
            .clone()
            .unwrap_or_else(|| ByteBudget::new(DEFAULT_MAX_INFLIGHT_BYTES));
        Backend {
            proc,
            opts,
            allowed,
            limits,
            conn_sem: Arc::new(Semaphore::new(max_conn)),
            data_sem: Arc::new(Semaphore::new(max_data)),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_per_ip,
            data_per_ip: Arc::new(Mutex::new(HashMap::new())),
            max_data_per_ip,
            data_per_sender: Default::default(),
            inflight,
        }
    }

    /// Counts how a message ended by the final reply to DATA: relayed (2xx),
    /// tempfail (4xx) or rejected (5xx).
    fn count_message(&self, code: u16) {
        let result = match code / 100 {
            2 => "relayed",
            4 => "tempfail",
            _ => "rejected",
        };
        if let Some(m) = &self.opts.metrics {
            m.inbound_messages.with_label_values(&[result]).inc();
        }
    }

    /// Serves the SMTP proxy on `listener`. Accept errors (e.g. EMFILE) are
    /// logged and retried after a short pause; this never returns normally.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    eprintln!("smtp {}: accept: {e}", self.opts.name);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let backend = self.clone();
            tokio::spawn(async move {
                backend.handle_conn(stream, peer).await;
            });
        }
    }

    fn client_allowed(&self, ip: IpAddr) -> bool {
        match &self.allowed {
            None => true,
            Some(nets) => nets.iter().any(|n| n.contains(ip)),
        }
    }

    fn ip_slot(&self, ip: IpAddr) -> Option<IpSlot> {
        take_slot(&self.per_ip, self.max_per_ip, ip)
    }

    /// Writes one reply and closes, bounded by the write timeout.
    async fn refuse(&self, mut stream: TcpStream, code: u16, msg: &str) {
        let line = format!("{code} {msg}\r\n");
        let _ = timeout(self.limits.write.min(Duration::from_secs(10)), async {
            stream.write_all(line.as_bytes()).await?;
            stream.shutdown().await
        })
        .await;
    }

    /// Applies the connection-level policy (allow-list, caps) and runs the
    /// session under the overall deadline.
    /// Sends DATA upstream and waits for 354. The upstream session has sat
    /// idle while the client sent the message and it was processed, so the
    /// upstream may have closed it (idle timeout). In that case — and only
    /// then: nothing of the message was sent, so it cannot be delivered
    /// twice — redial and replay MAIL FROM and the accepted RCPTs. A failed
    /// replay is reported as a transport error (451, client retries).
    async fn start_upstream_data<'a>(
        &self,
        txn: &'a mut Txn,
    ) -> Result<&'a mut Client, smtpclient::Error> {
        let first = match txn.up.as_mut() {
            Some(c) => c.data_start().await,
            None => Err(smtpclient::Error::Transport("no upstream".into())),
        };
        match first {
            Err(e) if e.connection_lost() => {}
            Err(e) => return Err(e),
            Ok(()) => return Ok(txn.up.as_mut().expect("upstream present")),
        }
        txn.up = None;
        // Any failure here, a recipient the new connection rejects with 5xx
        // included, defers the whole message (451). Dropping that recipient
        // and delivering to the rest is not honest: the client already got
        // 250 for it, SMTP has no per-recipient reply after DATA (that is
        // LMTP), and we generate no DSN, so the recipient would be lost
        // silently. On the client's retry the RCPT reaches the upstream
        // directly and gets its 5xx there, so every recipient ends with a
        // truthful outcome.
        let replay = async {
            let mut c = Client::dial(&self.opts.upstream).await?;
            c.mail(&txn.from).await?;
            for r in &txn.rcpt {
                c.rcpt(r).await?;
            }
            c.data_start().await?;
            Ok::<Client, smtpclient::Error>(c)
        };
        match replay.await {
            Ok(c) => Ok(txn.up.insert(c)),
            Err(e) => {
                eprintln!(
                    "smtp {}: upstream replay after lost connection failed: {e}",
                    self.opts.name
                );
                Err(smtpclient::Error::Transport(e.to_string()))
            }
        }
    }

    async fn handle_conn(&self, stream: TcpStream, peer: SocketAddr) {
        let ip = peer.ip().to_canonical();
        if !self.client_allowed(ip) {
            self.refuse(
                stream,
                554,
                "5.7.1 Client host not authorized to use this server",
            )
            .await;
            return;
        }
        let _permit = match self.conn_sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                self.refuse(stream, 421, "4.3.2 Too many connections, try again later")
                    .await;
                return;
            }
        };
        let _slot = match self.ip_slot(ip) {
            Some(s) => s,
            None => {
                self.refuse(stream, 421, "4.7.0 Too many connections from your host")
                    .await;
                return;
            }
        };
        let _ = stream.set_nodelay(true);
        let deadline = Instant::now() + self.limits.session;
        // Hard backstop in case a step outside the client I/O wrappers stalls.
        let backstop = self.limits.session + self.limits.read + self.limits.write;
        let _ = timeout(backstop, self.handle(stream, peer, ip, deadline)).await;
    }

    async fn handle(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        ip: IpAddr,
        deadline: Instant,
    ) -> std::io::Result<()> {
        let remote = peer.to_string();
        let key = ip_key(ip);
        let lim = self.limits;
        let mut conn = Conn {
            io: BufReader::new(Box::new(stream)),
            write_to: lim.write,
        };
        let mut tls_on = false;

        // Connection gate (DNSBL).
        if let Some(gate) = &self.opts.conn_gate {
            if let Some(err) = gate.gate(ip).await {
                conn.reply(err.code, &err.message).await?;
                return Ok(());
            }
        }

        conn.reply(220, &format!("{} ESMTP secmail", self.opts.hostname))
            .await?;

        let mut txn = Txn::default();
        let mut helo = String::new();
        let mut errors = 0u32;
        let mut buf = Vec::with_capacity(256);

        loop {
            if errors >= MAX_ERRORS {
                conn.reply(421, "4.7.0 Too many errors, closing connection")
                    .await?;
                break;
            }
            // Read one command line, bounded in size and time.
            let now = Instant::now();
            if now >= deadline {
                conn.reply(421, "4.4.2 Session time limit exceeded, closing connection")
                    .await?;
                break;
            }
            let wait = lim.read.min(deadline - now);
            let r = match timeout(
                wait,
                smtpclient::read_line_limited(&mut conn.io, &mut buf, lim.max_line),
            )
            .await
            {
                Ok(r) => r?,
                Err(_) => {
                    let msg = if Instant::now() >= deadline {
                        "4.4.2 Session time limit exceeded, closing connection"
                    } else {
                        "4.4.2 Idle timeout, closing connection"
                    };
                    conn.reply(421, msg).await?;
                    break;
                }
            };
            match r {
                LineRead::Eof => break,
                LineRead::TooLong => {
                    errors += 1;
                    conn.reply(500, "5.5.2 Line too long").await?;
                    continue;
                }
                LineRead::Line => {}
            }
            let line = String::from_utf8_lossy(&buf);
            let line = line.trim_end_matches(['\r', '\n']);
            let (cmd, arg) = split_cmd(line);
            match cmd.as_str() {
                "HELO" | "EHLO" => {
                    if arg.is_empty() || arg.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        errors += 1;
                        conn.reply(501, &format!("5.5.4 Syntax: {cmd} hostname"))
                            .await?;
                        continue;
                    }
                    // RFC 5321 §4.1.4: HELO/EHLO resets the transaction.
                    txn.abort().await;
                    helo = arg.to_string();
                    if cmd == "HELO" {
                        conn.reply(250, &format!("{} greets {arg}", self.opts.hostname))
                            .await?;
                    } else {
                        let mut lines = vec![
                            format!("{} greets {arg}", self.opts.hostname),
                            "8BITMIME".to_string(),
                            "ENHANCEDSTATUSCODES".to_string(),
                        ];
                        if self.opts.max_message_bytes > 0 {
                            lines.push(format!("SIZE {}", self.opts.max_message_bytes));
                        }
                        if self.opts.tls.is_some() && !tls_on {
                            lines.push("STARTTLS".to_string());
                        }
                        conn.reply_multi(250, &lines).await?;
                    }
                }
                "STARTTLS" => {
                    let cfg = match (&self.opts.tls, tls_on) {
                        (Some(c), false) => c.clone(),
                        (_, true) => {
                            errors += 1;
                            conn.reply(503, "5.5.1 TLS already active").await?;
                            continue;
                        }
                        (None, _) => {
                            errors += 1;
                            conn.reply(502, "5.5.1 Command not implemented").await?;
                            continue;
                        }
                    };
                    if !arg.is_empty() {
                        errors += 1;
                        conn.reply(501, "5.5.4 Syntax: STARTTLS").await?;
                        continue;
                    }
                    conn.reply(220, "2.0.0 Ready to start TLS").await?;
                    // into_inner drops any pipelined plaintext (command injection).
                    let io = conn.take_io().into_inner();
                    let wait = lim
                        .read
                        .min(deadline.saturating_duration_since(Instant::now()));
                    let tls = match timeout(wait, crate::tls::accept(io, cfg)).await {
                        Ok(r) => r?,
                        Err(_) => return Ok(()),
                    };
                    conn.io = BufReader::new(tls);
                    tls_on = true;
                    // RFC 3207 §4.2: discard all prior session state.
                    helo.clear();
                    txn.abort().await;
                    if let Some(mut c) = txn.up.take() {
                        let _ = c.quit().await;
                    }
                }
                "MAIL" => {
                    // A new MAIL starts over: close any open upstream transaction
                    // first so a rejected MAIL can never leave the previous one
                    // usable.
                    txn.abort().await;
                    if self.opts.require_tls && !tls_on {
                        conn.reply(530, "5.7.0 Must issue a STARTTLS command first")
                            .await?;
                        continue;
                    }
                    let (addr, params) = match parse_path(arg, "FROM") {
                        Ok(v) => v,
                        Err(e) => {
                            errors += 1;
                            conn.reply(501, &format!("5.5.4 {e}")).await?;
                            continue;
                        }
                    };
                    let mut bad_param = None;
                    let mut declared = None;
                    for (k, v) in &params {
                        match (k.as_str(), v) {
                            ("SIZE", Some(v)) => match v.parse::<u64>() {
                                Ok(n) => {
                                    declared = usize::try_from(n).ok();
                                    let max = self.opts.max_message_bytes as u64;
                                    if max > 0 && n > max {
                                        bad_param = Some((
                                            552,
                                            "5.3.4 Message size exceeds fixed maximum message size",
                                        ));
                                    }
                                }
                                Err(_) => bad_param = Some((501, "5.5.4 Invalid SIZE parameter")),
                            },
                            ("BODY", Some(v))
                                if v.eq_ignore_ascii_case("7BIT")
                                    || v.eq_ignore_ascii_case("8BITMIME") => {}
                            _ => bad_param = Some((555, "5.5.4 Unsupported MAIL parameter")),
                        }
                        if bad_param.is_some() {
                            break;
                        }
                    }
                    if let Some((code, msg)) = bad_param {
                        conn.reply(code, msg).await?;
                        continue;
                    }
                    if self
                        .opts
                        .rate_limit
                        .as_ref()
                        .map(|r| !r.allow(&key))
                        .unwrap_or(false)
                    {
                        conn.reply(451, "4.7.1 Message rate limit exceeded, please slow down")
                            .await?;
                        continue;
                    }
                    // The null sender is allowed: out-of-office replies, read
                    // receipts and non-delivery reports have it.
                    if !addr.is_empty()
                        && !self.opts.sender_domains.is_empty()
                        && !domain_in(&addr, &self.opts.sender_domains)
                    {
                        conn.reply(550, "5.7.1 Sender domain not allowed").await?;
                        continue;
                    }
                    // A connection kept from an earlier transaction may have
                    // been closed by the upstream's idle timeout meanwhile:
                    // redial once if it turns out to be gone.
                    let mut res = match txn.up.as_mut() {
                        Some(c) => c.mail(&addr).await,
                        None => Err(smtpclient::Error::Transport("no upstream".into())),
                    };
                    if matches!(&res, Err(e) if e.connection_lost()) {
                        txn.up = None;
                        match Client::dial(&self.opts.upstream).await {
                            Ok(mut c) => {
                                res = c.mail(&addr).await;
                                txn.up = Some(c);
                            }
                            Err(_) => {
                                conn.reply(451, UPSTREAM_LOST).await?;
                                continue;
                            }
                        }
                    }
                    match res {
                        Ok(()) => {
                            txn.from = addr;
                            txn.size = declared;
                            txn.mail_ok = true;
                            txn.inflight = Some(crate::shutdown::global().enter());
                            txn.open = true;
                            conn.reply(250, "2.1.0 OK").await?;
                        }
                        Err(e) => conn.upstream_err(e, &mut txn.up).await?,
                    }
                }
                "RCPT" => {
                    if txn.broken {
                        conn.reply(451, UPSTREAM_LOST).await?;
                        continue;
                    }
                    if !txn.mail_ok || txn.up.is_none() {
                        errors += 1;
                        conn.reply(503, "5.5.1 Need MAIL command").await?;
                        continue;
                    }
                    let addr = match parse_path(arg, "TO") {
                        Ok((a, p)) if p.is_empty() && !a.is_empty() => a,
                        Ok((a, _)) if a.is_empty() => {
                            errors += 1;
                            conn.reply(501, "5.1.3 Bad recipient address syntax")
                                .await?;
                            continue;
                        }
                        Ok(_) => {
                            conn.reply(555, "5.5.4 Unsupported RCPT parameter").await?;
                            continue;
                        }
                        Err(e) => {
                            errors += 1;
                            conn.reply(501, &format!("5.5.4 {e}")).await?;
                            continue;
                        }
                    };
                    if txn.rcpt.len() >= lim.max_recipients {
                        // Not a protocol error: the client sends DATA for the
                        // accepted recipients and retries the rest later.
                        conn.reply(452, "4.5.3 Too many recipients").await?;
                        continue;
                    }
                    if !self.opts.recipient_domains.is_empty()
                        && !domain_in(&addr, &self.opts.recipient_domains)
                    {
                        errors += 1;
                        conn.reply(550, "5.7.1 Relaying denied").await?;
                        continue;
                    }
                    if let Some(gl) = &self.opts.greylist {
                        let sender = if txn.from.is_empty() {
                            "<>"
                        } else {
                            txn.from.as_str()
                        };
                        if !gl.allow(&key, sender, &addr) {
                            // Not counted as a protocol error (a first-time
                            // sender to many recipients would never get
                            // through); the greylist's per-IP quota bounds
                            // what one client can insert.
                            conn.reply(451, "4.7.1 Greylisted, please retry shortly")
                                .await?;
                            continue;
                        }
                    }
                    let res = match txn.up.as_mut() {
                        Some(c) => c.rcpt(&addr).await,
                        None => continue,
                    };
                    match res {
                        Ok(()) => {
                            txn.rcpt.push(addr);
                            conn.reply(250, "2.1.5 OK").await?;
                        }
                        Err(e) if e.connection_lost() => {
                            // The upstream transaction is gone, but the
                            // client holds 250s for earlier recipients: keep
                            // the envelope and defer everything (451, never
                            // 5xx) until RSET or a new MAIL re-dials.
                            txn.up = None;
                            txn.broken = true;
                            conn.reply(451, UPSTREAM_LOST).await?;
                        }
                        Err(e) => conn.upstream_err(e, &mut txn.up).await?,
                    }
                }
                "DATA" => {
                    if txn.broken {
                        self.count_message(451);
                        conn.reply(451, UPSTREAM_LOST).await?;
                        continue;
                    }
                    if !txn.mail_ok || txn.up.is_none() || txn.rcpt.is_empty() {
                        errors += 1;
                        conn.reply(503, "5.5.1 Need RCPT command").await?;
                        continue;
                    }
                    let _data_slot = match take_slot(&self.data_per_ip, self.max_data_per_ip, ip) {
                        Some(s) => s,
                        None => {
                            txn.abort().await;
                            self.count_message(451);
                            conn.reply(451, "4.7.0 Too many concurrent messages from your host")
                                .await?;
                            continue;
                        }
                    };
                    let slot = async {
                        let sender = match self.opts.max_data_per_sender {
                            0 => None,
                            max => {
                                let slots = &self.data_per_sender;
                                Some(SenderSlot::take(slots, max, &txn.from).await)
                            }
                        };
                        let permit = self.data_sem.clone().acquire_owned().await;
                        permit.map(|p| (sender, p))
                    };
                    let _data_permit = match timeout(DATA_SLOT_WAIT, slot).await {
                        Ok(Ok(p)) => p,
                        _ => {
                            txn.abort().await;
                            self.count_message(451);
                            conn.reply(451, "4.3.2 System busy, please retry").await?;
                            continue;
                        }
                    };
                    // Global in-flight budget, reserved as the message is
                    // read: the message and the copies processing makes of
                    // it must fit, or the client retries. A declared SIZE
                    // reserves at most one small chunk before 354 (a client
                    // idling in DATA must not pin budget for bytes it never
                    // sends); the rest grows as bytes actually arrive.
                    let mut budget = self
                        .inflight
                        .reservation(self.opts.max_message_bytes, BUDGET_WAIT);
                    if let Some(n) = txn.size.filter(|&n| n > 0) {
                        let max = self.opts.max_message_bytes;
                        let n = if max > 0 { n.min(max) } else { n };
                        if budget.grow(n.min(BUDGET_CHUNK)).await.is_none() {
                            txn.abort().await;
                            self.count_message(452);
                            conn.reply(452, "4.3.1 Insufficient system resources, please retry")
                                .await?;
                            continue;
                        }
                    }
                    conn.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
                        .await?;
                    let remaining = deadline
                        .saturating_duration_since(Instant::now())
                        .min(lim.data);
                    let read = timeout(
                        remaining,
                        smtpclient::read_data_reserved(
                            &mut conn.io,
                            self.opts.max_message_bytes,
                            Some(lim.read),
                            &mut budget,
                        ),
                    )
                    .await;
                    let raw = match read {
                        Ok(Ok(mut b)) => {
                            // The read buffer grew by doubling: return the
                            // slack before it is held through processing.
                            if b.capacity() > b.len() + b.len() / 4 + 4096 {
                                b.shrink_to_fit();
                            }
                            Bytes::from(b)
                        }
                        Ok(Err(DataError::NoBudget)) => {
                            // Drained through the terminator: still in sync.
                            drop(budget);
                            txn.abort().await;
                            self.count_message(452);
                            conn.reply(452, "4.3.1 Insufficient system resources, please retry")
                                .await?;
                            continue;
                        }
                        Ok(Err(DataError::TooLarge)) => {
                            // The rest of the message was drained, so the
                            // session is still in sync.
                            txn.abort().await;
                            self.count_message(552);
                            conn.reply(552, "5.3.4 Message too big").await?;
                            continue;
                        }
                        Ok(Err(DataError::Abort(msg))) => {
                            txn.abort().await;
                            let code = if msg.starts_with('5') { 552 } else { 421 };
                            if code / 100 == 5 {
                                self.count_message(code);
                            }
                            let _ = conn.reply(code, msg).await;
                            break;
                        }
                        Ok(Err(DataError::Timeout)) => {
                            txn.abort().await;
                            conn.reply(421, "4.4.2 Idle timeout, closing connection")
                                .await?;
                            break;
                        }
                        Err(_) => {
                            txn.abort().await;
                            conn.reply(
                                421,
                                "4.4.2 Session time limit exceeded, closing connection",
                            )
                            .await?;
                            break;
                        }
                        Ok(Err(DataError::Io(_))) => {
                            // Stream position unknown: never answer 552 and carry on.
                            txn.abort().await;
                            let _ = conn.reply(451, "4.3.0 Error reading message").await;
                            break;
                        }
                    };
                    // An empty message reserved nothing yet; read-ahead
                    // beyond the message goes back to the budget.
                    if budget.grow(raw.len().max(1)).await.is_none() {
                        drop(raw);
                        txn.abort().await;
                        self.count_message(452);
                        conn.reply(452, "4.3.1 Insufficient system resources, please retry")
                            .await?;
                        continue;
                    }
                    budget.trim_to(raw.len());
                    let _budget = budget;
                    let env = Envelope {
                        mail_from: txn.from.clone(),
                        rcpt_to: txn.rcpt.clone(),
                        remote_addr: remote.clone(),
                        helo: helo.clone(),
                        tls: tls_on,
                    };
                    // Runs in its own task so it is never cancelled midway (a
                    // hold or records may already be committed). The session
                    // waits a bounded time so a hung dependency cannot pin
                    // DATA slots forever; past that the client gets 451 while
                    // the task finishes on its own.
                    let proc = self.proc.clone();
                    let env2 = env.clone();
                    // The DATA slot and permit move into the task: if it
                    // outlives the wait it still counts against capacity.
                    // (The work itself stops earlier, see service::MAX_TIME.)
                    // They come back with the result and are held until the
                    // processed message has been relayed upstream, but not
                    // past the answer: the client may send its next message
                    // at once.
                    let guards = (_data_slot, _data_permit, _budget);
                    let running = crate::shutdown::global().enter();
                    let task = tokio::spawn(async move {
                        let r = proc.process_shared(&env2, raw).await;
                        (r, guards, running)
                    });
                    let (mut relay_guards, mut _running) = (None, None);
                    let outcome = match timeout(PROCESS_WAIT, task).await {
                        Ok(Ok((o, g, r))) => {
                            _running = Some(r);
                            relay_guards = o.is_ok().then_some(g);
                            o
                        }
                        Ok(Err(_)) => Err(ProcessError::TempFail),
                        Err(_) => {
                            eprintln!(
                                "smtp {}: message processing exceeded {:?}; deferring client",
                                self.opts.name, PROCESS_WAIT
                            );
                            Err(ProcessError::TempFail)
                        }
                    };
                    match outcome {
                        Ok(out) => {
                            let res = match self.start_upstream_data(&mut txn).await {
                                Ok(c) => c.data_body(&out).await,
                                Err(e) => Err(e),
                            };
                            drop(out);
                            drop(relay_guards.take());
                            match res {
                                Ok(()) => {
                                    txn.open = false;
                                    self.count_message(250);
                                    conn.reply(250, "2.0.0 OK: queued").await?
                                }
                                Err(e) => {
                                    // An SMTP-level rejection leaves the upstream
                                    // transaction open: RSET it so the session
                                    // stays in sync.
                                    let smtp = matches!(e, smtpclient::Error::Smtp { .. });
                                    self.count_message(upstream_code(&e));
                                    conn.upstream_err(e, &mut txn.up).await?;
                                    if smtp {
                                        txn.abort().await;
                                    }
                                }
                            }
                        }
                        Err(ProcessError::Held) => {
                            txn.abort().await;
                            conn.reply(250, "2.0.0 OK: accepted").await?;
                        }
                        Err(ProcessError::Reject(err)) => {
                            txn.abort().await;
                            self.count_message(err.code);
                            conn.reply(err.code, &err.message).await?;
                        }
                        Err(ProcessError::TempFail) => {
                            txn.abort().await;
                            self.count_message(451);
                            conn.reply(451, "4.3.0 Temporary processing failure, please retry")
                                .await?;
                        }
                    }
                    // The upstream transaction is finished (or was reset).
                    txn.clear();
                }
                "RSET" => {
                    txn.abort().await;
                    conn.reply(250, "2.0.0 OK").await?;
                }
                "NOOP" => conn.reply(250, "2.0.0 OK").await?,
                "QUIT" => {
                    if let Some(mut c) = txn.up.take() {
                        let _ = c.quit().await;
                    }
                    conn.reply(221, "2.0.0 Bye").await?;
                    break;
                }
                _ => {
                    errors += 1;
                    conn.reply(502, "5.5.1 Command not implemented").await?;
                }
            }
        }
        Ok(())
    }
}

/// Per-session transaction state, mirrored on the upstream connection.
#[derive(Default)]
struct Txn {
    up: Option<Client>,
    from: String,
    rcpt: Vec<String>,
    /// MAIL was accepted locally and upstream (RCPT/DATA allowed).
    mail_ok: bool,
    /// An upstream transaction may be open (needs RSET before reuse).
    open: bool,
    /// The SIZE= the client declared on MAIL, if any.
    size: Option<usize>,
    /// The upstream connection was lost mid-transaction (after MAIL):
    /// RCPT and DATA answer 451 until RSET or a new MAIL clears it.
    broken: bool,
    /// Keeps graceful shutdown waiting while a transaction is open.
    inflight: Option<crate::shutdown::Guard<'static>>,
}

impl Txn {
    fn clear(&mut self) {
        self.from.clear();
        self.rcpt.clear();
        self.mail_ok = false;
        self.size = None;
        self.broken = false;
        self.inflight = None;
    }

    /// Clears local state and RSETs the upstream if a transaction is open there.
    async fn abort(&mut self) {
        if self.open {
            self.open = false;
            if let Some(c) = self.up.as_mut() {
                if c.reset().await.is_err() {
                    // Upstream state unknown: drop it; the next MAIL redials.
                    self.up = None;
                }
            }
        }
        self.clear();
    }
}

/// The client connection with write timeouts applied to every reply.
struct Conn {
    io: BufReader<BoxIo>,
    write_to: Duration,
}

impl Conn {
    fn take_io(&mut self) -> BufReader<BoxIo> {
        std::mem::replace(
            &mut self.io,
            BufReader::new(Box::new(tokio::io::join(
                tokio::io::empty(),
                tokio::io::sink(),
            ))),
        )
    }

    async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        timeout(self.write_to, async {
            self.io.write_all(data).await?;
            self.io.flush().await
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out"))?
    }

    async fn reply(&mut self, code: u16, message: &str) -> std::io::Result<()> {
        self.write(format!("{code} {message}\r\n").as_bytes()).await
    }

    async fn reply_multi(&mut self, code: u16, lines: &[String]) -> std::io::Result<()> {
        let mut out = String::new();
        for (i, l) in lines.iter().enumerate() {
            let sep = if i + 1 == lines.len() { ' ' } else { '-' };
            out.push_str(&format!("{code}{sep}{l}\r\n"));
        }
        self.write(out.as_bytes()).await
    }

    async fn upstream_err(
        &mut self,
        e: smtpclient::Error,
        up: &mut Option<Client>,
    ) -> std::io::Result<()> {
        match e {
            // A 421 means the upstream is closing *its* session; ours
            // continues, so it is reported like a lost connection.
            smtpclient::Error::Transport(_) | smtpclient::Error::Smtp { code: 421, .. } => {
                *up = None;
                self.reply(451, UPSTREAM_LOST).await
            }
            smtpclient::Error::Smtp { code, message } => {
                // Relay the upstream text, minus anything that could break
                // our reply framing.
                let clean: String = message
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(512)
                    .collect();
                self.reply(code, &clean).await
            }
        }
    }
}

/// The code [`Conn::upstream_err`] answers `e` with.
fn upstream_code(e: &smtpclient::Error) -> u16 {
    match e {
        smtpclient::Error::Smtp { code, .. } if *code != 421 => *code,
        _ => 451,
    }
}

fn split_cmd(line: &str) -> (String, &str) {
    let line = line.trim_start();
    match line.find(' ') {
        Some(i) => (line[..i].to_ascii_uppercase(), line[i + 1..].trim_start()),
        None => (line.to_ascii_uppercase(), ""),
    }
}

/// ESMTP parameters after the path: (UPPERCASE keyword, value).
type Params = Vec<(String, Option<String>)>;

/// Strictly parses a `FROM:<path> [params]` / `TO:<path> [params]` argument
/// (RFC 5321 §4.1.2). Returns the address ("" for the null path `<>`) and
/// the ESMTP parameters. The angle brackets are mandatory; control
/// characters, spaces and stray `<`/`>` inside the path are rejected, so
/// e.g. `TO:victim@evil.com>@example.com` cannot pass the relay check.
fn parse_path(arg: &str, kw: &str) -> Result<(String, Params), &'static str> {
    const SYNTAX: &str = "Syntax error in mailbox address";
    let head = arg
        .get(..kw.len())
        .filter(|h| h.eq_ignore_ascii_case(kw))
        .ok_or(SYNTAX)?;
    let rest = arg[head.len()..].strip_prefix(':').ok_or(SYNTAX)?;
    // Tolerate "FROM: <a@b>" (common, though not RFC-conformant).
    let rest = rest.trim_start_matches(' ');
    let rest = rest.strip_prefix('<').ok_or(SYNTAX)?;
    let close = rest.find('>').ok_or(SYNTAX)?;
    let inner = &rest[..close];
    let after = &rest[close + 1..];
    if !after.is_empty() && !after.starts_with(' ') {
        return Err(SYNTAX);
    }
    if inner.len() > 256 {
        return Err("Path too long");
    }
    if inner
        .bytes()
        .any(|b| b <= b' ' || b == 0x7f || b == b'<' || b == b'>')
    {
        return Err(SYNTAX);
    }
    // Strip an obsolete source route ("@a,@b:user@host").
    let addr = if inner.starts_with('@') {
        match inner.find(':') {
            Some(i) => &inner[i + 1..],
            None => return Err(SYNTAX),
        }
    } else {
        inner
    };
    if !addr.is_empty() && !valid_mailbox(addr) {
        return Err(SYNTAX);
    }
    let mut params = Vec::new();
    for p in after.split(' ').filter(|p| !p.is_empty()) {
        let (k, v) = match p.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (p, None),
        };
        let kb = k.as_bytes();
        if kb.is_empty()
            || !kb[0].is_ascii_alphanumeric()
            || !kb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err("Syntax error in parameters");
        }
        if let Some(v) = v {
            if v.is_empty() || !v.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'=') {
                return Err("Syntax error in parameters");
            }
        }
        params.push((k.to_ascii_uppercase(), v.map(str::to_string)));
    }
    Ok((addr.to_string(), params))
}

fn domain_in(addr: &str, domains: &[String]) -> bool {
    let at = match addr.rfind('@') {
        Some(i) => i,
        None => return false,
    };
    let domain = addr[at + 1..].to_ascii_lowercase();
    if !domain.is_ascii() {
        return false;
    }
    domains
        .iter()
        .any(|d| domain == *d || (d.starts_with('.') && domain.ends_with(d.as_str())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    fn path(arg: &str, kw: &str) -> Option<String> {
        parse_path(arg, kw).ok().map(|(a, _)| a)
    }

    #[test]
    fn parse_path_and_domain() {
        assert_eq!(path("FROM:<a@ext.org>", "FROM").unwrap(), "a@ext.org");
        assert_eq!(path("from: <a@ext.org>", "FROM").unwrap(), "a@ext.org");
        let (a, p) = parse_path("TO:<b@example.com> NOTIFY=NEVER", "TO").unwrap();
        assert_eq!(a, "b@example.com");
        assert_eq!(p, vec![("NOTIFY".to_string(), Some("NEVER".to_string()))]);
        let (a, p) = parse_path("FROM:<> SIZE=10 BODY=8BITMIME", "FROM").unwrap();
        assert_eq!(a, "");
        assert_eq!(p.len(), 2);
        assert_eq!(
            path("TO:<@relay.example:u@example.com>", "TO").unwrap(),
            "u@example.com"
        );
        assert_eq!(path("TO:<Postmaster>", "TO").unwrap(), "Postmaster");
        assert!(domain_in("x@example.com", &["example.com".into()]));
        assert!(domain_in("x@mail.example.com", &[".example.com".into()]));
        assert!(!domain_in("x@evil.com", &["example.com".into()]));
    }

    #[test]
    fn parse_path_rejects_malformed() {
        for bad in [
            "TO:victim@evil.com>@example.com",
            "TO:<victim@evil.com>@example.com",
            "TO:<user%evil.com@example.com>",
            "TO:<evil.com!user@example.com>",
            "TO:<ceo@exampl\u{212A}.com>",
            "TO:<u@\u{0435}xample.com>",
            "TO:victim@example.com",
            "TO:<victim@evil.com",
            "TO:<a b@example.com>",
            "TO:<a\tb@example.com>",
            "TO:<a\rb@example.com>",
            "TO:<a<b@example.com>",
            "TO:<a@evil.com@example.com>",
            "TO:<a@>",
            "TO:<@example.com>",
            "TO:<noat>",
            "TO:<a@exa mple.com>",
            "TO:<a@example..com>",
            "TO:<a@example.com> =x",
            "TO:<a@example.com> X=",
            "FROM:<a@example.com>",
            "TO<a@example.com>",
            "TÖ:<a@example.com>",
            "é",
            "",
        ] {
            assert!(parse_path(bad, "TO").is_err(), "accepted {bad:?}");
        }
        let long = format!("TO:<{}@example.com>", "a".repeat(300));
        assert!(parse_path(&long, "TO").is_err());
    }

    #[test]
    fn ipnet_parse_contains() {
        let n = IpNet::parse("192.0.2.0/24").unwrap();
        assert!(n.contains("192.0.2.77".parse().unwrap()));
        assert!(n.contains("::ffff:192.0.2.1".parse().unwrap()));
        assert!(!n.contains("192.0.3.1".parse().unwrap()));
        let h = IpNet::parse("10.0.0.5").unwrap();
        assert!(h.contains("10.0.0.5".parse().unwrap()));
        assert!(!h.contains("10.0.0.6".parse().unwrap()));
        let v6 = IpNet::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:1::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!(!v6.contains("192.0.2.1".parse().unwrap()));
        let all = IpNet::parse("0.0.0.0/0").unwrap();
        assert!(all.contains("203.0.113.9".parse().unwrap()));
        for bad in ["", "x", "10.0.0.0/33", "::/129", "10.0.0.0/a"] {
            assert!(IpNet::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ipv6_bucket_is_slash64() {
        let a = ip_bucket("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = ip_bucket("2001:db8:1:2:bbbb::2".parse().unwrap());
        assert_eq!(a, b);
        assert_eq!(
            ip_key("2001:db8:1:2::9".parse().unwrap()),
            "2001:db8:1:2::/64"
        );
        assert_eq!(ip_key("::ffff:192.0.2.1".parse().unwrap()), "192.0.2.1");
    }

    // ---- end-to-end helpers ----

    #[derive(Default)]
    struct Upstream {
        cmds: Mutex<Vec<String>>,
        data: Mutex<Vec<Vec<u8>>>,
    }

    /// A fake upstream SMTP sink (accepts any number of connections) that
    /// records commands and relayed messages.
    async fn fake_upstream() -> (String, Arc<Upstream>) {
        fake_upstream_idle(None).await
    }

    /// Like [`fake_upstream`], but closes a connection idle for `idle.0`
    /// (after sending "421" first when `idle.1`), like Postfix's
    /// smtpd_timeout.
    async fn fake_upstream_idle(idle: Option<(Duration, bool)>) -> (String, Arc<Upstream>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let rec = Arc::new(Upstream::default());
        let r2 = rec.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                let rec = r2.clone();
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let _ = w.write_all(b"220 fake ESMTP\r\n").await;
                    loop {
                        let mut line = String::new();
                        let n = match idle {
                            Some((d, say)) => match timeout(d, reader.read_line(&mut line)).await {
                                Ok(n) => n.unwrap_or(0),
                                Err(_) => {
                                    if say {
                                        let _ =
                                            w.write_all(b"421 4.4.2 timeout exceeded\r\n").await;
                                    }
                                    let _ = w.shutdown().await;
                                    break;
                                }
                            },
                            None => reader.read_line(&mut line).await.unwrap_or(0),
                        };
                        if n == 0 {
                            break;
                        }
                        let up = line.trim_end().to_uppercase();
                        rec.cmds.lock().unwrap().push(up.clone());
                        if up == "DATA" {
                            let _ = w.write_all(b"354 go\r\n").await;
                            let data = smtpclient::read_data(&mut reader, 0)
                                .await
                                .unwrap_or_default();
                            rec.data.lock().unwrap().push(data);
                            let _ = w.write_all(b"250 queued\r\n").await;
                        } else if up == "QUIT" {
                            let _ = w.write_all(b"221 bye\r\n").await;
                            break;
                        } else {
                            let _ = w.write_all(b"250 ok\r\n").await;
                        }
                    }
                });
            }
        });
        (addr, rec)
    }

    struct Passthrough;
    #[async_trait]
    impl MessageProcessor for Passthrough {
        async fn process(&self, _e: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
            Ok(raw.to_vec())
        }
    }

    fn upstream_opts(addr: String) -> UpstreamOptions {
        UpstreamOptions {
            addr,
            helo_name: "gw".into(),
            timeout: Duration::from_secs(5),
            ..Default::default()
        }
    }

    async fn start(opts: BackendOptions) -> String {
        let backend = Arc::new(Backend::new(Arc::new(Passthrough), opts));
        let gw = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gw.local_addr().unwrap().to_string();
        tokio::spawn(backend.serve(gw));
        addr
    }

    type Reader = BufReader<tokio::io::ReadHalf<TcpStream>>;
    type Writer = tokio::io::WriteHalf<TcpStream>;

    async fn connect(addr: &str) -> (Reader, Writer) {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, w) = tokio::io::split(stream);
        (BufReader::new(r), w)
    }

    /// Reads one (multi-line) reply; `None` on EOF.
    async fn try_reply(reader: &mut Reader) -> Option<(u16, String)> {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            let n = timeout(Duration::from_secs(10), reader.read_line(&mut line))
                .await
                .expect("reply timed out")
                .unwrap_or(0);
            if n == 0 {
                return None;
            }
            let l = line.trim_end();
            all.push_str(l.get(4..).unwrap_or(""));
            all.push('\n');
            if l.as_bytes().get(3) != Some(&b'-') {
                return Some((l[..3].parse().unwrap(), all.trim().to_string()));
            }
        }
    }

    async fn read_reply(reader: &mut Reader) -> (u16, String) {
        try_reply(reader).await.expect("unexpected EOF")
    }

    async fn cmd(r: &mut Reader, w: &mut Writer, line: &str) -> u16 {
        w.write_all(line.as_bytes()).await.unwrap();
        w.write_all(b"\r\n").await.unwrap();
        read_reply(r).await.0
    }

    async fn session(addr: &str) -> (Reader, Writer) {
        let (mut r, mut w) = connect(addr).await;
        assert_eq!(read_reply(&mut r).await.0, 220);
        assert_eq!(cmd(&mut r, &mut w, "EHLO client").await, 250);
        (r, w)
    }

    fn inbound(up: String) -> BackendOptions {
        BackendOptions {
            recipient_domains: vec!["example.com".into()],
            upstream: upstream_opts(up),
            hostname: "gw.example.com".into(),
            ..Default::default()
        }
    }

    /// The slot of a message is free once its client has the answer, whatever
    /// the answer is.
    #[tokio::test]
    async fn data_slot_is_free_after_the_answer() {
        struct Defer(std::sync::atomic::AtomicUsize);
        #[async_trait]
        impl MessageProcessor for Defer {
            async fn process(&self, _e: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
                match self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % 3 {
                    0 => Ok(raw.to_vec()),
                    1 => Err(ProcessError::TempFail),
                    _ => Err(ProcessError::Held),
                }
            }
        }
        let (up, _rec) = fake_upstream().await;
        let mut o = inbound(up);
        (o.max_concurrent_data, o.max_data_per_ip) = (1, 1);
        let backend = Arc::new(Backend::new(Arc::new(Defer(Default::default())), o));
        let slots = backend.data_sem.clone();
        let gw = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gw.local_addr().unwrap().to_string();
        tokio::spawn(backend.serve(gw));
        for i in 0..30 {
            let (mut r, mut w) = session(&addr).await;
            assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
            assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
            assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354, "message {i}");
            w.write_all(b"Subject: x\r\n\r\nhi\r\n.\r\n").await.unwrap();
            let want = [250, 451, 250][i % 3];
            assert_eq!(read_reply(&mut r).await.0, want, "message {i}");
            assert_eq!(slots.available_permits(), 1, "message {i}");
        }
    }

    #[tokio::test]
    async fn byte_budget_clamps_and_releases() {
        let b = ByteBudget::new(10 << 10);
        assert_eq!(b.available(), 10 << 10);
        // Larger than the whole budget: takes all of it, never deadlocks.
        let p = b.acquire(1 << 30, Duration::from_millis(10)).await.unwrap();
        assert_eq!(b.available(), 0);
        assert!(b.acquire(1, Duration::from_millis(10)).await.is_none());
        drop(p);
        let p1 = b.acquire(3000, Duration::from_millis(10)).await.unwrap();
        assert_eq!(b.available(), 7 << 10); // rounded up to 3 KiB
        drop(p1);
        assert_eq!(b.available(), 10 << 10);
    }

    #[tokio::test]
    async fn inflight_budget_exhausted_defers_with_452() {
        let (up, rec) = fake_upstream().await;
        let budget = ByteBudget::new(4 << 10);
        let mut o = inbound(up);
        o.inflight = Some(budget.clone());
        let addr = start(o).await;
        // Another message holds the whole budget.
        let held = budget
            .acquire(4 << 10, Duration::from_secs(1))
            .await
            .unwrap();
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        w.write_all(b"Subject: hi\r\n\r\nbody\r\n.\r\n")
            .await
            .unwrap();
        let (code, msg) = read_reply(&mut r).await;
        assert_eq!(code, 452, "{msg}");
        assert!(msg.starts_with("4.3.1"), "{msg}");
        assert!(rec.data.lock().unwrap().is_empty(), "nothing relayed");
        // The session stays usable; once budget frees up the retry relays.
        drop(held);
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        w.write_all(b"Subject: hi\r\n\r\nbody\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut r).await.0, 250);
        assert_eq!(rec.data.lock().unwrap().len(), 1);
        // The relayed message's reservation is returned.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(budget.available(), 4 << 10);
    }

    #[tokio::test]
    async fn inflight_budget_bounds_bytes_while_reading() {
        let (up, rec) = fake_upstream().await;
        let budget = ByteBudget::new(256 << 10);
        let mut o = inbound(up);
        o.inflight = Some(budget.clone());
        let addr = start(o).await;
        // Another message holds most of the budget.
        let held = budget
            .acquire(200 << 10, Duration::from_secs(1))
            .await
            .unwrap();
        let (mut r, mut w) = session(&addr).await;
        // A declared SIZE that does not fit is deferred before any data.
        assert_eq!(
            cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org> SIZE=100000").await,
            250
        );
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
        let (code, msg) = {
            w.write_all(b"DATA\r\n").await.unwrap();
            read_reply(&mut r).await
        };
        assert_eq!(code, 452, "{msg}");
        assert!(msg.starts_with("4.3.1"), "{msg}");
        // Undeclared: the reservation grows with the data and runs out while
        // reading; the rest is drained so the session stays in sync.
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        let mut big = b"Subject: big\r\n\r\n".to_vec();
        for _ in 0..2000 {
            big.extend_from_slice(b"0123456789012345678901234567890123456789\r\n");
        }
        big.extend_from_slice(b".\r\n");
        let writer = tokio::spawn(async move {
            w.write_all(&big).await.unwrap();
            w
        });
        let (code, msg) = read_reply(&mut r).await;
        assert_eq!(code, 452, "{msg}");
        assert!(budget.available() <= 56 << 10);
        let mut w = writer.await.unwrap();
        assert_eq!(cmd(&mut r, &mut w, "NOOP").await, 250, "in sync");
        assert!(rec.data.lock().unwrap().is_empty());
        // With the budget back, the same message relays and is returned.
        drop(held);
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        let mut big = b"Subject: big\r\n\r\n".to_vec();
        for _ in 0..2000 {
            big.extend_from_slice(b"0123456789012345678901234567890123456789\r\n");
        }
        big.extend_from_slice(b".\r\n");
        w.write_all(&big).await.unwrap();
        assert_eq!(read_reply(&mut r).await.0, 250);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(budget.available(), 256 << 10);
    }

    #[tokio::test]
    async fn declared_size_does_not_pin_budget_while_idle_in_data() {
        let (up, rec) = fake_upstream().await;
        let budget = ByteBudget::new(4 << 20);
        let mut o = inbound(up);
        o.inflight = Some(budget.clone());
        o.max_message_bytes = 50 << 20;
        o.max_data_per_ip = 100;
        let addr = start(o).await;
        // Many clients declare the maximum SIZE and then idle in DATA.
        let mut idle = Vec::new();
        for _ in 0..12 {
            let (mut r, mut w) = session(&addr).await;
            let mail = format!("MAIL FROM:<a@ext.org> SIZE={}", 50 << 20);
            assert_eq!(cmd(&mut r, &mut w, &mail).await, 250);
            assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
            assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
            idle.push((r, w));
        }
        // Each holds at most a small initial chunk (plus read-ahead).
        assert!(budget.available() >= (4 << 20) - 12 * 2 * BUDGET_CHUNK);
        // A small message from another client still goes through.
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<b@ext2.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        w.write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut r).await.0, 250);
        assert_eq!(rec.data.lock().unwrap().len(), 1);
        // A declared SIZE above the maximum is still refused up front.
        assert_eq!(
            cmd(
                &mut r,
                &mut w,
                &format!("MAIL FROM:<b@ext2.org> SIZE={}", (50 << 20) + 1)
            )
            .await,
            552
        );
        drop(idle);
    }

    /// One sender could take every slot for outgoing mail with a few messages
    /// that take long to scan: its next one waits without a slot.
    #[tokio::test]
    async fn one_sender_does_not_take_every_data_slot() {
        let (up, rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.max_concurrent_data = 3;
        o.max_data_per_sender = 2;
        let addr = start(o).await;
        let start_data = |from: &'static str| {
            let addr = addr.clone();
            async move {
                let (mut r, mut w) = session(&addr).await;
                let mail = format!("MAIL FROM:<{from}>");
                assert_eq!(cmd(&mut r, &mut w, &mail).await, 250);
                assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
                w.write_all(b"DATA\r\n").await.unwrap();
                (r, w)
            }
        };
        let short = Duration::from_millis(200);
        let mut busy = Vec::new();
        for from in ["evil@ext.org", "Evil+1@ext.org"] {
            let (mut r, w) = start_data(from).await;
            assert_eq!(read_reply(&mut r).await.0, 354);
            busy.push((r, w));
        }
        let (mut r3, mut w3) = start_data("evil@ext.org").await;
        assert!(timeout(short, read_reply(&mut r3)).await.is_err());
        // Others have their turn.
        for _ in 0..2 {
            let (mut r, mut w) = start_data("a@ext.org").await;
            assert_eq!(read_reply(&mut r).await.0, 354);
            w.write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
                .await
                .unwrap();
            assert_eq!(read_reply(&mut r).await.0, 250);
        }
        drop(busy.pop());
        assert_eq!(read_reply(&mut r3).await.0, 354);
        w3.write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut r3).await.0, 250);
        assert_eq!(rec.data.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn reservation_wait_applies_per_growth_step() {
        let budget = ByteBudget::new(256 << 10);
        let mut res = budget.reservation(0, Duration::from_millis(200));
        assert!(res.grow(1000).await.is_some());
        // Long after the reservation was created, a growth step that must
        // wait briefly for room still gets its own full wait.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let held = budget
            .acquire(budget.available(), Duration::from_millis(10))
            .await
            .unwrap();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(held);
        });
        assert!(res.grow(100 << 10).await.is_some());
        release.await.unwrap();
    }

    #[tokio::test]
    async fn end_to_end_relay() {
        let (up, rec) = fake_upstream().await;
        let addr = start(inbound(up)).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        w.write_all(b"Subject: hi\r\n\r\nbody line\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut r).await.0, 250);
        assert_eq!(cmd(&mut r, &mut w, "QUIT").await, 221);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let got = rec.data.lock().unwrap().concat();
        let got = String::from_utf8_lossy(&got);
        assert!(got.contains("Subject: hi"), "upstream got:\n{got}");
        assert!(got.contains("body line"));
    }

    /// Ends each message as its body says.
    struct ByBody;

    #[async_trait]
    impl MessageProcessor for ByBody {
        async fn process(&self, _: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
            let body = String::from_utf8_lossy(raw);
            if body.contains("tempfail") {
                return Err(ProcessError::TempFail);
            }
            if body.contains("rejected") {
                return Err(ProcessError::Reject(SmtpError::new(550, "5.7.1 no")));
            }
            Ok(raw.to_vec())
        }
    }

    /// Every message is counted once by how it ended (the
    /// SecmailInboundTempfailSpike alert), one over the size limit too.
    #[tokio::test]
    async fn messages_are_counted_by_result() {
        let (up, _rec) = fake_upstream().await;
        let m = Arc::new(crate::metrics::Metrics::new());
        let backend = Arc::new(Backend::new(
            Arc::new(ByBody),
            BackendOptions {
                metrics: Some(m.clone()),
                max_message_bytes: 1000,
                ..inbound(up)
            },
        ));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(backend.serve(l));
        let (mut r, mut w) = session(&addr).await;
        let long = "x".repeat(2000);
        for (body, result, code) in [
            ("relayed", "relayed", 250),
            ("tempfail", "tempfail", 451),
            ("rejected", "rejected", 550),
            (&long, "rejected", 552),
        ] {
            let before = m.inbound_messages.with_label_values(&[result]).get();
            assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
            assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
            assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
            let msg = format!("Subject: s\r\n\r\n{body}\r\n.\r\n");
            w.write_all(msg.as_bytes()).await.unwrap();
            assert_eq!(read_reply(&mut r).await.0, code, "{result}");
            assert_eq!(
                m.inbound_messages.with_label_values(&[result]).get(),
                before + 1,
                "{result}"
            );
        }
        let total: u64 = ["relayed", "tempfail", "rejected"]
            .iter()
            .map(|r| m.inbound_messages.with_label_values(&[r]).get())
            .sum();
        assert_eq!(total, 4);
    }

    /// The upstream drops sessions idle for 1s while the client takes 1.5s
    /// to send the body: the gateway redials and replays MAIL/RCPT before
    /// DATA, so the message is delivered exactly once.
    #[tokio::test]
    async fn upstream_idle_close_during_data_replays_transaction() {
        for say_421 in [true, false] {
            let (up, rec) = fake_upstream_idle(Some((Duration::from_secs(1), say_421))).await;
            let addr = start(inbound(up)).await;
            let (mut r, mut w) = session(&addr).await;
            assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
            assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
            assert_eq!(
                cmd(&mut r, &mut w, "RCPT TO:<other@example.com>").await,
                250
            );
            assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
            w.write_all(b"Subject: slow\r\n\r\n").await.unwrap();
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                w.write_all(b"chunk\r\n").await.unwrap();
            }
            w.write_all(b".\r\n").await.unwrap();
            assert_eq!(read_reply(&mut r).await.0, 250, "421={say_421}");
            // The kept connection idles out again: the next MAIL redials.
            tokio::time::sleep(Duration::from_millis(1300)).await;
            assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
            assert_eq!(cmd(&mut r, &mut w, "QUIT").await, 221);
            tokio::time::sleep(Duration::from_millis(50)).await;
            let data = rec.data.lock().unwrap().clone();
            assert_eq!(data.len(), 1, "delivered exactly once");
            assert!(String::from_utf8_lossy(&data[0]).contains("Subject: slow"));
            let cmds = rec.cmds.lock().unwrap().clone();
            let rcpts = cmds.iter().filter(|c| c.starts_with("RCPT")).count();
            assert_eq!(rcpts, 4, "both RCPTs replayed: {cmds:?}");
        }
    }

    /// What a scripted upstream does with one command (on connection
    /// number `conn`, counted from 1).
    enum Act {
        Reply(&'static str),
        /// Send the reply, then close the connection.
        ReplyClose(&'static str),
        /// Close without a reply.
        Drop,
    }

    /// An upstream like [`fake_upstream_idle`] whose replies `rule` may
    /// override (`None`: the default behaviour). Returns the address, the
    /// recorder and the number of connections accepted.
    async fn scripted_upstream(
        idle: Option<Duration>,
        rule: fn(usize, &str) -> Option<Act>,
    ) -> (String, Arc<Upstream>, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let rec = Arc::new(Upstream::default());
        let conns = Arc::new(AtomicUsize::new(0));
        let (r2, c2) = (rec.clone(), conns.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                let rec = r2.clone();
                let n = c2.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let _ = w.write_all(b"220 fake ESMTP\r\n").await;
                    loop {
                        let mut line = String::new();
                        let read = reader.read_line(&mut line);
                        let got = match idle {
                            Some(d) => timeout(d, read).await.ok().and_then(|r| r.ok()),
                            None => read.await.ok(),
                        };
                        if got.unwrap_or(0) == 0 {
                            let _ = w.shutdown().await;
                            break;
                        }
                        let up = line.trim_end().to_uppercase();
                        rec.cmds.lock().unwrap().push(up.clone());
                        match rule(n, &up) {
                            Some(Act::Reply(t)) => {
                                let _ = w.write_all(format!("{t}\r\n").as_bytes()).await;
                                continue;
                            }
                            Some(Act::ReplyClose(t)) => {
                                let _ = w.write_all(format!("{t}\r\n").as_bytes()).await;
                                let _ = w.shutdown().await;
                                break;
                            }
                            Some(Act::Drop) => {
                                let _ = w.shutdown().await;
                                break;
                            }
                            None => {}
                        }
                        if up == "DATA" {
                            let _ = w.write_all(b"354 go\r\n").await;
                            let data = smtpclient::read_data(&mut reader, 0)
                                .await
                                .unwrap_or_default();
                            rec.data.lock().unwrap().push(data);
                            let _ = w.write_all(b"250 queued\r\n").await;
                        } else if up == "QUIT" {
                            let _ = w.write_all(b"221 bye\r\n").await;
                            break;
                        } else {
                            let _ = w.write_all(b"250 ok\r\n").await;
                        }
                    }
                });
            }
        });
        (addr, rec, conns)
    }

    async fn cmd_full(r: &mut Reader, w: &mut Writer, line: &str) -> (u16, String) {
        w.write_all(line.as_bytes()).await.unwrap();
        w.write_all(b"\r\n").await.unwrap();
        read_reply(r).await
    }

    /// Regression (parity with the Go review): the upstream answers 421 to
    /// one RCPT, or drops the connection, mid-transaction. The local
    /// transaction used to be cleared, so the next RCPT got 503 "Need MAIL"
    /// and DATA 503 "Need RCPT" — sending MTAs then bounced recipients
    /// that had already been accepted. Now the transaction is marked
    /// broken: RCPT and DATA answer 451 4.4.1 until RSET or a new MAIL,
    /// which re-dials.
    #[tokio::test]
    async fn upstream_lost_mid_transaction_defers_until_reset() {
        fn say_421(_: usize, c: &str) -> Option<Act> {
            c.starts_with("RCPT TO:<BUSY@")
                .then_some(Act::ReplyClose("421 4.3.2 Service shutting down"))
        }
        fn drop_conn(_: usize, c: &str) -> Option<Act> {
            c.starts_with("RCPT TO:<BUSY@").then_some(Act::Drop)
        }
        fn say_421_open(_: usize, c: &str) -> Option<Act> {
            c.starts_with("RCPT TO:<BUSY@")
                .then_some(Act::Reply("421 4.7.0 Try later"))
        }
        for (name, rule) in [
            ("421+close", say_421 as fn(usize, &str) -> Option<Act>),
            ("drop", drop_conn),
            ("421 open", say_421_open),
        ] {
            let (up, rec, conns) = scripted_upstream(None, rule).await;
            let addr = start(inbound(up)).await;
            let (mut r, mut w) = session(&addr).await;
            for clear in ["RSET", "MAIL"] {
                assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
                assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 250);
                for c in [
                    "RCPT TO:<busy@example.com>",
                    "RCPT TO:<v@example.com>",
                    "DATA",
                ] {
                    let (code, text) = cmd_full(&mut r, &mut w, c).await;
                    assert_eq!(code, 451, "{name}/{clear}: {c} -> {code} {text}");
                    assert!(text.starts_with("4.4.1"), "{name}: {text}");
                }
                if clear == "RSET" {
                    assert_eq!(cmd(&mut r, &mut w, "RSET").await, 250);
                }
                // A new MAIL (after RSET or directly) re-dials.
                assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
                assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 250);
                assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
                w.write_all(b"Subject: retry\r\n\r\nhi\r\n.\r\n")
                    .await
                    .unwrap();
                assert_eq!(read_reply(&mut r).await.0, 250, "{name}/{clear}");
                assert_eq!(cmd(&mut r, &mut w, "RSET").await, 250);
            }
            assert_eq!(cmd(&mut r, &mut w, "QUIT").await, 221);
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(rec.data.lock().unwrap().len(), 2, "{name}");
            assert_eq!(
                conns.load(std::sync::atomic::Ordering::SeqCst),
                3,
                "{name}: re-dialed after each loss"
            );
        }
    }

    /// The upstream idles out during DATA and, on the replay connection,
    /// rejects one already-accepted recipient with 550. The whole message
    /// is deferred (451) rather than delivered to the rest with that
    /// recipient silently dropped; nothing is relayed.
    #[tokio::test]
    async fn replay_rcpt_rejection_defers_whole_message() {
        fn rule(conn: usize, c: &str) -> Option<Act> {
            (conn > 1 && c.starts_with("RCPT TO:<OTHER@"))
                .then_some(Act::Reply("550 5.1.1 No such user"))
        }
        let (up, rec, conns) = scripted_upstream(Some(Duration::from_secs(1)), rule).await;
        let addr = start(inbound(up)).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@example.com>").await, 250);
        assert_eq!(
            cmd(&mut r, &mut w, "RCPT TO:<other@example.com>").await,
            250
        );
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        w.write_all(b"Subject: slow\r\n\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        w.write_all(b"body\r\n.\r\n").await.unwrap();
        let (code, text) = read_reply(&mut r).await;
        assert_eq!(code, 451, "{text}");
        assert_eq!(conns.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(rec.data.lock().unwrap().is_empty(), "nothing relayed");
        // The session stays usable.
        assert_eq!(cmd(&mut r, &mut w, "RSET").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "QUIT").await, 221);
    }

    #[tokio::test]
    async fn relay_denied_for_foreign_domain() {
        let (up, _rec) = fake_upstream().await;
        let addr = start(inbound(up)).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<user@foreign.net>").await, 550);
    }

    #[tokio::test]
    async fn malformed_rcpt_path_rejected() {
        let (up, rec) = fake_upstream().await;
        let addr = start(inbound(up)).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        for bad in [
            "RCPT TO:victim@evil.com>@example.com",
            "RCPT TO:<victim@evil.com>@example.com",
            "RCPT TO:<victim@evil.com@example.com>",
        ] {
            assert_eq!(cmd(&mut r, &mut w, bad).await, 501, "{bad}");
        }
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:a@ext.org").await, 501);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !rec.cmds
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("RCPT")),
            "nothing relayed upstream"
        );
    }

    #[tokio::test]
    async fn open_relay_client_not_allowed() {
        let (up, rec) = fake_upstream().await;
        let addr = start(BackendOptions {
            sender_domains: vec!["example.com".into()],
            allowed_clients: vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
            upstream: upstream_opts(up),
            ..Default::default()
        })
        .await;
        let (mut r, _w) = connect(&addr).await;
        assert_eq!(read_reply(&mut r).await.0, 554);
        assert!(try_reply(&mut r).await.is_none(), "connection closed");
        assert!(rec.cmds.lock().unwrap().is_empty());

        // A list with only invalid entries fails closed.
        let (up, _rec) = fake_upstream().await;
        let addr = start(BackendOptions {
            allowed_clients: vec!["not-an-ip".into()],
            upstream: upstream_opts(up),
            ..Default::default()
        })
        .await;
        let (mut r, _w) = connect(&addr).await;
        assert_eq!(read_reply(&mut r).await.0, 554);
    }

    #[tokio::test]
    async fn outbound_allowed_client_and_null_sender() {
        let (up, rec) = fake_upstream().await;
        let addr = start(BackendOptions {
            sender_domains: vec!["example.com".into()],
            allowed_clients: vec!["127.0.0.0/8".into()],
            upstream: upstream_opts(up),
            name: "outbound".into(),
            ..Default::default()
        })
        .await;
        let (mut r, mut w) = session(&addr).await;
        // Out-of-office replies, read receipts and NDRs.
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<x@anywhere.net>").await, 250);
        assert!(rec.cmds.lock().unwrap().iter().any(|c| c == "MAIL FROM:<>"));
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@evil.org>").await, 550);
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<x@anywhere.net>").await, 250);
    }

    #[tokio::test]
    async fn rejected_mail_resets_upstream_and_blocks_rcpt() {
        let (up, rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.sender_domains = vec!["ext.org".into()];
        let addr = start(o).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@bad.org>").await, 550);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 503);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 503);
        let cmds = rec.cmds.lock().unwrap().clone();
        let mail = cmds.iter().position(|c| c.starts_with("MAIL")).unwrap();
        assert_eq!(
            cmds.get(mail + 1).map(String::as_str),
            Some("RSET"),
            "{cmds:?}"
        );
        assert!(!cmds.iter().any(|c| c.starts_with("RCPT")));
    }

    #[tokio::test]
    async fn ehlo_resets_transaction() {
        let (up, rec) = fake_upstream().await;
        let addr = start(inbound(up)).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "EHLO again").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 503);
        assert_eq!(cmd(&mut r, &mut w, "HELO again").await, 250);
        assert!(rec.cmds.lock().unwrap().iter().any(|c| c == "RSET"));
    }

    #[tokio::test]
    async fn overlong_line_rejected_and_discarded() {
        let (up, _rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.max_line_length = 64;
        let addr = start(o).await;
        let (mut r, mut w) = session(&addr).await;
        // The tail of the long line must not be parsed as a command.
        let long = format!("NOOP {}QUIT", "x".repeat(200));
        assert_eq!(cmd(&mut r, &mut w, &long).await, 500);
        assert_eq!(cmd(&mut r, &mut w, "NOOP").await, 250);
    }

    #[tokio::test]
    async fn oversize_data_drained_no_smuggling() {
        let (up, rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.max_message_bytes = 100;
        let addr = start(o).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        let mut body = Vec::new();
        for _ in 0..50 {
            body.extend_from_slice(b"filler filler filler filler filler\r\n");
        }
        // Lines that would be commands if the gateway desynchronised.
        body.extend_from_slice(b"RSET\r\nMAIL FROM:<x@evil.org>\r\nRCPT TO:<v@example.com>\r\n");
        body.extend_from_slice(b".\r\n");
        w.write_all(&body).await.unwrap();
        // Exactly one reply for the whole message: 552.
        assert_eq!(read_reply(&mut r).await.0, 552);
        assert_eq!(cmd(&mut r, &mut w, "NOOP").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 503);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let cmds = rec.cmds.lock().unwrap().clone();
        assert!(!cmds.iter().any(|c| c.contains("EVIL")), "{cmds:?}");
        assert!(!cmds.iter().any(|c| c == "DATA"));
        assert!(cmds.iter().any(|c| c == "RSET"));
    }

    #[tokio::test]
    async fn size_param_and_max_recipients() {
        let (up, _rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.max_message_bytes = 1000;
        o.max_recipients = 2;
        let addr = start(o).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(
            cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org> SIZE=5000").await,
            552
        );
        assert_eq!(
            cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org> SIZE=abc").await,
            501
        );
        assert_eq!(
            cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org> FOO=1").await,
            555
        );
        assert_eq!(
            cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org> SIZE=500").await,
            250
        );
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<a@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<b@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<c@example.com>").await, 452);
    }

    #[tokio::test]
    async fn per_ip_connection_cap() {
        let (up, _rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.max_connections_per_ip = 1;
        let addr = start(o).await;
        let (mut r1, w1) = connect(&addr).await;
        assert_eq!(read_reply(&mut r1).await.0, 220);
        let (mut r2, _w2) = connect(&addr).await;
        assert_eq!(read_reply(&mut r2).await.0, 421);
        assert!(try_reply(&mut r2).await.is_none());
        drop((r1, w1));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (mut r3, _w3) = connect(&addr).await;
        assert_eq!(read_reply(&mut r3).await.0, 220, "slot released on close");
    }

    #[tokio::test]
    async fn global_connection_cap() {
        let (up, _rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.max_connections = 1;
        let addr = start(o).await;
        let (mut r1, _w1) = connect(&addr).await;
        assert_eq!(read_reply(&mut r1).await.0, 220);
        let (mut r2, _w2) = connect(&addr).await;
        assert_eq!(read_reply(&mut r2).await.0, 421);
    }

    #[tokio::test]
    async fn idle_timeout_closes() {
        let (up, _rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.read_timeout = Duration::from_millis(200);
        let addr = start(o).await;
        let (mut r, mut w) = connect(&addr).await;
        assert_eq!(read_reply(&mut r).await.0, 220);
        // A partial line does not reset the idle timer forever.
        w.write_all(b"NOO").await.unwrap();
        let (code, msg) = read_reply(&mut r).await;
        assert_eq!(code, 421, "{msg}");
        assert!(msg.contains("Idle"));
        assert!(try_reply(&mut r).await.is_none());
    }

    #[tokio::test]
    async fn idle_timeout_in_data() {
        let (up, rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.read_timeout = Duration::from_millis(200);
        let addr = start(o).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        w.write_all(b"Subject: x\r\n").await.unwrap();
        assert_eq!(read_reply(&mut r).await.0, 421);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!rec.cmds.lock().unwrap().iter().any(|c| c == "DATA"));
    }

    #[tokio::test]
    async fn session_deadline() {
        let (up, _rec) = fake_upstream().await;
        let mut o = inbound(up);
        o.session_timeout = Duration::from_millis(300);
        let addr = start(o).await;
        let (mut r, mut w) = session(&addr).await;
        let mut last = 0;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            w.write_all(b"NOOP\r\n").await.unwrap();
            last = read_reply(&mut r).await.0;
            if last != 250 {
                break;
            }
        }
        assert_eq!(last, 421);
    }

    #[tokio::test]
    async fn eof_mid_data_does_not_relay() {
        let (up, rec) = fake_upstream().await;
        let addr = start(inbound(up)).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<a@ext.org>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "DATA").await, 354);
        w.write_all(b"partial\r\n").await.unwrap();
        w.shutdown().await.unwrap();
        // 451 (not 552) and the session ends.
        assert_eq!(read_reply(&mut r).await.0, 451);
        assert!(try_reply(&mut r).await.is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!rec.cmds.lock().unwrap().iter().any(|c| c == "DATA"));
    }

    struct RecordingGreylist(Mutex<Vec<(String, String, String)>>);
    impl Greylister for RecordingGreylist {
        fn allow(&self, ip: &str, from: &str, to: &str) -> bool {
            self.0
                .lock()
                .unwrap()
                .push((ip.into(), from.into(), to.into()));
            false
        }
    }

    #[tokio::test]
    async fn null_sender_is_greylisted() {
        let (up, _rec) = fake_upstream().await;
        let gl = Arc::new(RecordingGreylist(Mutex::new(Vec::new())));
        let mut o = inbound(up);
        o.greylist = Some(gl.clone());
        let addr = start(o).await;
        let (mut r, mut w) = session(&addr).await;
        assert_eq!(cmd(&mut r, &mut w, "MAIL FROM:<>").await, 250);
        assert_eq!(cmd(&mut r, &mut w, "RCPT TO:<u@example.com>").await, 451);
        let calls = gl.0.lock().unwrap().clone();
        assert_eq!(
            calls,
            vec![("127.0.0.1".into(), "<>".into(), "u@example.com".into())]
        );
    }
}

#[cfg(test)]
mod tls_tests {
    use super::*;

    struct Echo;
    #[async_trait]
    impl MessageProcessor for Echo {
        async fn process(&self, _e: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
            Ok(raw.to_vec())
        }
    }

    #[tokio::test]
    async fn starttls_client_and_server() {
        let cfg = crate::tls::server_config_from_pem(
            include_bytes!("../testdata/tls-cert.pem"),
            include_bytes!("../testdata/tls-key.pem"),
        )
        .unwrap();
        let be = Arc::new(Backend::new(
            Arc::new(Echo),
            BackendOptions {
                tls: Some(cfg),
                require_tls: true,
                upstream: UpstreamOptions {
                    addr: "127.0.0.1:1".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        ));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(be.serve(l));

        // Plain session: MAIL refused until STARTTLS.
        let mut plain = Client::dial(&UpstreamOptions {
            addr: addr.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(!plain.is_tls());
        match plain.mail("a@example.com").await {
            Err(smtpclient::Error::Smtp { code, .. }) => assert_eq!(code, 530),
            other => panic!("unexpected {other:?}"),
        }

        // STARTTLS session (self-signed → insecure_skip_verify).
        let mut c = Client::dial(&UpstreamOptions {
            addr: addr.clone(),
            starttls: true,
            require_tls: true,
            insecure_skip_verify: true,
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(c.is_tls());
        // Past the TLS gate the (unreachable) upstream yields a 451.
        match c.mail("a@example.com").await {
            Err(smtpclient::Error::Smtp { code, .. }) => assert_eq!(code, 451),
            other => panic!("unexpected {other:?}"),
        }
        c.quit().await.unwrap();

        // Verified mode rejects the self-signed certificate.
        assert!(Client::dial(&UpstreamOptions {
            addr,
            starttls: true,
            ..Default::default()
        })
        .await
        .is_err());
    }
}

#[cfg(test)]
mod r2_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    /// Upstream that tracks transaction state like a real MTA and rejects DATA.
    async fn strict_upstream() -> (String, Arc<Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let log = log2.clone();
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(s);
                    let mut r = BufReader::new(r);
                    let _ = w.write_all(b"220 up\r\n").await;
                    let mut in_txn = false;
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let up = line.trim_end().to_uppercase();
                        let reply: &[u8] = if up.starts_with("MAIL") {
                            if in_txn {
                                b"503 5.5.1 nested MAIL\r\n"
                            } else {
                                in_txn = true;
                                b"250 ok\r\n"
                            }
                        } else if up == "DATA" {
                            b"554 5.7.1 no DATA for you\r\n"
                        } else if up == "RSET" {
                            in_txn = false;
                            b"250 ok\r\n"
                        } else {
                            b"250 ok\r\n"
                        };
                        log.lock()
                            .unwrap()
                            .push(format!("{up} -> {}", String::from_utf8_lossy(reply).trim()));
                        let _ = w.write_all(reply).await;
                    }
                });
            }
        });
        (addr, log)
    }

    /// Upstream that accepts everything (DATA included).
    async fn strict_upstream_accepting() -> (String, ()) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(s);
                    let mut r = BufReader::new(r);
                    let _ = w.write_all(b"220 up\r\n").await;
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        if line.trim_end().eq_ignore_ascii_case("DATA") {
                            let _ = w.write_all(b"354 go\r\n").await;
                            let _ = crate::smtpclient::read_data(&mut r, 0).await;
                        }
                        let _ = w.write_all(b"250 ok\r\n").await;
                    }
                });
            }
        });
        (addr, ())
    }

    struct Pass;
    #[async_trait]
    impl MessageProcessor for Pass {
        async fn process(&self, _e: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
            Ok(raw.to_vec())
        }
    }

    async fn line(r: &mut BufReader<tokio::io::ReadHalf<TcpStream>>) -> String {
        let mut all = String::new();
        loop {
            let mut l = String::new();
            r.read_line(&mut l).await.unwrap();
            all.push_str(&l);
            if l.as_bytes().get(3) != Some(&b'-') {
                return all;
            }
        }
    }

    #[tokio::test]
    async fn upstream_data_reject_keeps_session_in_sync() {
        let (up, log) = strict_upstream().await;
        let backend = Arc::new(Backend::new(
            Arc::new(Pass),
            BackendOptions {
                recipient_domains: vec!["example.com".into()],
                upstream: crate::smtpclient::Options {
                    addr: up,
                    timeout: Duration::from_secs(5),
                    ..Default::default()
                },
                ..Default::default()
            },
        ));
        let gw = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gw.local_addr().unwrap();
        tokio::spawn(backend.serve(gw));
        let (r, mut w) = tokio::io::split(TcpStream::connect(addr).await.unwrap());
        let mut r = BufReader::new(r);
        line(&mut r).await;
        let mut send = |s: &'static str| {
            let s = s.to_string();
            async move { s }
        };
        let _ = &mut send;
        for c in [
            "EHLO c",
            "MAIL FROM:<a@x.org>",
            "RCPT TO:<u@example.com>",
            "DATA",
        ] {
            w.write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
            let rep = line(&mut r).await;
            eprintln!("{c} => {rep}");
        }
        w.write_all(b"Subject: x\r\n\r\nhi\r\n.\r\n").await.unwrap();
        eprintln!("body => {}", line(&mut r).await);
        for c in ["RSET", "MAIL FROM:<b@x.org>"] {
            w.write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
            let rep = line(&mut r).await;
            eprintln!("{c} => {rep}");
            if c.starts_with("MAIL") {
                eprintln!("upstream log: {:?}", log.lock().unwrap());
                assert!(rep.starts_with("250"), "second MAIL failed: {rep}");
            }
        }
    }

    #[tokio::test]
    async fn nested_mail_resets_upstream_and_is_greylisted_again() {
        struct Log(Mutex<Vec<(String, String)>>);
        impl Greylister for Log {
            fn allow(&self, _ip: &str, from: &str, to: &str) -> bool {
                self.0.lock().unwrap().push((from.into(), to.into()));
                !from.starts_with("grey")
            }
        }
        let (up, log) = strict_upstream().await;
        let gl = Arc::new(Log(Mutex::new(Vec::new())));
        let backend = Arc::new(Backend::new(
            Arc::new(Pass),
            BackendOptions {
                recipient_domains: vec!["example.com".into()],
                sender_domains: vec![],
                upstream: crate::smtpclient::Options {
                    addr: up,
                    timeout: Duration::from_secs(5),
                    ..Default::default()
                },
                greylist: Some(gl.clone()),
                ..Default::default()
            },
        ));
        let gw = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gw.local_addr().unwrap();
        tokio::spawn(backend.serve(gw));
        let (r, mut w) = tokio::io::split(TcpStream::connect(addr).await.unwrap());
        let mut r = BufReader::new(r);
        line(&mut r).await;
        async fn c(
            r: &mut BufReader<tokio::io::ReadHalf<TcpStream>>,
            w: &mut tokio::io::WriteHalf<TcpStream>,
            cmd: &str,
        ) -> String {
            w.write_all(format!("{cmd}\r\n").as_bytes()).await.unwrap();
            line(r).await
        }
        assert!(c(&mut r, &mut w, "EHLO c").await.starts_with("250"));
        // RCPT without an accepted MAIL.
        assert!(c(&mut r, &mut w, "RCPT TO:<u@example.com>")
            .await
            .starts_with("503"));
        assert!(c(&mut r, &mut w, "MAIL FROM:<a@x.org>")
            .await
            .starts_with("250"));
        assert!(c(&mut r, &mut w, "RCPT TO:<u@example.com>")
            .await
            .starts_with("250"));
        // A nested MAIL (no RSET): the upstream transaction is reset first,
        // so the upstream envelope is the new one.
        assert!(c(&mut r, &mut w, "MAIL FROM:<grey@x.org>")
            .await
            .starts_with("250"));
        // The new envelope is greylisted on its own sender...
        assert!(c(&mut r, &mut w, "RCPT TO:<u@example.com>")
            .await
            .starts_with("451"));
        // ...and the earlier recipient is not carried over into it.
        assert!(c(&mut r, &mut w, "DATA").await.starts_with("503"));
        let ups = log.lock().unwrap().clone();
        let mails: Vec<usize> = ups
            .iter()
            .enumerate()
            .filter(|(_, l)| l.starts_with("MAIL"))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(mails.len(), 2, "{ups:?}");
        assert!(
            ups[mails[0]..mails[1]]
                .iter()
                .any(|l| l.starts_with("RSET")),
            "{ups:?}"
        );
        assert!(ups.iter().all(|l| !l.contains("503")), "{ups:?}");
        assert_eq!(
            gl.0.lock().unwrap().clone(),
            vec![
                ("a@x.org".to_string(), "u@example.com".to_string()),
                ("grey@x.org".to_string(), "u@example.com".to_string()),
            ]
        );
        // A rejected MAIL leaves no transaction: RCPT gets 503.
        let (r2, mut w2) = tokio::io::split(TcpStream::connect(addr).await.unwrap());
        let mut r2 = BufReader::new(r2);
        line(&mut r2).await;
        w2.write_all(b"EHLO c\r\nMAIL FROM:<a@x.org>\r\nMAIL FROM:<bad> SIZE=x\r\nRCPT TO:<u@example.com>\r\n")
            .await
            .unwrap();
        assert!(line(&mut r2).await.starts_with("250"));
        assert!(line(&mut r2).await.starts_with("250"));
        assert!(line(&mut r2).await.starts_with("501"));
        assert!(line(&mut r2).await.starts_with("503"));
    }

    #[tokio::test]
    async fn greylist_not_exhausted_by_one_session() {
        let (up, _log) = strict_upstream().await;
        let gl = Arc::new(
            crate::greylist::Greylist::new(Duration::from_secs(3600), Duration::ZERO)
                .with_max_entries(500)
                .with_max_pending_per_ip(50),
        );
        let backend = Arc::new(Backend::new(
            Arc::new(Pass),
            BackendOptions {
                recipient_domains: vec!["example.com".into()],
                upstream: crate::smtpclient::Options {
                    addr: up,
                    timeout: Duration::from_secs(5),
                    ..Default::default()
                },
                greylist: Some(gl.clone()),
                max_recipients: 1000,
                ..Default::default()
            },
        ));
        let gw = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gw.local_addr().unwrap();
        tokio::spawn(backend.serve(gw));
        let (r, mut w) = tokio::io::split(TcpStream::connect(addr).await.unwrap());
        let mut r = BufReader::new(r);
        line(&mut r).await;
        w.write_all(b"EHLO c\r\nMAIL FROM:<a@x.org>\r\n")
            .await
            .unwrap();
        line(&mut r).await;
        line(&mut r).await;
        for i in 0..600 {
            w.write_all(format!("RCPT TO:<u{i}@example.com>\r\n").as_bytes())
                .await
                .unwrap();
            assert!(line(&mut r).await.starts_with("451"));
        }
        assert!(
            gl.len() <= 50,
            "per-IP quota bounds one client: {}",
            gl.len()
        );
        // Another client's never-seen triplet is still greylisted.
        assert!(!gl.allow("203.0.113.9", "spam@bad.example", "ceo@example.com"));
    }

    #[tokio::test]
    async fn many_recipients_still_deliverable() {
        let (up, _log) = strict_upstream_accepting().await;
        let backend = Arc::new(Backend::new(
            Arc::new(Pass),
            BackendOptions {
                recipient_domains: vec!["example.com".into()],
                upstream: crate::smtpclient::Options {
                    addr: up,
                    timeout: Duration::from_secs(5),
                    ..Default::default()
                },
                max_recipients: 100,
                ..Default::default()
            },
        ));
        let gw = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = gw.local_addr().unwrap();
        tokio::spawn(backend.serve(gw));
        let (r, mut w) = tokio::io::split(TcpStream::connect(addr).await.unwrap());
        let mut r = BufReader::new(r);
        line(&mut r).await;
        w.write_all(b"EHLO c\r\nMAIL FROM:<a@x.org>\r\n")
            .await
            .unwrap();
        line(&mut r).await;
        line(&mut r).await;
        let mut n452 = 0;
        for i in 0..150 {
            w.write_all(format!("RCPT TO:<u{i}@example.com>\r\n").as_bytes())
                .await
                .unwrap();
            if line(&mut r).await.starts_with("452") {
                n452 += 1;
            }
        }
        assert_eq!(n452, 50);
        w.write_all(b"DATA\r\n").await.unwrap();
        assert!(line(&mut r).await.starts_with("354"));
        w.write_all(b"Subject: x\r\n\r\nhi\r\n.\r\n").await.unwrap();
        let rep = line(&mut r).await;
        assert!(
            rep.starts_with("250"),
            "accepted recipients delivered: {rep}"
        );
    }
}
