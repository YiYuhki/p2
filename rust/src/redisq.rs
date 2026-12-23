//! Redis-backed analysis queue (port of the Go `internal/queue` Redis).
//!
//! Redis layout (prefix defaults to "secmail"):
//!
//! ```text
//! <prefix>:jobs:high     LIST  new mail attachments (LPUSH / consumer BRPOP)
//! <prefix>:jobs:normal   LIST  retries / rescans
//! <prefix>:results       LIST  verdicts pushed by the analyzer (LPUSH)
//! <prefix>:results:dead  LIST  undecodable / permanently-failed verdicts
//! <prefix>:results:consumers          SET     ids of verdict consumers
//! <prefix>:results:processing:<id>    LIST    verdicts consumer <id> is handling
//! <prefix>:results:alive:<id>         STRING  consumer <id>'s heartbeat (TTL)
//! ```
//!
//! Every verdict consumer (one per process) has its own processing list and
//! keeps a heartbeat key alive while it runs. Recovery (at startup and then
//! periodically) only re-queues the processing lists of consumers whose
//! heartbeat has expired, never the in-flight verdicts of live replicas. The
//! pre-heartbeat shared `<prefix>:results:processing` list is drained once on
//! startup (upgrade path).
//!
//! A consumer that runs `BRPOP <prefix>:jobs:high <prefix>:jobs:normal <t>`
//! automatically drains high priority first.
//!
//! Blocking `BRPOP`s run on a connection dedicated to each consumer loop, so
//! they never stall `enqueue` / dead-letter pushes on the shared command
//! connection. A short BRPOP timeout lets the loops observe shutdown without
//! cancelling an in-flight pop (which could lose an already-popped item).
//! The client gives up on one a few seconds after the server should have
//! answered (a connection can die without either side being told) and opens a
//! new connection; a verdict the lost reply carried is on this consumer's
//! processing list and is put back from there.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use redis::aio::MultiplexedConnection;
use redis::AsyncCommands;
use tokio::sync::watch;

use crate::model::{Job, Verdict};
use crate::queue::{deliver_with_retry, JobHandler, Priority, Queue, ResultHandler};

const DEFAULT_PREFIX: &str = "secmail";
/// BRPOP timeout in seconds; bounds how long a loop takes to notice shutdown.
const BRPOP_TIMEOUT_SECS: f64 = 1.0;
/// How long the client waits for the reply to a blocking pop.
const BLOCKING_RESPONSE_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(1500)
} else {
    Duration::from_secs(4)
};
/// How long the client waits for the reply to any other command.
const RESPONSE_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_secs(2)
} else {
    Duration::from_secs(5)
};
/// Pause after a Redis error before retrying.
const ERROR_BACKOFF: Duration = Duration::from_secs(2);
/// Lifetime of a consumer's heartbeat key; a consumer silent for this long is
/// presumed dead and its processing list is re-queued.
const HEARTBEAT_TTL_SECS: u64 = 30;
/// How often a running consumer refreshes its heartbeat.
const HEARTBEAT_EVERY: Duration = Duration::from_secs(10);
/// How often a running consumer looks for dead consumers' processing lists.
const RECOVER_EVERY: Duration = Duration::from_secs(60);

/// Connection settings: a half-open socket must fail fast rather than hang
/// callers (enqueue runs inside SMTP DATA processing).
fn conn_config(response: Duration) -> redis::AsyncConnectionConfig {
    let probes = redis::io::tcp::socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    redis::AsyncConnectionConfig::new()
        .set_connection_timeout(Duration::from_secs(5))
        .set_response_timeout(response)
        .set_tcp_settings(redis::io::tcp::TcpSettings::default().set_keepalive(probes))
}

fn cmd_conn_config() -> redis::AsyncConnectionConfig {
    conn_config(RESPONSE_TIMEOUT)
}

/// Connections for commands, shared by the queue and the portal's tickets and
/// codes. Each carries any number of commands at once, so a few are enough.
pub struct Pool {
    client: redis::Client,
    /// Each replaced after its socket drops.
    conns: Vec<Mutex<MultiplexedConnection>>,
    next: AtomicUsize,
}

/// Connections when `redis.pool_size` is 0.
const DEFAULT_POOL_SIZE: usize = 4;

/// The error is the connection's, not the server's answer.
fn lost(e: &redis::RedisError) -> bool {
    e.is_connection_dropped() || e.is_unrecoverable_error() || e.is_timeout()
}

impl Pool {
    /// Opens `size` connections (0: the default number) to `url`.
    pub async fn connect(url: &str, size: usize) -> Result<Arc<Self>, String> {
        let client = redis::Client::open(url)
            .map_err(|e| format!("redis: open {}: {e}", redact_url(url)))?;
        let open = |_| async {
            client
                .get_multiplexed_async_connection_with_config(&cmd_conn_config())
                .await
        };
        // One first: a server that is not there is tried once.
        let first = open(0).await.map_err(|e| format!("redis: connect: {e}"))?;
        let size = if size == 0 { DEFAULT_POOL_SIZE } else { size };
        let more = futures_util::future::try_join_all((1..size).map(open))
            .await
            .map_err(|e| format!("redis: connect: {e}"))?;
        let conns = std::iter::once(first).chain(more).map(Mutex::new);
        Ok(Arc::new(Pool {
            conns: conns.collect(),
            client: client.clone(),
            next: AtomicUsize::new(0),
        }))
    }

    fn conn(&self, i: usize) -> MultiplexedConnection {
        let c = self.conns[i].lock().unwrap_or_else(|e| e.into_inner());
        c.clone()
    }

    /// Opens connection `i` again after it dropped.
    async fn renew(&self, i: usize) {
        match self
            .client
            .get_multiplexed_async_connection_with_config(&cmd_conn_config())
            .await
        {
            Ok(c) => *self.conns[i].lock().unwrap_or_else(|e| e.into_inner()) = c,
            Err(e) => tracing::warn!(err = %e, "redis: reconnect failed"),
        }
    }

    /// Runs `f` on one of the connections and, when `again`, once more on a
    /// new one if it was lost.
    async fn with<T, F>(
        &self,
        again: bool,
        f: impl Fn(MultiplexedConnection) -> F,
    ) -> redis::RedisResult<T>
    where
        F: std::future::Future<Output = redis::RedisResult<T>>,
    {
        let i = self.next.fetch_add(1, Ordering::Relaxed) % self.conns.len();
        match f(self.conn(i)).await {
            Err(e) if lost(&e) => {
                self.renew(i).await;
                if again {
                    f(self.conn(i)).await
                } else {
                    Err(e)
                }
            }
            r => r,
        }
    }

    /// Sends a command that can be repeated: after a lost connection the first
    /// one may have been carried out.
    pub async fn run<T: redis::FromRedisValue>(&self, cmd: &redis::Cmd) -> Result<T, String> {
        self.with(true, |mut c| async move { cmd.query_async(&mut c).await })
            .await
            .map_err(|e| format!("redis: {e}"))
    }

    /// Sends a command that must not be repeated.
    pub async fn run_once<T: redis::FromRedisValue>(&self, cmd: &redis::Cmd) -> Result<T, String> {
        self.with(false, |mut c| async move { cmd.query_async(&mut c).await })
            .await
            .map_err(|e| format!("redis: {e}"))
    }

    /// Runs a script that returns a number.
    pub async fn script(&self, call: &redis::ScriptInvocation<'_>) -> Result<i64, String> {
        self.with(true, |mut c| async move { call.invoke_async(&mut c).await })
            .await
            .map_err(|e| format!("redis: {e}"))
    }
}

/// Redis-backed [`Queue`] plus the job / verdict consumers.
pub struct RedisQueue {
    pool: Arc<Pool>,
    prefix: String,
    /// This process's verdict-consumer id (names its processing list).
    consumer_id: String,
    /// When the heartbeat last succeeded. Verdicts are only taken while it
    /// is fresh, so a consumer that cannot prove it is alive never holds
    /// verdicts other replicas would recover and apply concurrently.
    last_beat: Mutex<Option<tokio::time::Instant>>,
    /// Verdicts that were handled but are still on the processing list (the
    /// ack failed): to be removed from it, not handled again.
    unacked: Mutex<Vec<String>>,
}

/// The URL for `host:port` (or a full `redis://` URL, returned as it is). The
/// password is percent-encoded, so characters like '@', ':' or '/' in it cannot
/// change the host the client connects to.
pub fn url(addr: &str, password: &str, db: i64) -> String {
    if addr.starts_with("redis://") || addr.starts_with("rediss://") {
        return addr.to_string();
    }
    let mut auth = String::new();
    if !password.is_empty() {
        auth.push(':');
        for b in password.bytes() {
            match b {
                b'-' | b'.' | b'_' | b'~' => auth.push(b as char),
                b if b.is_ascii_alphanumeric() => auth.push(b as char),
                b => auth.push_str(&format!("%{b:02X}")),
            }
        }
        auth.push('@');
    }
    format!("redis://{auth}{addr}/{db}")
}

/// `url` with any `user:password@` userinfo replaced by `***@`, for logs and
/// errors. Strings without a userinfo part are returned unchanged.
pub fn redact_url(url: &str) -> String {
    let (scheme, rest) = match url.find("://") {
        Some(i) => (&url[..i + 3], &url[i + 3..]),
        None => ("", url),
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..auth_end].rfind('@') {
        Some(at) => format!("{scheme}***@{}", &rest[at + 1..]),
        None => url.to_string(),
    }
}

impl RedisQueue {
    /// [`RedisQueue::new`] with a connection of its own.
    pub async fn connect(url: &str, prefix: &str) -> Result<Self, String> {
        Ok(Self::new(Pool::connect(url, 1).await?, prefix))
    }

    /// The queue under `prefix` (empty: "secmail").
    pub fn new(pool: Arc<Pool>, prefix: &str) -> Self {
        let prefix = if prefix.is_empty() {
            DEFAULT_PREFIX
        } else {
            prefix
        };
        RedisQueue {
            pool,
            prefix: prefix.to_string(),
            consumer_id: uuid::Uuid::new_v4().to_string(),
            last_beat: Mutex::new(None),
            unacked: Mutex::new(Vec::new()),
        }
    }

    /// This process's verdict-consumer id.
    pub fn consumer_id(&self) -> &str {
        &self.consumer_id
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn jobs_key(&self, p: Priority) -> String {
        match p {
            Priority::High => format!("{}:jobs:high", self.prefix),
            Priority::Normal => format!("{}:jobs:normal", self.prefix),
        }
    }

    pub fn results_key(&self) -> String {
        format!("{}:results", self.prefix)
    }

    /// Reports a verdict, as an analyzer does.
    pub async fn push_result(&self, v: &Verdict) -> Result<(), String> {
        let body = serde_json::to_string(v).map_err(|e| e.to_string())?;
        let r = self.lpush(&self.results_key(), &body).await;
        r.map_err(|e| e.to_string())
    }

    pub fn dead_key(&self) -> String {
        format!("{}:results:dead", self.prefix)
    }

    /// Verdicts taken by this consumer but not yet fully handled. A verdict is
    /// moved here atomically (BLMOVE) and removed once applied or
    /// dead-lettered, so a crash mid-handling does not lose it.
    pub fn processing_key(&self) -> String {
        self.processing_key_for(&self.consumer_id)
    }

    fn processing_key_for(&self, id: &str) -> String {
        format!("{}:results:processing:{id}", self.prefix)
    }

    /// Set of registered verdict-consumer ids.
    pub fn consumers_key(&self) -> String {
        format!("{}:results:consumers", self.prefix)
    }

    fn heartbeat_key_for(&self, id: &str) -> String {
        format!("{}:results:alive:{id}", self.prefix)
    }

    /// Registers this consumer and (re)arms its heartbeat key, reconnecting
    /// the command connection once if it dropped.
    async fn heartbeat(&self) -> redis::RedisResult<()> {
        // Stamp before sending: the server TTL starts no earlier than this.
        let sent = tokio::time::Instant::now();
        let r = match self.heartbeat_once().await {
            Err(_) => {
                self.reconnect_cmd().await;
                self.heartbeat_once().await
            }
            ok => ok,
        };
        if r.is_ok() {
            *self.last_beat.lock().unwrap() = Some(sent);
        }
        r
    }

    /// True while the last successful heartbeat is younger than half its TTL.
    fn beat_fresh(&self) -> bool {
        self.last_beat
            .lock()
            .unwrap()
            .map(|t| t.elapsed() < Duration::from_secs(HEARTBEAT_TTL_SECS / 2))
            .unwrap_or(false)
    }

    async fn heartbeat_once(&self) -> redis::RedisResult<()> {
        let mut conn = self.cmd_conn();
        redis::pipe()
            .atomic()
            .sadd(self.consumers_key(), &self.consumer_id)
            .ignore()
            .set_ex(
                self.heartbeat_key_for(&self.consumer_id),
                1,
                HEARTBEAT_TTL_SECS,
            )
            .ignore()
            .query_async::<()>(&mut conn)
            .await
    }

    /// Drops the heartbeat on a clean shutdown. The consumer stays registered
    /// when its processing list is not empty (a failed ack), so the next
    /// recovery re-queues what is left.
    async fn deregister(&self) {
        let mut conn = self.cmd_conn();
        let hb = self.heartbeat_key_for(&self.consumer_id);
        if let Err(e) = conn.del::<_, ()>(&hb).await {
            tracing::warn!(err = %e, "results: drop heartbeat failed");
            return;
        }
        match conn.llen::<_, usize>(self.processing_key()).await {
            Ok(0) => {
                let _ = conn
                    .srem::<_, _, ()>(self.consumers_key(), &self.consumer_id)
                    .await;
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(err = %e, "results: deregister failed"),
        }
    }

    /// Moves every entry of `src` back to the consuming end of the results
    /// list, oldest first.
    async fn drain(
        &self,
        conn: &mut MultiplexedConnection,
        src: &str,
    ) -> redis::RedisResult<usize> {
        let dst = self.results_key();
        let mut n = 0;
        loop {
            let moved: Option<String> = redis::cmd("LMOVE")
                .arg(src)
                .arg(&dst)
                .arg("LEFT")
                .arg("RIGHT")
                .query_async(conn)
                .await?;
            if moved.is_none() {
                return Ok(n);
            }
            n += 1;
        }
    }

    /// Re-queues verdicts left in the processing lists of consumers that died
    /// mid-handling (their heartbeat expired), oldest first. Live consumers'
    /// lists, including other replicas' in-flight verdicts, are left alone.
    /// Applying a verdict twice is harmless (duplicates are ignored).
    async fn recover_dead(&self) -> redis::RedisResult<usize> {
        let mut conn = self.cmd_conn();
        let ids: Vec<String> = conn.smembers(self.consumers_key()).await?;
        let mut n = 0;
        for id in ids {
            if id == self.consumer_id {
                continue;
            }
            let alive: bool = conn.exists(self.heartbeat_key_for(&id)).await?;
            if alive {
                continue;
            }
            let src = self.processing_key_for(&id);
            n += self.drain(&mut conn, &src).await?;
            // Forget the consumer once its list is empty. Should it turn out
            // to be alive after all, its next heartbeat registers it again.
            let left: usize = conn.llen(&src).await?;
            if left == 0 {
                conn.srem::<_, _, ()>(self.consumers_key(), &id).await?;
            }
        }
        Ok(n)
    }

    /// Startup recovery: registers this consumer and re-queues dead
    /// consumers' processing lists.
    pub async fn recover_results(&self) -> redis::RedisResult<usize> {
        self.heartbeat().await?;
        self.recover_dead().await
    }

    /// Removes a handled verdict from the processing list.
    async fn ack_result(&self, payload: &str) {
        let key = self.processing_key();
        let mut conn = self.cmd_conn();
        let mut r = conn.lrem::<_, _, ()>(&key, 1, payload).await;
        if r.is_err() {
            self.reconnect_cmd().await;
            let mut conn = self.cmd_conn();
            r = conn.lrem::<_, _, ()>(&key, 1, payload).await;
        }
        if let Err(e) = r {
            tracing::warn!(err = %e, "results: ack failed, will be retried");
            self.unacked.lock().unwrap().push(payload.to_string());
        }
    }

    /// Puts back the verdicts on our own processing list that this consumer
    /// never received (the reply of the BLMOVE that took them was lost), and
    /// removes those it handled but could not acknowledge. Only called
    /// between verdicts, when nothing else can be on the list.
    async fn reclaim_own(&self) -> redis::RedisResult<usize> {
        let mut conn = self.cmd_conn();
        let key = self.processing_key();
        loop {
            let Some(done) = self.unacked.lock().unwrap().last().cloned() else {
                break;
            };
            conn.lrem::<_, _, ()>(&key, 1, &done).await?;
            self.unacked.lock().unwrap().pop();
        }
        self.drain(&mut conn, &key).await
    }

    /// [`Self::reclaim_own`], on a new command connection if it fails.
    async fn reclaim(&self) {
        let mut r = self.reclaim_own().await;
        if r.is_err() {
            self.reconnect_cmd().await;
            r = self.reclaim_own().await;
        }
        match r {
            Ok(0) => {}
            Ok(n) => tracing::warn!(
                verdicts = n,
                "results: put back verdicts taken but not received"
            ),
            Err(e) => tracing::warn!(err = %e, "results: reclaim failed, will be retried"),
        }
    }

    /// Opens a connection for blocking pops if there is none.
    async fn blocking_conn<'c>(
        &self,
        conn: &'c mut Option<MultiplexedConnection>,
    ) -> redis::RedisResult<&'c mut MultiplexedConnection> {
        if conn.is_none() {
            let cfg = conn_config(BLOCKING_RESPONSE_TIMEOUT);
            *conn = Some(
                self.pool
                    .client
                    .get_multiplexed_async_connection_with_config(&cfg)
                    .await?,
            );
        }
        Ok(conn.as_mut().expect("blocking connection set"))
    }

    /// BLMOVE results -> processing on the dedicated blocking connection.
    async fn take_result(
        &self,
        blocking: &mut Option<MultiplexedConnection>,
    ) -> redis::RedisResult<Option<String>> {
        let conn = self.blocking_conn(blocking).await?;
        let res = conn
            .blmove(
                self.results_key(),
                self.processing_key(),
                redis::Direction::Right,
                redis::Direction::Left,
                BRPOP_TIMEOUT_SECS,
            )
            .await;
        if res.is_err() {
            *blocking = None;
        }
        res
    }

    fn cmd_conn(&self) -> MultiplexedConnection {
        self.pool.conn(0)
    }

    /// Re-establishes the shared command connection after it dropped.
    async fn reconnect_cmd(&self) {
        self.pool.renew(0).await
    }

    /// LPUSH on the shared connection, reconnecting once if it dropped or
    /// timed out. After a timeout the first push may have landed, so a job
    /// can be queued twice; that is harmless (a duplicate analysis yields a
    /// duplicate verdict, which the store ignores as already decided).
    async fn lpush(&self, key: &str, value: &str) -> redis::RedisResult<()> {
        self.pool
            .with(true, |mut c| async move { c.lpush(key, value).await })
            .await
    }

    async fn dead_letter(&self, payload: &str) {
        if let Err(e) = self.lpush(&self.dead_key(), payload).await {
            tracing::error!(err = %e, "results: dead-letter push failed");
        }
    }

    /// BRPOP on a dedicated connection (opened lazily, dropped on error so the
    /// next call reconnects). `Ok(None)` is a timeout.
    async fn brpop(
        &self,
        blocking: &mut Option<MultiplexedConnection>,
        keys: &[String],
    ) -> redis::RedisResult<Option<[String; 2]>> {
        let conn = self.blocking_conn(blocking).await?;
        let res = conn.brpop(keys, BRPOP_TIMEOUT_SECS).await;
        if res.is_err() {
            *blocking = None;
        }
        res
    }

    /// Consumes verdicts until `shutdown` turns true (or its sender drops),
    /// applying each with retry; undecodable and permanently-failed verdicts
    /// are pushed to `<prefix>:results:dead`. Each verdict is moved to this
    /// consumer's `<prefix>:results:processing:<id>` list while it is handled
    /// and removed after; the processing lists of dead consumers (expired
    /// heartbeat) are re-queued at startup and periodically after.
    pub async fn consume_results<H: ResultHandler>(
        &self,
        handler: &H,
        mut shutdown: watch::Receiver<bool>,
    ) {
        match self.recover_results().await {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                verdicts = n,
                "results: recovered verdicts of dead consumers"
            ),
            Err(e) => tracing::warn!(err = %e, "results: recovery failed"),
        }
        let work = async {
            let mut blocking = None;
            let mut last_recover = tokio::time::Instant::now();
            while !stopping(&shutdown) {
                if last_recover.elapsed() >= RECOVER_EVERY {
                    last_recover = tokio::time::Instant::now();
                    // Also here: a BLMOVE stuck in the network can still
                    // reach the server after we gave up on it.
                    self.reclaim().await;
                    match self.recover_dead().await {
                        Ok(0) => {}
                        Ok(n) => {
                            tracing::info!(
                                verdicts = n,
                                "results: recovered verdicts of dead consumers"
                            )
                        }
                        Err(e) => tracing::warn!(err = %e, "results: recovery failed"),
                    }
                }
                if !self.beat_fresh() {
                    // Prove liveness before taking work; otherwise another
                    // replica could recover what we hold and apply it too.
                    if let Err(e) = self.heartbeat().await {
                        tracing::error!(err = %e, "results: heartbeat failed, pausing");
                        backoff(&mut shutdown).await;
                        continue;
                    }
                }
                let payload = match self.take_result(&mut blocking).await {
                    Ok(Some(payload)) => payload,
                    Ok(None) => continue,
                    Err(e) => {
                        tracing::error!(err = %e, "results: blmove failed");
                        self.reclaim().await;
                        backoff(&mut shutdown).await;
                        continue;
                    }
                };
                self.handle_result(handler, &payload).await;
                self.ack_result(&payload).await;
            }
        };
        // The heartbeat runs beside the loop (not between verdicts) so a
        // verdict whose handling retries for a long time is not mistaken for
        // the work of a dead consumer.
        let beat = async {
            loop {
                tokio::time::sleep(HEARTBEAT_EVERY).await;
                if let Err(e) = self.heartbeat().await {
                    tracing::warn!(err = %e, "results: heartbeat failed");
                }
            }
        };
        tokio::select! {
            _ = work => {}
            _ = beat => {}
        }
        self.deregister().await;
    }

    async fn handle_result<H: ResultHandler>(&self, handler: &H, payload: &str) {
        let v: Verdict = match serde_json::from_str::<Verdict>(payload) {
            Ok(v) if !v.attachment_id.is_empty() => v,
            Ok(_) => {
                tracing::warn!(
                    err = "no attachment_id",
                    "results: undecodable verdict, moved to dead list"
                );
                self.dead_letter(payload).await;
                return;
            }
            Err(e) => {
                tracing::warn!(err = %e, "results: undecodable verdict, moved to dead list");
                self.dead_letter(payload).await;
                return;
            }
        };
        // deliver_with_retry's dead-letter hook is synchronous: record the
        // decision and do the async push afterwards.
        let dead = AtomicBool::new(false);
        deliver_with_retry(
            handler,
            &v,
            || dead.store(true, Ordering::SeqCst),
            tokio::time::sleep,
        )
        .await;
        if dead.load(Ordering::SeqCst) {
            self.dead_letter(payload).await;
        }
    }

    /// Consumes jobs (high priority first) until `shutdown` turns true (or its
    /// sender drops). Handler failures are logged; the stale-job sweep
    /// re-queues the attachment.
    pub async fn consume_jobs<H: JobHandler>(
        &self,
        handler: &H,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let keys = [
            self.jobs_key(Priority::High),
            self.jobs_key(Priority::Normal),
        ];
        let mut blocking = None;
        while !stopping(&shutdown) {
            let payload = match self.brpop(&mut blocking, &keys).await {
                Ok(Some([_, payload])) => payload,
                Ok(None) => continue,
                Err(e) => {
                    tracing::error!(err = %e, "jobs: brpop failed");
                    backoff(&mut shutdown).await;
                    continue;
                }
            };
            let job: Job = match serde_json::from_str(&payload) {
                Ok(j) => j,
                Err(e) => {
                    tracing::warn!(err = %e, "jobs: undecodable job, dropped");
                    continue;
                }
            };
            if let Err(e) = handler.handle(&job).await {
                tracing::warn!(
                    attachment = %job.attachment_id,
                    err = %e,
                    "jobs: handler failed; stale-job sweep will re-queue"
                );
            }
        }
    }
}

#[async_trait]
impl Queue for RedisQueue {
    async fn enqueue(&self, job: Job, priority: Priority) -> Result<(), String> {
        let body = serde_json::to_string(&job).map_err(|e| format!("redisq: encode job: {e}"))?;
        self.lpush(&self.jobs_key(priority), &body)
            .await
            .map_err(|e| format!("redisq: enqueue: {e}"))
    }

    async fn ping(&self) -> Result<(), String> {
        self.pool.run::<String>(&redis::cmd("PING")).await?;
        Ok(())
    }
}

/// True once shutdown was requested or the shutdown sender is gone.
fn stopping(rx: &watch::Receiver<bool>) -> bool {
    *rx.borrow() || rx.has_changed().is_err()
}

/// Waits out the error backoff, returning early on a shutdown signal.
async fn backoff(rx: &mut watch::Receiver<bool>) {
    tokio::select! {
        _ = tokio::time::sleep(ERROR_BACKOFF) => {}
        _ = rx.changed() => {}
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Connections to the Redis for tests, if there is one, and a prefix whose
    /// keys expire (the tests of the portal's stores).
    pub(crate) async fn pool() -> Option<(Arc<Pool>, String)> {
        let url = std::env::var("SECMAIL_TEST_REDIS").ok()?;
        let prefix = format!("secmail-test-{}", uuid::Uuid::new_v4());
        Some((Pool::connect(&url, 3).await.expect("connect"), prefix))
    }

    /// A pool whose connections were closed by the server works again.
    #[tokio::test]
    async fn pool_reconnects() {
        let Some((p, _)) = pool().await else { return };
        assert_eq!(p.conns.len(), 3);
        let ids: Vec<i64> = futures_util::future::join_all((0..3).map(|i| {
            let mut c = p.conn(i);
            async move {
                redis::cmd("CLIENT")
                    .arg("ID")
                    .query_async(&mut c)
                    .await
                    .unwrap()
            }
        }))
        .await;
        for id in ids {
            let mut kill = redis::cmd("CLIENT");
            kill.arg("KILL").arg("ID").arg(id);
            let _ = p.run_once::<i64>(&kill).await;
        }
        for _ in 0..6 {
            p.run::<String>(&redis::cmd("PING")).await.unwrap();
        }
    }
    use crate::model::{JobObject, Status};
    use crate::queue::HandlerError;
    #[test]
    fn redis_password_is_percent_encoded() {
        let with = url("redis:6379", "p@ss:w/rd#?", 2);
        assert_eq!(with, "redis://:p%40ss%3Aw%2Frd%23%3F@redis:6379/2");
        assert_eq!(url("redis:6379", "", 0), "redis://redis:6379/0");
        assert_eq!(url("rediss://r/1", "x", 2), "rediss://r/1");
    }

    #[test]
    fn redact_url_strips_credentials() {
        assert_eq!(
            redact_url("redis://user:s3cret@redis:6379/2"),
            "redis://***@redis:6379/2"
        );
        assert_eq!(redact_url("rediss://:p%40ss@h/0"), "rediss://***@h/0");
        assert_eq!(redact_url("redis://redis:6379/0"), "redis://redis:6379/0");
        assert_eq!(redact_url("redis:6379"), "redis:6379");
        assert_eq!(redact_url("u:pw@redis:6379"), "***@redis:6379");
        assert_eq!(redact_url("redis://h/0?x=a@b"), "redis://h/0?x=a@b");
    }

    #[tokio::test]
    async fn connect_error_does_not_leak_password() {
        let e = RedisQueue::connect("redis://user:s3cret@redis:notaport/0", "x")
            .await
            .err()
            .expect("bad url refused");
        assert!(!e.contains("s3cret"), "{e}");
    }

    async fn setup() -> Option<RedisQueue> {
        let url = std::env::var("SECMAIL_TEST_REDIS").ok()?;
        let prefix = format!("secmail-test-{}", uuid::Uuid::new_v4());
        Some(RedisQueue::connect(&url, &prefix).await.expect("connect"))
    }

    async fn cleanup(q: &RedisQueue) {
        let mut c = q.cmd_conn();
        let keys: Vec<String> = c.keys(format!("{}:*", q.prefix())).await.unwrap();
        if !keys.is_empty() {
            let _: () = c.del(&keys).await.unwrap();
        }
    }

    async fn lrange(q: &RedisQueue, key: &str) -> Vec<String> {
        q.cmd_conn().lrange(key, 0, -1).await.unwrap()
    }

    fn job(id: &str) -> Job {
        Job {
            version: 1,
            attachment_id: id.into(),
            message_id: "m1".into(),
            filename: "a.pdf".into(),
            content_type: "application/pdf".into(),
            size: 10,
            sha256: "x".into(),
            storage: JobObject {
                kind: "fs".into(),
                bucket: String::new(),
                key: "k".into(),
            },
            content_url: String::new(),
            verdict_url: String::new(),
            attempt: 0,
            enqueued_at: chrono::Utc::now(),
        }
    }

    fn verdict(id: &str) -> Verdict {
        Verdict {
            attachment_id: id.into(),
            status: Status::Malicious,
            threat_name: "Eicar".into(),
            detail: None,
        }
    }

    struct Jobs {
        seen: Mutex<Vec<String>>,
        stop_after: usize,
        tx: watch::Sender<bool>,
    }
    #[async_trait]
    impl JobHandler for Jobs {
        async fn handle(&self, job: &Job) -> Result<(), String> {
            let mut s = self.seen.lock().unwrap();
            s.push(job.attachment_id.clone());
            if s.len() >= self.stop_after {
                let _ = self.tx.send(true);
            }
            Err("ignored: logged only".into())
        }
    }

    /// Records verdicts; fails permanently for ids starting with "perm".
    struct Results {
        seen: Mutex<Vec<(String, Status)>>,
        stop_after: usize,
        tx: watch::Sender<bool>,
    }
    #[async_trait]
    impl ResultHandler for Results {
        async fn handle(&self, v: &Verdict) -> Result<(), HandlerError> {
            let mut s = self.seen.lock().unwrap();
            s.push((v.attachment_id.clone(), v.status));
            if s.len() >= self.stop_after {
                let _ = self.tx.send(true);
            }
            if v.attachment_id.starts_with("perm") {
                return Err(HandlerError::Permanent("unknown attachment".into()));
            }
            Ok(())
        }
    }

    fn assert_send<T: Send>(_: &T) {}

    #[tokio::test]
    async fn keys_and_default_prefix() {
        let Some(q) = setup().await else { return };
        assert!(q.jobs_key(Priority::High).ends_with(":jobs:high"));
        assert!(q.jobs_key(Priority::Normal).ends_with(":jobs:normal"));
        assert_eq!(q.results_key(), format!("{}:results", q.prefix()));
        let url = std::env::var("SECMAIL_TEST_REDIS").unwrap();
        let d = RedisQueue::connect(&url, "").await.unwrap();
        assert_eq!(d.jobs_key(Priority::High), "secmail:jobs:high");
        assert_eq!(d.results_key(), "secmail:results");
        assert_eq!(d.dead_key(), "secmail:results:dead");
    }

    #[tokio::test]
    async fn ping_reports_reachability() {
        let Some(q) = setup().await else { return };
        q.ping().await.expect("redis reachable");
        cleanup(&q).await;
    }

    #[tokio::test]
    async fn connect_bad_url_errors() {
        assert!(RedisQueue::connect("not a url", "x").await.is_err());
    }

    #[tokio::test]
    async fn enqueue_lands_on_priority_list() {
        let Some(q) = setup().await else { return };
        q.enqueue(job("h1"), Priority::High).await.unwrap();
        q.enqueue(job("n1"), Priority::Normal).await.unwrap();
        q.enqueue(job("n2"), Priority::Normal).await.unwrap();

        let high = lrange(&q, &q.jobs_key(Priority::High)).await;
        let normal = lrange(&q, &q.jobs_key(Priority::Normal)).await;
        assert_eq!(high.len(), 1);
        assert_eq!(normal.len(), 2);
        let j: Job = serde_json::from_str(&high[0]).unwrap();
        assert_eq!(j.attachment_id, "h1");
        // LPUSH: newest at the head, so BRPOP yields FIFO.
        let n: Job = serde_json::from_str(&normal[1]).unwrap();
        assert_eq!(n.attachment_id, "n1");
        let raw: serde_json::Value = serde_json::from_str(&high[0]).unwrap();
        assert_eq!(raw["storage"]["type"], "fs");
        cleanup(&q).await;
    }

    #[tokio::test]
    async fn consume_jobs_drains_high_first() {
        let Some(q) = setup().await else { return };
        q.enqueue(job("n1"), Priority::Normal).await.unwrap();
        q.enqueue(job("n2"), Priority::Normal).await.unwrap();
        q.enqueue(job("h1"), Priority::High).await.unwrap();
        q.enqueue(job("h2"), Priority::High).await.unwrap();
        // An undecodable job is dropped, not fatal.
        let _: () = q
            .cmd_conn()
            .lpush(q.jobs_key(Priority::Normal), "{bad")
            .await
            .unwrap();

        let (tx, rx) = watch::channel(false);
        let h = Jobs {
            seen: Mutex::new(Vec::new()),
            stop_after: 4,
            tx,
        };
        let fut = q.consume_jobs(&h, rx);
        assert_send(&fut);
        tokio::time::timeout(Duration::from_secs(10), fut)
            .await
            .expect("consume_jobs stops after shutdown");
        assert_eq!(*h.seen.lock().unwrap(), vec!["h1", "h2", "n1", "n2"]);
        cleanup(&q).await;
    }

    #[tokio::test]
    async fn consume_results_applies_and_dead_letters() {
        let Some(q) = setup().await else { return };
        let mut c = q.cmd_conn();
        let rk = q.results_key();
        let good = serde_json::to_string(&verdict("a1")).unwrap();
        let perm = serde_json::to_string(&verdict("perm1")).unwrap();
        let _: () = c.lpush(&rk, &good).await.unwrap();
        let _: () = c.lpush(&rk, "not json").await.unwrap();
        let _: () = c
            .lpush(&rk, r#"{"attachment_id":"","status":"CLEAN"}"#)
            .await
            .unwrap();
        let _: () = c.lpush(&rk, &perm).await.unwrap();

        let (tx, rx) = watch::channel(false);
        let h = Results {
            seen: Mutex::new(Vec::new()),
            stop_after: 2,
            tx,
        };
        let fut = q.consume_results(&h, rx);
        assert_send(&fut);
        tokio::time::timeout(Duration::from_secs(10), fut)
            .await
            .expect("consume_results stops after shutdown");

        let seen = h.seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            vec![
                ("a1".to_string(), Status::Malicious),
                ("perm1".to_string(), Status::Malicious)
            ]
        );
        // Dead list (LPUSH, newest first): perm verdict, empty id, garbage.
        let dead = lrange(&q, &q.dead_key()).await;
        assert_eq!(
            dead,
            vec![
                perm,
                r#"{"attachment_id":"","status":"CLEAN"}"#.to_string(),
                "not json".to_string()
            ]
        );
        assert!(lrange(&q, &rk).await.is_empty());
        assert!(
            lrange(&q, &q.processing_key()).await.is_empty(),
            "handled verdicts are acknowledged"
        );
        cleanup(&q).await;
    }

    #[tokio::test]
    async fn unacknowledged_verdicts_are_recovered_on_startup() {
        let Some(q) = setup().await else { return };
        let mut c = q.cmd_conn();
        // A previous consumer ("dead": registered, heartbeat expired) took v1
        // then v2 (BLMOVE pushes to the head) and died before acknowledging;
        // v3 is still queued.
        let (v1, v2, v3) = (
            serde_json::to_string(&verdict("r1")).unwrap(),
            serde_json::to_string(&verdict("r2")).unwrap(),
            serde_json::to_string(&verdict("r3")).unwrap(),
        );
        let _: () = c.sadd(q.consumers_key(), "dead").await.unwrap();
        let _: () = c.lpush(q.processing_key_for("dead"), &v1).await.unwrap();
        let _: () = c.lpush(q.processing_key_for("dead"), &v2).await.unwrap();
        let _: () = c.lpush(q.results_key(), &v3).await.unwrap();

        let (tx, rx) = watch::channel(false);
        let h = Results {
            seen: Mutex::new(Vec::new()),
            stop_after: 3,
            tx,
        };
        tokio::time::timeout(Duration::from_secs(10), q.consume_results(&h, rx))
            .await
            .expect("stops");
        let ids: Vec<String> = h
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|(i, _)| i.clone())
            .collect();
        assert_eq!(ids, ["r1", "r2", "r3"], "recovered first, oldest first");
        assert!(lrange(&q, &q.processing_key()).await.is_empty());
        assert!(lrange(&q, &q.processing_key_for("dead")).await.is_empty());
        assert!(lrange(&q, &q.results_key()).await.is_empty());
        let members: Vec<String> = c.smembers(q.consumers_key()).await.unwrap();
        assert!(
            members.is_empty(),
            "dead consumer forgotten, self deregistered on shutdown: {members:?}"
        );
        let hb: bool = c
            .exists(q.heartbeat_key_for(q.consumer_id()))
            .await
            .unwrap();
        assert!(!hb, "heartbeat dropped on clean shutdown");
        cleanup(&q).await;
    }

    /// Review round 2: startup recovery used to move every entry of one
    /// shared processing list back, including the in-flight verdicts of live
    /// replicas (applied twice, concurrently). Only consumers whose heartbeat
    /// expired are recovered now.
    #[tokio::test]
    async fn recovery_skips_live_replicas() {
        let Some(q) = setup().await else { return };
        let url = std::env::var("SECMAIL_TEST_REDIS").unwrap();
        let live = RedisQueue::connect(&url, q.prefix()).await.unwrap();
        assert_ne!(live.consumer_id(), q.consumer_id());
        let mut c = q.cmd_conn();
        let inflight = serde_json::to_string(&verdict("live1")).unwrap();
        let dead = serde_json::to_string(&verdict("dead1")).unwrap();
        // A live replica (fresh heartbeat) is handling `inflight`.
        live.heartbeat().await.unwrap();
        let _: () = c.lpush(live.processing_key(), &inflight).await.unwrap();
        // A dead one left `dead` behind.
        let _: () = c.sadd(q.consumers_key(), "gone").await.unwrap();
        let _: () = c.lpush(q.processing_key_for("gone"), &dead).await.unwrap();

        assert_eq!(q.recover_results().await.unwrap(), 1);
        assert_eq!(
            lrange(&q, &live.processing_key()).await,
            vec![inflight.clone()]
        );
        let mut queued = lrange(&q, &q.results_key()).await;
        queued.sort();
        assert_eq!(queued, vec![dead]);
        let mut members: Vec<String> = c.smembers(q.consumers_key()).await.unwrap();
        members.sort();
        let mut want = vec![live.consumer_id().to_string(), q.consumer_id().to_string()];
        want.sort();
        assert_eq!(
            members, want,
            "dead consumer forgotten, both live registered"
        );

        // Once the live replica's heartbeat lapses its list is recovered too.
        let _: () = c
            .del(live.heartbeat_key_for(live.consumer_id()))
            .await
            .unwrap();
        assert_eq!(q.recover_dead().await.unwrap(), 1);
        assert!(lrange(&q, &live.processing_key()).await.is_empty());
        let hb_ttl: i64 = c.ttl(q.heartbeat_key_for(q.consumer_id())).await.unwrap();
        assert!(
            hb_ttl > 0 && hb_ttl <= HEARTBEAT_TTL_SECS as i64,
            "ttl {hb_ttl}"
        );
        cleanup(&q).await;
    }

    #[tokio::test]
    async fn shutdown_stops_idle_loops() {
        let Some(q) = setup().await else { return };
        let q = Arc::new(q);
        let (tx, rx) = watch::channel(false);
        let (jtx, _) = watch::channel(false);
        let (rtx, _) = watch::channel(false);
        let jh = Jobs {
            seen: Mutex::new(Vec::new()),
            stop_after: usize::MAX,
            tx: jtx,
        };
        let rh = Results {
            seen: Mutex::new(Vec::new()),
            stop_after: usize::MAX,
            tx: rtx,
        };
        let (q1, q2) = (q.clone(), q.clone());
        let (rx1, rx2) = (rx.clone(), rx);
        let j = tokio::spawn(async move { q1.consume_jobs(&jh, rx1).await });
        let r = tokio::spawn(async move { q2.consume_results(&rh, rx2).await });
        // While the consumers sit in BRPOP, the shared connection still works.
        tokio::time::sleep(Duration::from_millis(200)).await;
        tokio::time::timeout(
            Duration::from_secs(1),
            q.enqueue(job("x"), Priority::Normal),
        )
        .await
        .expect("enqueue not blocked by BRPOP")
        .unwrap();
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            j.await.unwrap();
            r.await.unwrap();
        })
        .await
        .expect("loops stop on shutdown");
        cleanup(&q).await;
    }

    /// A connection that dies silently right after a verdict was taken: the
    /// verdict (its reply is lost) and a later one are applied once each,
    /// and the job loop goes on too.
    #[tokio::test]
    async fn frozen_connections_are_replaced() {
        let Some(q) = setup().await else { return };
        let url = std::env::var("SECMAIL_TEST_REDIS").unwrap();
        let addr = url.trim_start_matches("redis://").trim_end_matches('/');
        let proxy = crate::testproxy::Proxy::start(addr).await;
        let p = RedisQueue::connect(&format!("redis://{}/", proxy.addr), q.prefix())
            .await
            .unwrap();
        let (tx, rx) = watch::channel(false);
        let h = Results {
            seen: Mutex::new(Vec::new()),
            stop_after: usize::MAX,
            tx: watch::channel(false).0,
        };
        let jobs = Jobs {
            seen: Mutex::new(Vec::new()),
            stop_after: usize::MAX,
            tx: watch::channel(false).0,
        };
        let mut c = q.cmd_conn();
        let send = |id: &str| serde_json::to_string(&verdict(id)).unwrap();
        let drive = async {
            let _: () = c.lpush(q.results_key(), send("a")).await.unwrap();
            while h.seen.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Nothing comes back on the open connections any more; what was
            // sent still arrives.
            tokio::time::sleep(Duration::from_millis(100)).await;
            proxy.freeze();
            let _: () = c.lpush(q.results_key(), send("b")).await.unwrap();
            let _: () = c.lpush(q.results_key(), send("c")).await.unwrap();
            q.enqueue(job("j"), Priority::High).await.unwrap();
            q.enqueue(job("k"), Priority::High).await.unwrap();
            while h.seen.lock().unwrap().len() < 3 || jobs.seen.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // Nothing is applied twice, also not after a while.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            tx.send(true).unwrap();
        };
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(
                drive,
                p.consume_results(&h, rx.clone()),
                p.consume_jobs(&jobs, rx)
            )
        })
        .await
        .expect("the consumers go on after the connections died");
        let mut ids: Vec<String> = h
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|(i, _)| i.clone())
            .collect();
        ids.sort();
        assert_eq!(ids, ["a", "b", "c"]);
        assert!(lrange(&q, &p.processing_key()).await.is_empty());
        cleanup(&q).await;
    }

    /// A verdict that was handled but could not be acknowledged is removed
    /// from the processing list, not applied again.
    #[tokio::test]
    async fn reclaim_does_not_requeue_handled_verdicts() {
        let Some(q) = setup().await else { return };
        let mut c = q.cmd_conn();
        let key = q.processing_key();
        let _: () = c.lpush(&key, "handled").await.unwrap();
        let _: () = c.lpush(&key, "lost").await.unwrap();
        q.unacked.lock().unwrap().push("handled".into());
        assert_eq!(q.reclaim_own().await.unwrap(), 1);
        assert_eq!(lrange(&q, &q.results_key()).await, ["lost"]);
        assert!(lrange(&q, &key).await.is_empty());
        assert!(q.unacked.lock().unwrap().is_empty());
        cleanup(&q).await;
    }

    #[tokio::test]
    async fn dropped_shutdown_sender_stops_loop() {
        let Some(q) = setup().await else { return };
        let (tx, rx) = watch::channel(false);
        let (htx, _) = watch::channel(false);
        let h = Jobs {
            seen: Mutex::new(Vec::new()),
            stop_after: usize::MAX,
            tx: htx,
        };
        drop(tx);
        tokio::time::timeout(Duration::from_secs(3), q.consume_jobs(&h, rx))
            .await
            .expect("loop stops when the sender is gone");
        cleanup(&q).await;
    }
}
