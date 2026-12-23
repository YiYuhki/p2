//! PostgreSQL [`Store`](super::Store) implementation.
//!
//! Schema migrations are embedded from `rust/migrations/*.sql` and applied in
//! lexical order, tracked in `schema_migrations` and serialised across
//! replicas with a Postgres advisory lock (same lock id as the Go service, so
//! mixed deployments cannot race each other).
//!
//! UUID columns are bound as text and cast server-side (`$1::text::uuid`) and
//! read back as text (`id::text`), so the model can keep plain `String` ids.
//! Lookups by an id that is not a valid UUID report [`StoreError::NotFound`],
//! like the in-memory store does for an unknown id.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use deadpool_postgres::{Client, Manager, ManagerConfig, Pool, RecyclingMethod};
use serde_json::Value as Json;
use std::time::Duration;

use crate::httpclient::chain;
use tokio::time::timeout;
use tokio_postgres::types::ToSql;
use tokio_postgres::Row;

mod dsn;

use super::{EventFilter, Page, Result, Store, StoreError};
use crate::model::{
    AdminAction, Attachment, DlpEvent, DownloadEvent, Hold, HoldStatus, Message, Status,
};

/// Embedded migrations, in the order they must be applied.
const MIGRATIONS: &[(&str, &str)] = &[
    (
        "migrations/001_init.sql",
        include_str!("../../migrations/001_init.sql"),
    ),
    (
        "migrations/002_download_events.sql",
        include_str!("../../migrations/002_download_events.sql"),
    ),
    (
        "migrations/003_dlp.sql",
        include_str!("../../migrations/003_dlp.sql"),
    ),
    (
        "migrations/004_admin_actions.sql",
        include_str!("../../migrations/004_admin_actions.sql"),
    ),
    (
        "migrations/005_query_indexes.sql",
        include_str!("../../migrations/005_query_indexes.sql"),
    ),
    (
        "migrations/006_hold_idempotency.sql",
        include_str!("../../migrations/006_hold_idempotency.sql"),
    ),
    (
        "migrations/007_analysis_pick.sql",
        include_str!("../../migrations/007_analysis_pick.sql"),
    ),
    (
        "migrations/008_pick_count.sql",
        include_str!("../../migrations/008_pick_count.sql"),
    ),
    (
        "migrations/009_timed_out.sql",
        include_str!("../../migrations/009_timed_out.sql"),
    ),
];

/// Advisory lock id serialising migrations (matches the Go service).
const MIGRATION_LOCK_ID: i64 = 0x5ec3a11;

const ATTACHMENT_COLS: &str = "id::text, message_id::text, filename, content_type, size, \
     sha256::text, storage_key, token_hash::text, status, threat_name, verdict_detail, attempts, \
     created_at, updated_at, queued_at, analyzed_at, expires_at, download_count, last_downloaded_at, \
     picked_at, picked_count, timed_out";

const HOLD_COLS: &str = "id::text, token_hash::text, mail_from, rcpt_to, subject, storage_key, \
     size, NULLIF(findings, 'null'::jsonb), status, created_at, expires_at, decided_at, \
     decided_by, reason";

const DLP_EVENT_COLS: &str = "id::text, mail_from, rcpt_to, subject, action, severity, \
     NULLIF(findings, 'null'::jsonb), COALESCE(hold_id::text, ''), at";

const ADMIN_ACTION_COLS: &str = "id, at, actor, action, target, detail, source, result";

/// Connection pool settings.
#[derive(Clone, Debug, Default)]
pub struct PoolOptions {
    /// Most connections (0 = the pool default).
    pub max_conns: usize,
    /// Connections kept open even when idle (warm).
    pub min_conns: usize,
    /// Connections older than this are closed rather than reused.
    pub max_lifetime: Option<Duration>,
}

/// Bounds every statement on the server unless the DSN has its own options.
const STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Added to the server's limit to get the client's: past it the connection is
/// dead, or the server is.
const CLIENT_GRACE: Duration = Duration::from_secs(5);
/// How long data may stay unacknowledged before the connection is closed.
const TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);
/// A connection idle for longer than this is pinged before it is used...
const PING_IDLE: Duration = Duration::from_secs(1);
/// ...and replaced when it does not answer in time.
const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// The `statement_timeout` set in a DSN's options; `None` also for one the
/// server refuses.
fn dsn_statement_timeout(options: &str) -> Option<Duration> {
    pg_duration(&pg_option_of(options, "statement_timeout")?)
}

/// The value `options` (as for psql: "-c name=value" or "--name=value", a
/// backslash before a space inside a value) give a setting. The last counts.
fn pg_option_of(options: &str, name: &str) -> Option<String> {
    let mut args = vec![String::new()];
    let mut chars = options.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => args.last_mut()?.extend(chars.next()),
            c if c.is_whitespace() => args.push(String::new()),
            c => args.last_mut()?.push(c),
        }
    }
    args.iter().rev().find_map(|a| {
        let a = a.strip_prefix("--").unwrap_or(a);
        let (k, v) = a.strip_prefix("-c").unwrap_or(a).split_once('=')?;
        (k.replace('-', "_") == name).then(|| v.to_string())
    })
}

/// Reads a PostgreSQL time setting whose base unit is ms: a number, perhaps
/// with a fraction, and a unit.
fn pg_duration(v: &str) -> Option<Duration> {
    let v = v.trim();
    let n = v
        .bytes()
        .take_while(|c| c.is_ascii_digit() || *c == b'.')
        .count();
    let unit = match v[n..].trim_start() {
        "us" => 0.001,
        "" | "ms" => 1.0,
        "s" => 1000.0,
        "min" => 60_000.0,
        "h" => 3_600_000.0,
        "d" => 86_400_000.0,
        _ => return None,
    };
    let ms = (v[..n].parse::<f64>().ok()? * unit).round_ties_even();
    (ms <= f64::from(i32::MAX)).then(|| Duration::from_millis(ms as u64))
}

/// How often idle connections are checked against the lifetime and the
/// warm minimum restored.
const POOL_MAINTENANCE_EVERY: Duration = Duration::from_secs(30);

/// Opens connections until the pool holds at least `min` (best effort).
async fn warm(pool: &Pool, min: usize) {
    let have = pool.status().size;
    if have >= min {
        return;
    }
    // Holding `min` connections at once forces the pool to open the missing
    // ones (gets reuse idle connections first).
    let mut held = Vec::with_capacity(min);
    for _ in 0..min {
        match pool.get().await {
            Ok(c) => held.push(c),
            Err(e) => {
                tracing::warn!(err = %e, "postgres: warming the pool");
                break;
            }
        }
    }
    // Dropping returns them to the pool as idle connections.
}

/// Background pool upkeep until the pool is closed: retires idle
/// connections past `lifetime` and keeps `min` connections open.
async fn maintain(pool: Pool, min: usize, lifetime: Option<Duration>) {
    let every = match lifetime.filter(|d| !d.is_zero()) {
        Some(l) => POOL_MAINTENANCE_EVERY.min(l.max(Duration::from_secs(1))),
        None => POOL_MAINTENANCE_EVERY,
    };
    loop {
        tokio::time::sleep(every).await;
        if pool.is_closed() {
            return;
        }
        if let Some(l) = lifetime.filter(|d| !d.is_zero()) {
            pool.retain(|_, m| m.age() < l);
        }
        warm(&pool, min).await;
    }
}

/// PostgreSQL-backed store over a `deadpool_postgres` connection pool.
pub struct Postgres {
    pool: Pool,
    /// Longest wait for one operation (a statement, or a transaction).
    op_timeout: Duration,
}

impl Postgres {
    /// Builds a pool of at most `max_conns` connections (0 keeps the pool
    /// default), checks connectivity and applies pending migrations.
    pub async fn connect(dsn: &str, max_conns: usize) -> std::result::Result<Self, String> {
        Self::connect_with(
            dsn,
            PoolOptions {
                max_conns,
                ..Default::default()
            },
        )
        .await
    }

    /// Reports what is wrong with a DSN, without connecting.
    pub fn check_dsn(dsn: &str) -> std::result::Result<(), String> {
        let r = dsn::parse(dsn).map(|_| ());
        r.map_err(|e| format!("postgres: parse dsn: {e}"))
    }

    /// Like [`Self::connect`] with the full pool settings
    /// (`database.max_conns`, `min_conns`, `conn_max_lifetime`).
    pub async fn connect_with(dsn: &str, opts: PoolOptions) -> std::result::Result<Self, String> {
        let parsed = dsn::parse(dsn).map_err(|e| format!("postgres: parse dsn: {e}"))?;
        let mut cfg = parsed.config;
        let mut opts = opts;
        if opts.max_conns == 0 {
            opts.max_conns = parsed.pool_max_conns.unwrap_or(0);
        }
        if opts.min_conns == 0 {
            opts.min_conns = parsed.pool_min_conns.unwrap_or(0);
        }
        // A hung database must fail calls, not stall mail processing: bound
        // connecting and every statement unless the DSN says otherwise.
        if cfg.get_connect_timeout().is_none() {
            cfg.connect_timeout(Duration::from_secs(10));
        }
        let given = cfg.get_options().unwrap_or("").to_string();
        if pg_option_of(&given, "statement_timeout").is_none() {
            let ms = STATEMENT_TIMEOUT.as_millis();
            cfg.options(format!("{given} -c statement_timeout={ms}").trim_start());
        }
        let limit = match cfg.get_options().and_then(dsn_statement_timeout) {
            // 0 lifts the server's limit; a dead connection still needs one.
            Some(t) if !t.is_zero() => t,
            _ => STATEMENT_TIMEOUT,
        };
        // A connection can die without either side being told.
        if cfg.get_tcp_user_timeout().is_none() {
            cfg.tcp_user_timeout(TCP_USER_TIMEOUT);
        }
        if cfg.get_keepalives_interval().is_none() && cfg.get_keepalives_retries().is_none() {
            cfg.keepalives_idle(Duration::from_secs(30))
                .keepalives_interval(Duration::from_secs(10))
                .keepalives_retries(3);
        }
        let mgr = Manager::from_connect(
            cfg,
            dsn::Opener {
                tls: parsed.tls,
                plain_fallback: parsed.plain_fallback,
            },
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let mut builder = Pool::builder(mgr)
            .runtime(deadpool_postgres::Runtime::Tokio1)
            .wait_timeout(Some(Duration::from_secs(15)))
            .create_timeout(Some(Duration::from_secs(15)));
        if opts.max_conns > 0 {
            builder = builder.max_size(opts.max_conns);
        }
        builder = builder.pre_recycle(deadpool_postgres::Hook::async_fn(|c, m| {
            Box::pin(async move {
                if m.last_used() < PING_IDLE {
                    return Ok(());
                }
                match tokio::time::timeout(PING_TIMEOUT, c.simple_query("")).await {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err(deadpool_postgres::HookError::Backend(e)),
                    Err(_) => Err(deadpool_postgres::HookError::message(
                        "connection does not answer",
                    )),
                }
            })
        }));
        if let Some(life) = opts.max_lifetime.filter(|d| !d.is_zero()) {
            // Connections past their lifetime are closed instead of reused
            // (avoids stale server-side state / connections pinned to a
            // failed-over primary).
            builder = builder.pre_recycle(deadpool_postgres::Hook::sync_fn(move |_, m| {
                if m.age() >= life {
                    Err(deadpool_postgres::HookError::message(
                        "connection past max lifetime",
                    ))
                } else {
                    Ok(())
                }
            }));
        }
        let pool = builder
            .build()
            .map_err(|e| format!("postgres: build pool: {e}"))?;
        let p = Postgres {
            pool,
            op_timeout: limit + CLIENT_GRACE,
        };
        p.ping().await.map_err(|e| format!("postgres: ping: {e}"))?;
        p.migrate()
            .await
            .map_err(|e| format!("postgres: migrate: {e}"))?;
        let min = match opts.max_conns {
            0 => opts.min_conns,
            m => opts.min_conns.min(m),
        };
        if min > 0 || opts.max_lifetime.is_some_and(|d| !d.is_zero()) {
            warm(&p.pool, min).await;
            tokio::spawn(maintain(p.pool.clone(), min, opts.max_lifetime));
        }
        Ok(p)
    }

    /// Open connections (idle and in use) in the pool.
    pub fn pool_size(&self) -> usize {
        self.pool.status().size
    }

    /// Applies embedded migrations in lexical order under an advisory lock.
    async fn migrate(&self) -> Result<()> {
        let mut client = self.pool.get().await.map_err(other)?;
        // Waiting for another replica's migration and building indexes on
        // large tables can legitimately exceed the per-statement timeout.
        client
            .batch_execute("SET statement_timeout = 0")
            .await
            .map_err(other)?;
        let res = async {
            client
                .execute("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK_ID])
                .await
                .map_err(other)?;
            let res = apply_migrations(&mut client).await;
            let unlock = client
                .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK_ID])
                .await
                .map_err(other);
            res.and(unlock.map(|_| ()))
        }
        .await;
        // The pooled connection is reused: restore the session default.
        let reset = client
            .batch_execute("RESET statement_timeout")
            .await
            .map_err(other);
        res.and(reset)
    }

    /// The result of an operation on `client`, run for at most `op_timeout`.
    /// Past it the connection is closed instead of going back to the pool, and
    /// the error is [`StoreError::Unknown`]: what was sent may be applied.
    fn finish<T>(
        &self,
        client: Client,
        r: std::result::Result<Result<T>, tokio::time::error::Elapsed>,
    ) -> Result<T> {
        r.unwrap_or_else(|_| {
            drop(Client::take(client));
            let e = format!("no answer within {:?}", self.op_timeout);
            tracing::warn!(err = %e, "postgres: connection closed");
            Err(StoreError::Unknown(e))
        })
    }

    async fn create_message_tx(&self, m: &Message, atts: &[Attachment]) -> Result<()> {
        let mut client = self.pool.get().await.map_err(other)?;
        let r = timeout(self.op_timeout, create_message(&mut client, m, atts)).await;
        self.finish(client, r)
    }

    async fn create_hold_tx(&self, h: &Hold, key: &str) -> Result<Option<Hold>> {
        let mut client = self.pool.get().await.map_err(other)?;
        let r = timeout(self.op_timeout, create_hold_once(&mut client, h, key)).await;
        self.finish(client, r)
    }

    async fn query(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<Vec<Row>> {
        let client = self.pool.get().await.map_err(other)?;
        let r = timeout(self.op_timeout, client.query(sql, params)).await;
        self.finish(client, r.map(|r| r.map_err(other)))
            .map_err(read_err)
    }

    async fn query_opt(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<Option<Row>> {
        let client = self.pool.get().await.map_err(other)?;
        let r = timeout(self.op_timeout, client.query_opt(sql, params)).await;
        self.finish(client, r.map(|r| r.map_err(other)))
            .map_err(read_err)
    }

    async fn execute(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<u64> {
        let client = self.pool.get().await.map_err(other)?;
        let r = timeout(self.op_timeout, client.execute(sql, params)).await;
        self.finish(client, r.map(|r| r.map_err(write_err)))
    }

    /// [`Self::execute`] for an UPDATE that can only apply once and records
    /// `at`. When the outcome is unknown it is sent again; if that changes
    /// nothing, `mine` (a query for the row as this UPDATE leaves it) tells
    /// whether the first one had been applied.
    async fn execute_once(
        &self,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
        mine: &str,
        mine_params: &[&(dyn ToSql + Sync)],
    ) -> Result<u64> {
        let first = self.execute(sql, params).await;
        let Err(StoreError::Unknown(e)) = first else {
            return first;
        };
        let unknown = |_| StoreError::Unknown(e.clone());
        match self.execute(sql, params).await.map_err(unknown)? {
            0 => {
                let row = self.query_opt(mine, mine_params).await.map_err(unknown)?;
                Ok(u64::from(row.is_some()))
            }
            n => Ok(n),
        }
    }

    /// Reports whether a row with this UUID id exists in `table`.
    async fn exists(&self, table: &str, id: &str) -> Result<bool> {
        let sql = format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE id = $1::text::uuid)");
        let row = self
            .query_opt(&sql, &[&id])
            .await?
            .ok_or_else(|| StoreError::Other("exists: no row".into()))?;
        Ok(row.get(0))
    }

    async fn one_attachment(
        &self,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Attachment> {
        match self.query_opt(sql, params).await? {
            Some(r) => scan_attachment(&r),
            None => Err(StoreError::NotFound),
        }
    }

    async fn attachments(
        &self,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Attachment>> {
        self.query(sql, params)
            .await?
            .iter()
            .map(scan_attachment)
            .collect()
    }

    async fn one_hold(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<Hold> {
        match self.query_opt(sql, params).await? {
            Some(r) => scan_hold(&r),
            None => Err(StoreError::NotFound),
        }
    }

    async fn holds(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<Vec<Hold>> {
        self.query(sql, params)
            .await?
            .iter()
            .map(scan_hold)
            .collect()
    }
}

async fn apply_migrations(client: &mut deadpool_postgres::Client) -> Result<()> {
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
        )
        .await
        .map_err(other)?;
    let mut migrations: Vec<&(&str, &str)> = MIGRATIONS.iter().collect();
    migrations.sort_by_key(|(name, _)| *name);
    for (name, sql) in migrations {
        let row = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name = $1)",
                &[name],
            )
            .await
            .map_err(other)?;
        if row.get::<_, bool>(0) {
            continue;
        }
        let tx = client.transaction().await.map_err(other)?;
        tx.batch_execute(sql)
            .await
            .map_err(|e| StoreError::Other(format!("migration {name}: {}", chain(&e))))?;
        tx.execute("INSERT INTO schema_migrations(name) VALUES ($1)", &[name])
            .await
            .map_err(other)?;
        tx.commit().await.map_err(other)?;
    }
    Ok(())
}

/// Maps a unique-key violation on insert to `Conflict` (duplicate id).
fn insert_err(e: tokio_postgres::Error) -> StoreError {
    if e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
        StoreError::Conflict
    } else {
        other(e)
    }
}

/// The error of a statement that writes (or of a COMMIT): unless the server
/// itself refused it, it may have been applied.
fn write_err(e: tokio_postgres::Error) -> StoreError {
    let io = std::error::Error::source(&e).is_some_and(|s| s.is::<std::io::Error>());
    // Class 57P: the server ended the session, perhaps after applying it.
    if e.is_closed() || io || e.code().is_some_and(|c| c.code().starts_with("57P")) {
        StoreError::Unknown(chain(&e))
    } else {
        other(e)
    }
}

/// Reads change nothing: their outcome does not matter.
fn read_err(e: StoreError) -> StoreError {
    match e {
        StoreError::Unknown(e) => StoreError::Other(e),
        e => e,
    }
}

/// (The message of the server is only in the causes.)
fn other(e: impl std::error::Error) -> StoreError {
    StoreError::Other(chain(&e))
}

fn valid_uuid(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok()
}

fn limit_param(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

fn parse_status(s: &str) -> Result<Status> {
    Ok(match s {
        "PENDING" => Status::Pending,
        "CLEAN" => Status::Clean,
        "MALICIOUS" => Status::Malicious,
        "ERROR" => Status::Error,
        "EXPIRED" => Status::Expired,
        _ => {
            return Err(StoreError::Other(format!(
                "unknown attachment status {s:?}"
            )))
        }
    })
}

fn parse_hold_status(s: &str) -> Result<HoldStatus> {
    Ok(match s {
        "HELD" => HoldStatus::Held,
        "RELEASED" => HoldStatus::Released,
        "REJECTED" => HoldStatus::Rejected,
        "EXPIRED" => HoldStatus::Expired,
        _ => return Err(StoreError::Other(format!("unknown hold status {s:?}"))),
    })
}

fn scan_attachment(r: &Row) -> Result<Attachment> {
    let status: String = r.try_get(8).map_err(other)?;
    Ok(Attachment {
        id: r.try_get(0).map_err(other)?,
        message_id: r.try_get(1).map_err(other)?,
        filename: r.try_get(2).map_err(other)?,
        content_type: r.try_get(3).map_err(other)?,
        size: r.try_get(4).map_err(other)?,
        sha256: r.try_get(5).map_err(other)?,
        storage_key: r.try_get(6).map_err(other)?,
        token_hash: r.try_get(7).map_err(other)?,
        status: parse_status(&status)?,
        threat_name: r.try_get(9).map_err(other)?,
        verdict_detail: timed_out(verdict_detail(r)?, r.try_get(21).map_err(other)?),
        attempts: r.try_get(11).map_err(other)?,
        created_at: r.try_get(12).map_err(other)?,
        updated_at: r.try_get(13).map_err(other)?,
        queued_at: r.try_get(14).map_err(other)?,
        picked_at: r.try_get(19).map_err(other)?,
        picked_count: r.try_get(20).map_err(other)?,
        analyzed_at: r.try_get(15).map_err(other)?,
        expires_at: r.try_get(16).map_err(other)?,
        download_count: r.try_get(17).map_err(other)?,
        last_downloaded_at: r.try_get(18).map_err(other)?,
    })
}

/// The detail, with [`super::TIMED_OUT`] when the row is marked so: the Go
/// version marks only the column.
fn timed_out(detail: Option<Json>, timed_out: bool) -> Option<Json> {
    if !timed_out {
        return detail;
    }
    let mut d = detail.unwrap_or_else(|| Json::Object(Default::default()));
    if let Json::Object(m) = &mut d {
        m.insert(super::TIMED_OUT.into(), true.into());
    }
    Some(d)
}

/// An attachment row that cannot be decoded, reduced to what expiry uses
/// (`id`, `storage_key`); every other field is a neutral placeholder.
fn expiry_stub(id: String, storage_key: String, now: DateTime<Utc>) -> Attachment {
    Attachment {
        id,
        message_id: String::new(),
        filename: String::new(),
        content_type: String::new(),
        size: 0,
        sha256: String::new(),
        storage_key,
        token_hash: String::new(),
        status: Status::Expired,
        threat_name: String::new(),
        verdict_detail: None,
        attempts: 0,
        created_at: now,
        updated_at: now,
        queued_at: now,
        picked_at: None,
        picked_count: 0,
        analyzed_at: None,
        expires_at: now,
        download_count: 0,
        last_downloaded_at: None,
    }
}

/// The verdict detail of an attachment row. The detail is informational
/// (the status is authoritative), so a stored document that no longer
/// decodes (e.g. nested past serde_json's recursion limit by older verdict
/// reuse) reads as `None` instead of making the whole row unreadable.
fn verdict_detail(r: &Row) -> Result<Option<Json>> {
    match r.try_get::<_, Option<Json>>(10) {
        Ok(d) => Ok(d),
        Err(e) => {
            let id: String = r.try_get(0).unwrap_or_default();
            tracing::warn!(attachment = %id, err = %e, "store: unreadable verdict_detail ignored");
            Ok(None)
        }
    }
}

fn scan_hold(r: &Row) -> Result<Hold> {
    let status: String = r.try_get(8).map_err(other)?;
    Ok(Hold {
        id: r.try_get(0).map_err(other)?,
        token_hash: r.try_get(1).map_err(other)?,
        mail_from: r.try_get(2).map_err(other)?,
        rcpt_to: r.try_get(3).map_err(other)?,
        subject: r.try_get(4).map_err(other)?,
        storage_key: r.try_get(5).map_err(other)?,
        size: r.try_get(6).map_err(other)?,
        findings: r.try_get(7).map_err(other)?,
        status: parse_hold_status(&status)?,
        created_at: r.try_get(9).map_err(other)?,
        expires_at: r.try_get(10).map_err(other)?,
        decided_at: r.try_get(11).map_err(other)?,
        decided_by: r.try_get(12).map_err(other)?,
        reason: r.try_get(13).map_err(other)?,
    })
}

fn scan_dlp_event(r: &Row) -> Result<DlpEvent> {
    Ok(DlpEvent {
        id: r.try_get(0).map_err(other)?,
        mail_from: r.try_get(1).map_err(other)?,
        rcpt_to: r.try_get(2).map_err(other)?,
        subject: r.try_get(3).map_err(other)?,
        action: r.try_get(4).map_err(other)?,
        severity: r.try_get(5).map_err(other)?,
        findings: r.try_get(6).map_err(other)?,
        hold_id: r.try_get(7).map_err(other)?,
        at: r.try_get(8).map_err(other)?,
    })
}

fn scan_admin_action(r: &Row) -> Result<AdminAction> {
    Ok(AdminAction {
        id: r.try_get(0).map_err(other)?,
        at: r.try_get(1).map_err(other)?,
        actor: r.try_get(2).map_err(other)?,
        action: r.try_get(3).map_err(other)?,
        target: r.try_get(4).map_err(other)?,
        detail: r.try_get(5).map_err(other)?,
        source: r.try_get(6).map_err(other)?,
        result: r.try_get(7).map_err(other)?,
    })
}

/// Dynamic SQL parameter list with `$n` placeholder allocation.
#[derive(Default)]
struct Args {
    vals: Vec<Box<dyn ToSql + Sync + Send>>,
}

impl Args {
    fn push(&mut self, v: impl ToSql + Sync + Send + 'static) -> String {
        self.vals.push(Box::new(v));
        format!("${}", self.vals.len())
    }

    fn refs(&self) -> Vec<&(dyn ToSql + Sync)> {
        self.vals
            .iter()
            .map(|b| b.as_ref() as &(dyn ToSql + Sync))
            .collect()
    }

    /// Adds the keyset condition "strictly after the cursor" for (time DESC,
    /// id DESC) ordering. Ids are compared as text, which for canonical UUIDs
    /// matches UUID ordering and never fails on a malformed cursor id.
    fn keyset(&mut self, page: &Page, time_col: &str) -> Option<String> {
        let before = page.before?;
        let bt = self.push(before);
        let bid = self.push(page.before_id.clone());
        Some(format!(
            "({time_col} < {bt} OR ({time_col} = {bt} AND id::text < {bid}::text))"
        ))
    }
}

fn where_clause(conds: &[String]) -> String {
    if conds.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", conds.join(" AND "))
    }
}

// PostgreSQL rejects a text value with a NUL and a jsonb value with a \u0000
// escape. Mail metadata (Subject, Message-ID, file names, upstream replies,
// User-Agent, ...) is attacker- or client-supplied and can hold one ("Subject:
// =?utf-8?B?YQBi?="), so every free-text column goes through pg_text and every
// jsonb one through pg_json; otherwise the row (and with it the mail) fails
// for good. Keys that rows are looked up by (ids, token hashes, SHA-256,
// storage and idempotency keys) are generated by the gateway and stored as
// they are.

/// `s` without NULs.
fn pg_text(s: &str) -> std::borrow::Cow<'_, str> {
    if s.contains('\0') {
        s.replace('\0', "").into()
    } else {
        s.into()
    }
}

fn pg_texts(v: &[String]) -> Vec<std::borrow::Cow<'_, str>> {
    v.iter().map(|s| pg_text(s)).collect()
}

/// `v` without NULs in its strings and keys.
fn pg_json(v: &Option<Json>) -> Option<Json> {
    fn clean(v: &Json) -> Json {
        match v {
            Json::String(s) => Json::String(pg_text(s).into_owned()),
            Json::Array(a) => Json::Array(a.iter().map(clean).collect()),
            Json::Object(m) => Json::Object(
                m.iter()
                    .map(|(k, v)| (pg_text(k).into_owned(), clean(v)))
                    .collect(),
            ),
            v => v.clone(),
        }
    }
    v.as_ref().map(clean)
}

async fn create_message(client: &mut Client, m: &Message, atts: &[Attachment]) -> Result<()> {
    let tx = client.transaction().await.map_err(other)?;
    let count = i32::try_from(m.attachment_count)
        .map_err(|_| StoreError::Other("attachment_count out of range".into()))?;
    tx.execute(
        "INSERT INTO mail_messages
            (id, message_id, mail_from, rcpt_to, subject, remote_addr, received_at, attachment_count)
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6, COALESCE($7, now()), $8)",
        &[
            &m.id,
            &pg_text(&m.message_id),
            &pg_text(&m.mail_from),
            &pg_texts(&m.rcpt_to),
            &pg_text(&m.subject),
            &pg_text(&m.remote_addr),
            &m.received_at,
            &count,
        ],
    )
    .await
    .map_err(insert_err)?;
    for a in atts {
        tx.execute(
            "INSERT INTO attachments
                (id, message_id, filename, content_type, size, sha256, storage_key, token_hash,
                 status, threat_name, verdict_detail, attempts, created_at, updated_at, queued_at,
                 analyzed_at, expires_at, download_count, last_downloaded_at)
             VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                     $13, $14, $15, $16, $17, $18, $19)",
            &[
                &a.id,
                &a.message_id,
                &pg_text(&a.filename),
                &pg_text(&a.content_type),
                &a.size,
                &a.sha256,
                &a.storage_key,
                &a.token_hash,
                &a.status.as_str(),
                &pg_text(&a.threat_name),
                &pg_json(&a.verdict_detail),
                &a.attempts,
                &a.created_at,
                &a.updated_at,
                &a.queued_at,
                &a.analyzed_at,
                &a.expires_at,
                &a.download_count,
                &a.last_downloaded_at,
            ],
        )
        .await
        .map_err(insert_err)?;
    }
    tx.commit().await.map_err(write_err)
}

async fn record_download(client: &mut Client, ev: DownloadEvent) -> Result<()> {
    let tx = client.transaction().await.map_err(other)?;
    let n = tx
        .execute(
            "UPDATE attachments SET download_count = download_count + 1, last_downloaded_at = $2
             WHERE id = $1::text::uuid",
            &[&ev.attachment_id, &ev.at],
        )
        .await
        .map_err(other)?;
    if n == 0 {
        return Err(StoreError::NotFound);
    }
    tx.execute(
        "INSERT INTO download_events (attachment_id, username, remote_ip, user_agent, at)
         VALUES ($1::text::uuid, $2, $3, $4, $5)",
        &[
            &ev.attachment_id,
            &pg_text(&ev.user),
            &pg_text(&ev.remote_ip),
            &pg_text(&ev.user_agent),
            &ev.at,
        ],
    )
    .await
    .map_err(other)?;
    tx.commit().await.map_err(write_err)
}

async fn create_hold_once(client: &mut Client, h: &Hold, key: &str) -> Result<Option<Hold>> {
    let tx = client.transaction().await.map_err(other)?;
    // Serialises concurrent inserts of the same key (a retry racing the
    // original delivery) without a unique constraint, which expired
    // holds with the same key would otherwise violate.
    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 7312))",
        &[&key],
    )
    .await
    .map_err(other)?;
    let sql = format!(
        "SELECT {HOLD_COLS} FROM dlp_holds WHERE idempotency_key = $1 AND expires_at > $2
         ORDER BY expires_at DESC LIMIT 1"
    );
    if let Some(r) = tx
        .query_opt(&sql, &[&key, &h.created_at])
        .await
        .map_err(other)?
    {
        let existing = scan_hold(&r)?;
        tx.commit().await.map_err(write_err)?;
        return Ok(Some(existing));
    }
    tx.execute(
        "INSERT INTO dlp_holds
            (id, token_hash, mail_from, rcpt_to, subject, storage_key, size, findings, status,
             created_at, expires_at, decided_at, decided_by, reason, idempotency_key)
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, COALESCE($8, 'null'::jsonb), $9,
                 $10, $11, $12, $13, $14, $15)",
        &[
            &h.id,
            &h.token_hash,
            &pg_text(&h.mail_from),
            &pg_texts(&h.rcpt_to),
            &pg_text(&h.subject),
            &h.storage_key,
            &h.size,
            &pg_json(&h.findings),
            &h.status.as_str(),
            &h.created_at,
            &h.expires_at,
            &h.decided_at,
            &pg_text(&h.decided_by),
            &pg_text(&h.reason),
            &key,
        ],
    )
    .await
    .map_err(insert_err)?;
    tx.commit().await.map_err(write_err)?;
    Ok(None)
}

/// See [`Store::announce_hold`]. Repeating it with the same event is fine.
async fn announce_hold(client: &mut Client, id: &str, th: &str, ev: &DlpEvent) -> Result<bool> {
    let tx = client.transaction().await.map_err(other)?;
    // The row lock serialises callers; the next statement sees their events.
    let sql = "SELECT status, created_at FROM dlp_holds WHERE id = $1::text::uuid FOR UPDATE";
    let row = tx.query_opt(sql, &[&id]).await.map_err(other)?;
    let row = row.ok_or(StoreError::NotFound)?;
    let status: String = row.try_get(0).map_err(other)?;
    let created: DateTime<Utc> = row.try_get(1).map_err(other)?;
    if let Some(r) = tx
        .query_opt(HOLD_EVENT, &[&id, &created])
        .await
        .map_err(other)?
    {
        return Ok(r.try_get::<_, String>(0).map_err(other)? == ev.id);
    }
    if status != HoldStatus::Held.as_str() {
        return Ok(false);
    }
    tx.execute(
        "UPDATE dlp_holds SET token_hash = $2 WHERE id = $1::text::uuid",
        &[&id, &th],
    )
    .await
    .map_err(other)?;
    tx.execute(
        "INSERT INTO dlp_events
            (id, mail_from, rcpt_to, subject, action, severity, findings, hold_id, at)
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6, COALESCE($7, 'null'::jsonb),
                 $8::text::uuid, $9)",
        &[
            &ev.id,
            &pg_text(&ev.mail_from),
            &pg_texts(&ev.rcpt_to),
            &pg_text(&ev.subject),
            &ev.action,
            &ev.severity,
            &pg_json(&ev.findings),
            &id,
            &ev.at,
        ],
    )
    .await
    .map_err(other)?;
    tx.commit().await.map_err(write_err)?;
    Ok(true)
}

/// The event of hold $1, created at $2: found by the index on `at` (one an
/// hour older is another clock's).
const HOLD_EVENT: &str = "SELECT id::text FROM dlp_events
     WHERE hold_id = $1::text::uuid AND at > $2::timestamptz - interval '1 hour' LIMIT 1";

#[async_trait]
impl Store for Postgres {
    async fn ping(&self) -> Result<()> {
        let client = self.pool.get().await.map_err(other)?;
        let r = timeout(self.op_timeout, client.simple_query("SELECT 1")).await;
        self.finish(client, r.map(|r| r.map(|_| ()).map_err(other)))
            .map_err(read_err)
    }

    async fn create_message(&self, m: &Message, atts: &[Attachment]) -> Result<()> {
        match self.create_message_tx(m, atts).await {
            // The ids are new: a conflict now is with the first attempt.
            Err(StoreError::Unknown(e)) => match self.create_message_tx(m, atts).await {
                Ok(()) | Err(StoreError::Conflict) => Ok(()),
                Err(_) => Err(StoreError::Unknown(e)),
            },
            r => r,
        }
    }

    async fn get_message(&self, id: &str) -> Result<Message> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let row = self
            .query_opt(
                "SELECT id::text, message_id, mail_from, rcpt_to, subject, remote_addr,
                        received_at, attachment_count::bigint
                 FROM mail_messages WHERE id = $1::text::uuid",
                &[&id],
            )
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(Message {
            id: row.try_get(0).map_err(other)?,
            message_id: row.try_get(1).map_err(other)?,
            mail_from: row.try_get(2).map_err(other)?,
            rcpt_to: row.try_get(3).map_err(other)?,
            subject: row.try_get(4).map_err(other)?,
            remote_addr: row.try_get(5).map_err(other)?,
            received_at: row.try_get(6).map_err(other)?,
            attachment_count: row.try_get(7).map_err(other)?,
        })
    }

    async fn get_attachment(&self, id: &str) -> Result<Attachment> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let sql = format!("SELECT {ATTACHMENT_COLS} FROM attachments WHERE id = $1::text::uuid");
        self.one_attachment(&sql, &[&id]).await
    }

    async fn get_attachment_by_token_hash(&self, h: &str) -> Result<Attachment> {
        let sql = format!("SELECT {ATTACHMENT_COLS} FROM attachments WHERE token_hash = $1");
        self.one_attachment(&sql, &[&h]).await
    }

    async fn set_verdict(
        &self,
        id: &str,
        status: Status,
        threat: &str,
        detail: Option<Json>,
        at: DateTime<Utc>,
    ) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let gave_up = status == Status::Error
            && detail
                .as_ref()
                .and_then(|d| d.get(super::TIMED_OUT))
                .and_then(|v| v.as_bool())
                == Some(true);
        let n = self
            .execute_once(
                // PENDING, or a CLEAN/MALICIOUS verdict arriving late for an
                // attachment the janitor gave up on (timeout ERROR).
                "UPDATE attachments
                 SET status = $2, threat_name = $3, verdict_detail = $4,
                     analyzed_at = $5, updated_at = $5, timed_out = $6
                 WHERE id = $1::text::uuid
                   AND (status = 'PENDING'
                        OR ($2 IN ('CLEAN', 'MALICIOUS') AND status = 'ERROR'
                            AND (timed_out OR COALESCE(jsonb_typeof(verdict_detail) = 'object'
                                         AND verdict_detail->>'timed_out' = 'true', false))))",
                &[
                    &id,
                    &status.as_str(),
                    &pg_text(threat),
                    &pg_json(&detail),
                    &at,
                    &gave_up,
                ],
                "SELECT 1 FROM attachments
                 WHERE id = $1::text::uuid AND status = $2 AND analyzed_at = $3",
                &[&id, &status.as_str(), &at],
            )
            .await?;
        if n == 0 {
            if !self.exists("attachments", id).await? {
                return Err(StoreError::NotFound);
            }
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn find_reusable_verdict(
        &self,
        sha256: &str,
        since: DateTime<Utc>,
    ) -> Result<Attachment> {
        let sql = format!(
            "SELECT {ATTACHMENT_COLS} FROM attachments
             WHERE sha256 = $1 AND analyzed_at >= $2 AND status IN ('CLEAN', 'MALICIOUS')
               AND NOT COALESCE(jsonb_typeof(verdict_detail) = 'object'
                                AND verdict_detail ? 'reused_from', false)
               AND threat_name <> $3
               AND NOT COALESCE(jsonb_typeof(verdict_detail) = 'object'
                                AND verdict_detail ->> 'reason' = $4, false)
             ORDER BY analyzed_at DESC LIMIT 1"
        );
        let (threat, reason) = (
            crate::store::BLOCKED_EXTENSION_THREAT,
            crate::store::BLOCKED_EXTENSION_REASON,
        );
        self.one_attachment(&sql, &[&sha256, &since, &threat, &reason])
            .await
    }

    async fn mark_not_queued(&self, id: &str, queued_at: DateTime<Utc>) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let n = self
            .execute(
                "UPDATE attachments SET attempts = 0
                 WHERE id = $1::text::uuid AND status = 'PENDING' AND queued_at = $2",
                &[&id, &queued_at],
            )
            .await?;
        if n == 0 {
            if !self.exists("attachments", id).await? {
                return Err(StoreError::NotFound);
            }
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn mark_requeued(
        &self,
        id: &str,
        queued_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        // As in the Go store, only a still-pending attachment is requeued; a
        // verdict that landed meanwhile is left untouched.
        let n = self
            .execute(
                "UPDATE attachments SET attempts = attempts + 1, queued_at = $2, updated_at = $2
                 WHERE id = $1::text::uuid AND status = 'PENDING' AND queued_at = $3",
                &[&id, &at, &queued_at],
            )
            .await?;
        if n == 0 {
            if !self.exists("attachments", id).await? {
                return Err(StoreError::NotFound);
            }
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn reanalyze(&self, id: &str, at: DateTime<Utc>) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let n = self
            .execute(
                "UPDATE attachments SET status = 'PENDING', threat_name = '',
                 verdict_detail = NULL, analyzed_at = NULL, attempts = 1, queued_at = $2,
                 picked_at = NULL, picked_count = 0, timed_out = false, updated_at = $2
                 WHERE id = $1::text::uuid AND status = 'ERROR'",
                &[&id, &at],
            )
            .await?;
        if n == 0 {
            if !self.exists("attachments", id).await? {
                return Err(StoreError::NotFound);
            }
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn mark_picked(&self, id: &str, at: DateTime<Utc>) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let n = self
            .execute(
                "UPDATE attachments SET picked_at = $2, picked_count = picked_count + 1
                 WHERE id = $1::text::uuid AND status = 'PENDING'",
                &[&id, &at],
            )
            .await?;
        if n == 0 && !self.exists("attachments", id).await? {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn record_download(&self, ev: DownloadEvent) -> Result<()> {
        if !valid_uuid(&ev.attachment_id) {
            return Err(StoreError::NotFound);
        }
        let mut client = self.pool.get().await.map_err(other)?;
        let r = timeout(self.op_timeout, record_download(&mut client, ev)).await;
        self.finish(client, r)
    }

    async fn list_stale_pending(
        &self,
        older_than: DateTime<Utc>,
        max_picks: i32,
        limit: usize,
    ) -> Result<Vec<Attachment>> {
        let sql = format!(
            "SELECT {ATTACHMENT_COLS} FROM attachments
             WHERE status = 'PENDING'
               AND (attempts = 0
                    OR (queued_at < $1 AND (picked_at IS NULL OR picked_at < $1))
                    OR picked_count > $3)
             ORDER BY queued_at LIMIT $2"
        );
        self.attachments(&sql, &[&older_than, &limit_param(limit), &max_picks])
            .await
    }

    async fn list_expired(&self, now: DateTime<Utc>, limit: usize) -> Result<Vec<Attachment>> {
        let sql = format!(
            "SELECT {ATTACHMENT_COLS} FROM attachments
             WHERE status <> 'EXPIRED' AND expires_at < $1 ORDER BY expires_at LIMIT $2"
        );
        // Decoded row by row. A row that fails to decode must still expire
        // (left non-EXPIRED it would stay first in this order forever and,
        // with enough of them, stall expiry of every other attachment): it
        // is returned as a stub carrying only what expiry needs (id and
        // storage key, so its object is deleted), or, when even its storage
        // key cannot be read, marked EXPIRED here directly.
        let rows = self.query(&sql, &[&now, &limit_param(limit)]).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            match scan_attachment(r) {
                Ok(a) => out.push(a),
                Err(e) => {
                    let id: String = r.try_get(0).unwrap_or_default();
                    tracing::warn!(attachment = %id, err = %e, "store: unreadable attachment");
                    match r.try_get::<_, String>(6) {
                        Ok(key) if !key.is_empty() => out.push(expiry_stub(id, key, now)),
                        _ => {
                            if let Err(e) = self.mark_expired(&id, now).await {
                                tracing::error!(attachment = %id, err = %e, "store: expire attachment");
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    async fn mark_expired(&self, id: &str, at: DateTime<Utc>) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let n = self
            .execute(
                "UPDATE attachments SET status = 'EXPIRED', updated_at = $2
                 WHERE id = $1::text::uuid",
                &[&id, &at],
            )
            .await?;
        if n == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn find_hold_by_idempotency_key(&self, key: &str, now: DateTime<Utc>) -> Result<Hold> {
        let sql = format!(
            "SELECT {HOLD_COLS} FROM dlp_holds WHERE idempotency_key = $1 AND expires_at > $2
             ORDER BY expires_at DESC LIMIT 1"
        );
        self.one_hold(&sql, &[&key, &now]).await
    }

    async fn create_hold_once(&self, h: &Hold, key: &str) -> Result<Option<Hold>> {
        let r = match self.create_hold_tx(h, key).await {
            Err(StoreError::Unknown(e)) => self
                .create_hold_tx(h, key)
                .await
                .map_err(|_| StoreError::Unknown(e)),
            r => r,
        };
        // The first attempt had been applied.
        r.map(|o| o.filter(|existing| existing.id != h.id))
    }

    async fn create_hold(&self, h: &Hold) -> Result<()> {
        self.execute(
            "INSERT INTO dlp_holds
                (id, token_hash, mail_from, rcpt_to, subject, storage_key, size, findings, status,
                 created_at, expires_at, decided_at, decided_by, reason)
             VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, COALESCE($8, 'null'::jsonb), $9,
                     $10, $11, $12, $13, $14)",
            &[
                &h.id,
                &h.token_hash,
                &pg_text(&h.mail_from),
                &pg_texts(&h.rcpt_to),
                &pg_text(&h.subject),
                &h.storage_key,
                &h.size,
                &pg_json(&h.findings),
                &h.status.as_str(),
                &h.created_at,
                &h.expires_at,
                &h.decided_at,
                &pg_text(&h.decided_by),
                &pg_text(&h.reason),
            ],
        )
        .await?;
        Ok(())
    }

    async fn hold_announced(&self, id: &str) -> Result<bool> {
        let created = self.get_hold(id).await?.created_at;
        let row = self.query_opt(HOLD_EVENT, &[&id, &created]).await?;
        Ok(row.is_some())
    }

    async fn announce_hold(&self, id: &str, token_hash: &str, ev: &DlpEvent) -> Result<bool> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let mut lost = None;
        loop {
            let mut client = self.pool.get().await.map_err(other)?;
            let r = announce_hold(&mut client, id, token_hash, ev);
            let r = timeout(self.op_timeout, r).await;
            match (self.finish(client, r), lost.take()) {
                // Once more: it may have been applied.
                (Err(StoreError::Unknown(e)), None) => lost = Some(e),
                (Err(_), Some(e)) => return Err(StoreError::Unknown(e)),
                (r, _) => return r,
            }
        }
    }

    async fn get_hold(&self, id: &str) -> Result<Hold> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let sql = format!("SELECT {HOLD_COLS} FROM dlp_holds WHERE id = $1::text::uuid");
        self.one_hold(&sql, &[&id]).await
    }

    async fn get_hold_by_token_hash(&self, th: &str) -> Result<Hold> {
        let sql = format!("SELECT {HOLD_COLS} FROM dlp_holds WHERE token_hash = $1");
        self.one_hold(&sql, &[&th]).await
    }

    async fn list_holds(
        &self,
        status: Option<HoldStatus>,
        limit: usize,
        page: Page,
    ) -> Result<Vec<Hold>> {
        let mut args = Args::default();
        let mut conds = Vec::new();
        if let Some(s) = status {
            conds.push(format!("status = {}", args.push(s.as_str())));
        }
        if let Some(c) = args.keyset(&page, "created_at") {
            conds.push(c);
        }
        let lim = args.push(limit_param(limit));
        let sql = format!(
            "SELECT {HOLD_COLS} FROM dlp_holds{} ORDER BY created_at DESC, id DESC LIMIT {lim}",
            where_clause(&conds)
        );
        self.holds(&sql, &args.refs()).await
    }

    async fn decide_hold(
        &self,
        id: &str,
        status: HoldStatus,
        by: &str,
        reason: &str,
        at: DateTime<Utc>,
    ) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let n = self
            .execute_once(
                "UPDATE dlp_holds SET status = $2, decided_by = $3, reason = $4, decided_at = $5
                 WHERE id = $1::text::uuid AND status = 'HELD'
                   AND ($2 <> 'RELEASED' OR expires_at > $5)",
                &[&id, &status.as_str(), &pg_text(by), &pg_text(reason), &at],
                "SELECT 1 FROM dlp_holds
                 WHERE id = $1::text::uuid AND status = $2 AND decided_by = $3 AND decided_at = $4",
                &[&id, &status.as_str(), &pg_text(by), &at],
            )
            .await?;
        if n == 0 {
            if !self.exists("dlp_holds", id).await? {
                return Err(StoreError::NotFound);
            }
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn recover_stale_releases(
        &self,
        decided_before: DateTime<Utc>,
        unknown_reason: &str,
    ) -> Result<(Vec<String>, Vec<String>)> {
        // The markers are inlined (constants without quotes), so that the
        // planner can use dlp_holds_relaying_idx.
        let ids = |rows: Vec<Row>| rows.iter().map(|r| r.get(0)).collect::<Vec<String>>();
        let sql = format!(
            "UPDATE dlp_holds SET status = 'HELD', decided_by = '', reason = '', decided_at = NULL
             WHERE status = 'RELEASED' AND reason = '{}' AND decided_at < $1 RETURNING id::text",
            super::HOLD_RELAY_PENDING
        );
        let reopened = ids(self.query(&sql, &[&decided_before]).await?);
        let sql = format!(
            "UPDATE dlp_holds SET reason = $2
             WHERE status = 'RELEASED' AND reason = '{}' AND decided_at < $1 RETURNING id::text",
            super::HOLD_RELAYING
        );
        let unknown = pg_text(unknown_reason);
        let flagged = ids(self.query(&sql, &[&decided_before, &unknown]).await?);
        Ok((reopened, flagged))
    }

    async fn reopen_hold(&self, id: &str) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let n = self
            .execute(
                "UPDATE dlp_holds
                 SET status = 'HELD', decided_by = '', reason = '', decided_at = NULL
                 WHERE id = $1::text::uuid AND status = 'RELEASED'",
                &[&id],
            )
            .await?;
        if n == 0 {
            if !self.exists("dlp_holds", id).await? {
                return Err(StoreError::NotFound);
            }
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn set_hold_reason(&self, id: &str, reason: &str) -> Result<()> {
        if !valid_uuid(id) {
            return Err(StoreError::NotFound);
        }
        let n = self
            .execute(
                "UPDATE dlp_holds SET reason = $2 WHERE id = $1::text::uuid AND status <> 'HELD'",
                &[&id, &pg_text(reason)],
            )
            .await?;
        if n == 0 {
            if !self.exists("dlp_holds", id).await? {
                return Err(StoreError::NotFound);
            }
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn list_expired_holds(&self, now: DateTime<Utc>, limit: usize) -> Result<Vec<Hold>> {
        let sql = format!(
            "SELECT {HOLD_COLS} FROM dlp_holds
             WHERE status = 'HELD' AND expires_at < $1 ORDER BY expires_at LIMIT $2"
        );
        self.holds(&sql, &[&now, &limit_param(limit)]).await
    }

    async fn record_dlp_event(&self, ev: &DlpEvent) -> Result<()> {
        self.execute(
            "INSERT INTO dlp_events
                (id, mail_from, rcpt_to, subject, action, severity, findings, hold_id, at)
             VALUES ($1::text::uuid, $2, $3, $4, $5, $6, COALESCE($7, 'null'::jsonb),
                     NULLIF($8::text, '')::uuid, $9)",
            &[
                &ev.id,
                &pg_text(&ev.mail_from),
                &pg_texts(&ev.rcpt_to),
                &pg_text(&ev.subject),
                &ev.action,
                &ev.severity,
                &pg_json(&ev.findings),
                &ev.hold_id,
                &ev.at,
            ],
        )
        .await?;
        Ok(())
    }

    async fn list_dlp_events(
        &self,
        filter: EventFilter,
        limit: usize,
        page: Page,
    ) -> Result<Vec<DlpEvent>> {
        let mut args = Args::default();
        let mut conds = Vec::new();
        if !filter.action.is_empty() {
            conds.push(format!("action = {}", args.push(filter.action)));
        }
        if !filter.severity.is_empty() {
            conds.push(format!("severity = {}", args.push(filter.severity)));
        }
        if let Some(c) = args.keyset(&page, "at") {
            conds.push(c);
        }
        let lim = args.push(limit_param(limit));
        let sql = format!(
            "SELECT {DLP_EVENT_COLS} FROM dlp_events{} ORDER BY at DESC, id DESC LIMIT {lim}",
            where_clause(&conds)
        );
        self.query(&sql, &args.refs())
            .await?
            .iter()
            .map(scan_dlp_event)
            .collect()
    }

    async fn prune_audit_events(&self, cutoff: DateTime<Utc>) -> Result<i64> {
        // Batched so a large backlog makes progress within the statement
        // timeout instead of one huge DELETE that is cancelled every sweep.
        const BATCH: i64 = 10_000;
        let mut total: u64 = 0;
        for table in ["dlp_events", "download_events"] {
            let sql = format!(
                "DELETE FROM {table} WHERE ctid IN \
                 (SELECT ctid FROM {table} WHERE at < $1 LIMIT $2)"
            );
            loop {
                let n = self.execute(&sql, &[&cutoff, &BATCH]).await?;
                total += n;
                if n < BATCH as u64 {
                    break;
                }
            }
        }
        Ok(i64::try_from(total).unwrap_or(i64::MAX))
    }

    async fn record_admin_action(&self, a: AdminAction) -> Result<()> {
        self.execute(
            "INSERT INTO admin_actions (id, at, actor, action, target, detail, source, result)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &a.id,
                &a.at,
                &pg_text(&a.actor),
                &pg_text(&a.action),
                &pg_text(&a.target),
                &pg_text(&a.detail),
                &pg_text(&a.source),
                &pg_text(&a.result),
            ],
        )
        .await?;
        Ok(())
    }

    async fn list_admin_actions(&self, limit: usize, page: Page) -> Result<Vec<AdminAction>> {
        let mut args = Args::default();
        let mut conds = Vec::new();
        if let Some(c) = args.keyset(&page, "at") {
            conds.push(c);
        }
        let lim = args.push(limit_param(limit));
        let sql = format!(
            "SELECT {ADMIN_ACTION_COLS} FROM admin_actions{} ORDER BY at DESC, id DESC LIMIT {lim}",
            where_clause(&conds)
        );
        self.query(&sql, &args.refs())
            .await?
            .iter()
            .map(scan_admin_action)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    //! Integration tests against a real PostgreSQL. Set `SECMAIL_TEST_PG` to a
    //! key/value DSN (e.g. `host=127.0.0.1 user=postgres password=postgres
    //! dbname=secmail_test`); tests are skipped when it is unset. Each test
    //! runs in its own freshly created schema (dropped afterwards), so tests
    //! can run concurrently.

    use super::*;
    use chrono::Duration;
    use serde_json::json;
    use tokio_postgres::NoTls;

    struct TestDb {
        store: Postgres,
        dsn: String,
        schema: String,
    }

    impl TestDb {
        async fn new() -> Option<TestDb> {
            let dsn = std::env::var("SECMAIL_TEST_PG").ok()?;
            let schema = format!("t_{}", uuid::Uuid::new_v4().simple());
            let (client, conn) = tokio_postgres::connect(&dsn, NoTls).await.expect("connect");
            tokio::spawn(conn);
            client
                .batch_execute(&format!("CREATE SCHEMA {schema}"))
                .await
                .expect("create schema");
            let scoped = format!("{dsn} options='-c search_path={schema}'");
            let store = Postgres::connect(&scoped, 4).await.expect("connect store");
            Some(TestDb { store, dsn, schema })
        }

        async fn drop(self) {
            let TestDb { store, dsn, schema } = self;
            store.pool.close();
            let (client, conn) = tokio_postgres::connect(&dsn, NoTls).await.expect("connect");
            tokio::spawn(conn);
            client
                .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
                .await
                .expect("drop schema");
        }
    }

    fn id() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    fn message(id: &str) -> Message {
        Message {
            id: id.into(),
            message_id: "<m@x>".into(),
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@y".into(), "c@y".into()],
            subject: "hi".into(),
            remote_addr: "1.2.3.4".into(),
            received_at: Some(Utc::now()),
            attachment_count: 1,
        }
    }

    fn att(id: &str, msg: &str, sha: &str, status: Status) -> Attachment {
        let now = Utc::now();
        Attachment {
            id: id.into(),
            message_id: msg.into(),
            filename: "a.pdf".into(),
            content_type: "application/pdf".into(),
            size: 10,
            sha256: sha.into(),
            storage_key: "k".into(),
            token_hash: format!("tok-{id}"),
            status,
            threat_name: String::new(),
            verdict_detail: None,
            attempts: 1,
            created_at: now,
            updated_at: now,
            queued_at: now,
            picked_at: None,
            picked_count: 0,
            analyzed_at: None,
            expires_at: now + Duration::hours(1),
            download_count: 0,
            last_downloaded_at: None,
        }
    }

    fn hold(id: &str, created_at: DateTime<Utc>) -> Hold {
        Hold {
            id: id.into(),
            token_hash: format!("th-{id}"),
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@y".into()],
            subject: "s".into(),
            storage_key: "k".into(),
            size: 1,
            findings: Some(json!([{"detector": "iban"}])),
            status: HoldStatus::Held,
            created_at,
            expires_at: created_at + Duration::hours(3),
            decided_at: None,
            decided_by: String::new(),
            reason: String::new(),
        }
    }

    /// Regression: a NUL in mail metadata made PostgreSQL refuse the row, so
    /// the mail got a 451 for good. Every free-text and jsonb column takes
    /// one, and the rows are still found by their keys.
    #[tokio::test]
    async fn takes_text_with_nul() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let now = Utc::now();
        let bad = || "a\0\u{fffd}b".to_string();
        let good = "a\u{fffd}b";
        let bad_json = || Some(json!({"k\0": [bad(), 1]}));
        let good_json = Some(json!({"k": [good, 1]}));

        let (mid, aid) = (id(), id());
        let mut m = message(&mid);
        (m.message_id, m.mail_from, m.subject, m.remote_addr) = (bad(), bad(), bad(), bad());
        m.rcpt_to = vec![bad(), "u@example.com".into()];
        let mut a = att(&aid, &mid, "sha", Status::Pending);
        (a.filename, a.content_type, a.threat_name) = (bad(), bad(), bad());
        a.verdict_detail = bad_json();
        s.create_message(&m, &[a.clone()]).await.unwrap();
        let m = s.get_message(&mid).await.unwrap();
        for v in [&m.message_id, &m.mail_from, &m.subject, &m.remote_addr] {
            assert_eq!(v, good);
        }
        assert_eq!(m.rcpt_to, [good, "u@example.com"]);
        let got = s.get_attachment_by_token_hash(&a.token_hash).await.unwrap();
        for v in [&got.filename, &got.content_type, &got.threat_name] {
            assert_eq!(v, good);
        }
        assert_eq!(got.verdict_detail, good_json);
        s.set_verdict(&aid, Status::Malicious, &bad(), bad_json(), now)
            .await
            .unwrap();
        let got = s.get_attachment(&aid).await.unwrap();
        assert_eq!(got.threat_name, good);
        assert_eq!(got.verdict_detail, good_json);
        s.record_download(DownloadEvent {
            attachment_id: aid,
            user: bad(),
            remote_ip: bad(),
            user_agent: bad(),
            at: now,
        })
        .await
        .unwrap();

        for once in [false, true] {
            let hid = id();
            let mut h = hold(&hid, now);
            (h.mail_from, h.subject) = (bad(), bad());
            h.rcpt_to = vec![bad()];
            h.findings = bad_json();
            if once {
                assert!(s.create_hold_once(&h, &hid).await.unwrap().is_none());
            } else {
                s.create_hold(&h).await.unwrap();
            }
            s.decide_hold(&hid, HoldStatus::Rejected, &bad(), &bad(), now)
                .await
                .unwrap();
            let g = s.get_hold_by_token_hash(&h.token_hash).await.unwrap();
            for v in [
                &g.mail_from,
                &g.subject,
                &g.decided_by,
                &g.reason,
                &g.rcpt_to[0],
            ] {
                assert_eq!(v, good);
            }
            assert_eq!(g.findings, good_json);
            s.set_hold_reason(&hid, &bad()).await.unwrap();
        }
        s.record_dlp_event(&DlpEvent {
            id: id(),
            mail_from: bad(),
            rcpt_to: vec![bad()],
            subject: bad(),
            action: "hold".into(),
            severity: "high".into(),
            findings: bad_json(),
            hold_id: String::new(),
            at: now,
        })
        .await
        .unwrap();
        s.record_admin_action(AdminAction {
            id: id(),
            at: now,
            actor: bad(),
            action: "reject".into(),
            target: bad(),
            detail: bad(),
            source: "api".into(),
            result: "ok".into(),
        })
        .await
        .unwrap();
        let acts = s.list_admin_actions(10, Page::default()).await.unwrap();
        assert_eq!(acts[0].detail, good);
        db.drop().await;
    }

    #[tokio::test]
    async fn migrations_are_idempotent() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        db.store.migrate().await.unwrap();
        db.store.ping().await.unwrap();
        let rows = db
            .store
            .query("SELECT count(*) FROM schema_migrations", &[])
            .await
            .unwrap();
        assert_eq!(rows[0].get::<_, i64>(0), MIGRATIONS.len() as i64);
        db.drop().await;
    }

    #[tokio::test]
    async fn verdict_lifecycle() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let (mid, aid) = (id(), id());
        s.create_message(
            &message(&mid),
            &[att(&aid, &mid, "deadbeef", Status::Pending)],
        )
        .await
        .unwrap();

        // Duplicate ids are a conflict (and the transaction inserts nothing).
        let other_att = id();
        assert_eq!(
            s.create_message(
                &message(&mid),
                &[att(&other_att, &mid, "x", Status::Pending)]
            )
            .await,
            Err(StoreError::Conflict)
        );
        assert_eq!(
            s.get_attachment(&other_att).await.err(),
            Some(StoreError::NotFound)
        );

        let m = s.get_message(&mid).await.unwrap();
        assert_eq!(m.rcpt_to, vec!["b@y".to_string(), "c@y".to_string()]);
        assert_eq!(m.attachment_count, 1);

        let a = s.get_attachment(&aid).await.unwrap();
        assert_eq!(a.status, Status::Pending);
        assert_eq!(a.sha256, "deadbeef");
        assert_eq!(a.message_id, mid);

        // by token hash
        assert_eq!(
            s.get_attachment_by_token_hash(&format!("tok-{aid}"))
                .await
                .unwrap()
                .id,
            aid
        );
        assert_eq!(
            s.get_attachment_by_token_hash("nope").await.err(),
            Some(StoreError::NotFound)
        );

        // requeue bumps attempts while pending
        let queued = s.get_attachment(&aid).await.unwrap().queued_at;
        s.mark_requeued(&aid, queued, Utc::now()).await.unwrap();
        assert_eq!(s.get_attachment(&aid).await.unwrap().attempts, 2);

        // set verdict
        let detail = json!({"engine": "x", "score": 0});
        s.set_verdict(&aid, Status::Clean, "", Some(detail.clone()), Utc::now())
            .await
            .unwrap();
        let a = s.get_attachment(&aid).await.unwrap();
        assert_eq!(a.status, Status::Clean);
        assert_eq!(a.verdict_detail, Some(detail));
        // A verdict landed: requeue is a conflict and leaves attempts alone.
        assert_eq!(
            s.mark_requeued(&aid, queued, Utc::now()).await,
            Err(StoreError::Conflict)
        );
        assert_eq!(s.get_attachment(&aid).await.unwrap().attempts, 2);
        assert!(a.analyzed_at.is_some());

        // second verdict conflicts (not pending any more)
        assert_eq!(
            s.set_verdict(&aid, Status::Malicious, "x", None, Utc::now())
                .await,
            Err(StoreError::Conflict)
        );
        assert_eq!(
            s.set_verdict(&id(), Status::Clean, "", None, Utc::now())
                .await,
            Err(StoreError::NotFound)
        );
        assert_eq!(
            s.get_attachment("missing").await.err(),
            Some(StoreError::NotFound)
        );
        assert_eq!(
            s.get_attachment(&id()).await.err(),
            Some(StoreError::NotFound)
        );

        // expiry sweep
        let later = Utc::now() + Duration::hours(2);
        let exp = s.list_expired(later, 10).await.unwrap();
        assert_eq!(exp.len(), 1);
        s.mark_expired(&aid, later).await.unwrap();
        assert!(s.list_expired(later, 10).await.unwrap().is_empty());
        assert_eq!(
            s.get_attachment(&aid).await.unwrap().status,
            Status::Expired
        );
        db.drop().await;
    }

    #[tokio::test]
    async fn reusable_verdict_and_stale_pending() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let mid = id();
        let (old, newer, err, pending) = (id(), id(), id(), id());
        s.create_message(
            &message(&mid),
            &[
                att(&old, &mid, "abc", Status::Pending),
                att(&newer, &mid, "abc", Status::Pending),
                att(&err, &mid, "abc", Status::Pending),
                att(&pending, &mid, "abc", Status::Pending),
            ],
        )
        .await
        .unwrap();
        let now = Utc::now();
        s.set_verdict(
            &old,
            Status::Malicious,
            "eicar",
            None,
            now - Duration::hours(3),
        )
        .await
        .unwrap();
        s.set_verdict(&newer, Status::Clean, "", None, now - Duration::hours(1))
            .await
            .unwrap();
        s.set_verdict(&err, Status::Error, "", None, now)
            .await
            .unwrap();

        // newest CLEAN/MALICIOUS within the window; ERROR is ignored
        let r = s
            .find_reusable_verdict("abc", now - Duration::hours(6))
            .await
            .unwrap();
        assert_eq!(r.id, newer);
        // window excludes the newer one too
        assert_eq!(
            s.find_reusable_verdict("abc", now - Duration::minutes(30))
                .await
                .err(),
            Some(StoreError::NotFound)
        );
        assert_eq!(
            s.find_reusable_verdict("other", now - Duration::hours(6))
                .await
                .err(),
            Some(StoreError::NotFound)
        );

        let stale = s
            .list_stale_pending(Utc::now() + Duration::minutes(1), i32::MAX, 10)
            .await
            .unwrap();
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].id, pending);
        db.drop().await;
    }

    #[tokio::test]
    async fn reused_verdicts_never_seed_reuse() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let mid = id();
        let (orig, reused) = (id(), id());
        s.create_message(
            &message(&mid),
            &[
                att(&orig, &mid, "r1", Status::Pending),
                att(&reused, &mid, "r1", Status::Pending),
            ],
        )
        .await
        .unwrap();
        let now = Utc::now();
        s.set_verdict(&orig, Status::Clean, "", None, now - Duration::hours(3))
            .await
            .unwrap();
        // A recent copy of that verdict does not renew the window.
        s.set_verdict(
            &reused,
            Status::Clean,
            "",
            Some(json!({"reused_from": orig})),
            now,
        )
        .await
        .unwrap();
        assert_eq!(
            s.find_reusable_verdict("r1", now - Duration::hours(1))
                .await
                .err(),
            Some(StoreError::NotFound)
        );
        // Within the original's window the original itself is returned.
        assert_eq!(
            s.find_reusable_verdict("r1", now - Duration::hours(4))
                .await
                .unwrap()
                .id,
            orig
        );
        db.drop().await;
    }

    #[tokio::test]
    async fn undecodable_detail_does_not_block_reads_or_expiry() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let mid = id();
        let (deep, ok) = (id(), id());
        s.create_message(
            &message(&mid),
            &[
                att(&deep, &mid, "d1", Status::Pending),
                att(&ok, &mid, "d2", Status::Pending),
            ],
        )
        .await
        .unwrap();
        // Nested past serde_json's recursion limit (as chained reuse of an
        // older build produced).
        let mut v = json!({"engine": "x"});
        for _ in 0..200 {
            v = json!({"reused_from": "x", "original": v});
        }
        let deep_json = serde_json::to_string(&v).unwrap();
        s.execute(
            "UPDATE attachments SET status = 'CLEAN', verdict_detail = $2::text::jsonb,
                    analyzed_at = now()
             WHERE id = $1::text::uuid",
            &[&deep, &deep_json],
        )
        .await
        .unwrap();
        let a = s.get_attachment(&deep).await.unwrap();
        assert_eq!(a.status, Status::Clean);
        assert_eq!(a.verdict_detail, None);
        // An unknown status makes a row undecodable altogether: it is still
        // listed for expiry (as a stub), the others are listed too.
        let (bad_mid, bad) = (id(), id());
        s.create_message(
            &message(&bad_mid),
            &[att(&bad, &bad_mid, "d3", Status::Pending)],
        )
        .await
        .unwrap();
        s.execute(
            "ALTER TABLE attachments DROP CONSTRAINT IF EXISTS attachments_status_check",
            &[],
        )
        .await
        .unwrap();
        s.execute(
            "UPDATE attachments SET status = 'BOGUS', expires_at = now() - interval '1 day'
             WHERE id = $1::text::uuid",
            &[&bad],
        )
        .await
        .unwrap();
        let later = Utc::now() + Duration::hours(2);
        let mut got: Vec<String> = s
            .list_expired(later, 10)
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.id)
            .collect();
        got.sort();
        let mut want = vec![deep.clone(), ok.clone(), bad.clone()];
        want.sort();
        assert_eq!(got, want);
        db.drop().await;
    }

    #[tokio::test]
    async fn undecodable_expired_rows_do_not_stall_expiry() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let (mid, good, seed) = (id(), id(), id());
        s.create_message(
            &message(&mid),
            &[
                att(&good, &mid, "g1", Status::Pending),
                att(&seed, &mid, "s1", Status::Pending),
            ],
        )
        .await
        .unwrap();
        s.execute(
            "ALTER TABLE attachments DROP CONSTRAINT IF EXISTS attachments_status_check",
            &[],
        )
        .await
        .unwrap();
        // 600 undecodable rows that expired before the good one; a third of
        // them without a storage key.
        s.execute(
            "INSERT INTO attachments
             SELECT (jsonb_populate_record(a, jsonb_build_object(
                 'id', gen_random_uuid(),
                 'token_hash', md5(g::text) || md5(g::text || 'x'),
                 'storage_key', CASE WHEN g % 3 = 0 THEN '' ELSE 'k/bad' || g END,
                 'status', 'BOGUS',
                 'expires_at', now() - interval '2 days'))).*
             FROM attachments a, generate_series(1, 600) g WHERE a.id = $1::text::uuid",
            &[&seed],
        )
        .await
        .unwrap();
        s.execute(
            "UPDATE attachments SET expires_at = now() - interval '1 day'
             WHERE id IN ($1::text::uuid, $2::text::uuid)",
            &[&good, &seed],
        )
        .await
        .unwrap();
        // What the janitor does each sweep: list 500, expire each.
        let now = Utc::now();
        let mut seen_good = false;
        for _ in 0..4 {
            for a in s.list_expired(now, 500).await.unwrap() {
                seen_good |= a.id == good;
                assert!(a.id == good || a.id == seed || a.storage_key.starts_with("k/bad"));
                s.mark_expired(&a.id, now).await.unwrap();
            }
        }
        assert!(seen_good, "the good row was reached");
        assert!(s.list_expired(now, 500).await.unwrap().is_empty());
        let left = s
            .query(
                "SELECT count(*) FROM attachments WHERE status <> 'EXPIRED'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(left[0].get::<_, i64>(0), 0);
        db.drop().await;
    }

    #[tokio::test]
    async fn download_increments_count() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let (mid, aid) = (id(), id());
        s.create_message(&message(&mid), &[att(&aid, &mid, "x", Status::Clean)])
            .await
            .unwrap();
        for _ in 0..2 {
            s.record_download(DownloadEvent {
                attachment_id: aid.clone(),
                user: "bob".into(),
                remote_ip: "10.0.0.1".into(),
                user_agent: "ua".into(),
                at: Utc::now(),
            })
            .await
            .unwrap();
        }
        let a = s.get_attachment(&aid).await.unwrap();
        assert_eq!(a.download_count, 2);
        assert!(a.last_downloaded_at.is_some());
        assert_eq!(
            s.record_download(DownloadEvent {
                attachment_id: id(),
                user: String::new(),
                remote_ip: String::new(),
                user_agent: String::new(),
                at: Utc::now(),
            })
            .await,
            Err(StoreError::NotFound)
        );
        // download events are pruned with the audit trail
        let n = s
            .prune_audit_events(Utc::now() + Duration::minutes(1))
            .await
            .unwrap();
        assert_eq!(n, 2);
        db.drop().await;
    }

    #[tokio::test]
    async fn attempts_and_releases_conformance() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let TestDb { store, dsn, schema } = db;
        let shared: std::sync::Arc<dyn Store> = std::sync::Arc::new(Postgres {
            pool: store.pool.clone(),
            op_timeout: store.op_timeout,
        });
        crate::store::conformance::attempts(shared.clone()).await;
        crate::store::conformance::stale_releases(shared).await;
        TestDb { store, dsn, schema }.drop().await;
    }

    #[tokio::test]
    async fn reanalyze_conformance() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let TestDb { store, dsn, schema } = db;
        let shared: std::sync::Arc<dyn Store> = std::sync::Arc::new(Postgres {
            pool: store.pool.clone(),
            op_timeout: store.op_timeout,
        });
        crate::store::conformance::reanalyze(shared).await;
        TestDb { store, dsn, schema }.drop().await;
    }

    #[tokio::test]
    async fn picks_and_timeouts_conformance() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let TestDb { store, dsn, schema } = db;
        let shared: std::sync::Arc<dyn Store> = std::sync::Arc::new(Postgres {
            pool: store.pool.clone(),
            op_timeout: store.op_timeout,
        });
        crate::store::conformance::picks_and_timeouts(shared).await;
        TestDb { store, dsn, schema }.drop().await;
    }

    #[tokio::test]
    async fn policy_verdicts_not_reused_conformance() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let TestDb { store, dsn, schema } = db;
        let shared: std::sync::Arc<dyn Store> = std::sync::Arc::new(Postgres {
            pool: store.pool.clone(),
            op_timeout: store.op_timeout,
        });
        crate::store::conformance::policy_verdicts_not_reused(shared).await;
        TestDb { store, dsn, schema }.drop().await;
    }

    #[tokio::test]
    async fn hold_announcement_conformance() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let TestDb { store, dsn, schema } = db;
        let shared: std::sync::Arc<dyn Store> = std::sync::Arc::new(Postgres {
            pool: store.pool.clone(),
            op_timeout: store.op_timeout,
        });
        crate::store::conformance::hold_announcement(shared).await;
        TestDb { store, dsn, schema }.drop().await;
    }

    #[tokio::test]
    async fn hold_idempotency_conformance() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let TestDb { store, dsn, schema } = db;
        let shared: std::sync::Arc<dyn Store> = std::sync::Arc::new(Postgres {
            pool: store.pool.clone(),
            op_timeout: store.op_timeout,
        });
        crate::store::conformance::hold_idempotency(shared).await;
        TestDb { store, dsn, schema }.drop().await;
    }

    #[tokio::test]
    async fn pool_keeps_min_conns_and_retires_old_connections() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let scoped = format!("{} options='-c search_path={}'", db.dsn, db.schema);
        let p = Postgres::connect_with(
            &scoped,
            PoolOptions {
                max_conns: 4,
                min_conns: 3,
                max_lifetime: Some(std::time::Duration::from_millis(300)),
            },
        )
        .await
        .unwrap();
        assert!(p.pool_size() >= 3, "warm pool: {}", p.pool_size());
        let pid = |p: &Postgres| {
            let pool = p.pool.clone();
            async move {
                let c = pool.get().await.unwrap();
                c.query_one("SELECT pg_backend_pid()", &[])
                    .await
                    .unwrap()
                    .get::<_, i32>(0)
            }
        };
        let first = pid(&p).await;
        // Within the lifetime the connection is reused...
        let mut seen = vec![first];
        for _ in 0..3 {
            seen.push(pid(&p).await);
        }
        assert!(seen.iter().all(|&x| x == first) || p.pool_size() > 1);
        // ...past it, it is replaced.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let later = pid(&p).await;
        assert_ne!(later, first, "connection past max lifetime was reused");
        p.pool.close();
        db.drop().await;
    }

    #[test]
    fn statement_timeout_of_a_dsn() {
        for (o, want) in [
            ("-c statement_timeout=45000", Some(45_000)),
            ("-c search_path=x -c statement_timeout=2min", Some(120_000)),
            ("-c statement_timeout=90s", Some(90_000)),
            ("-c statement_timeout=0", Some(0)),
            ("-c search_path=x", None),
            ("-c statement_timeout=1h", Some(3_600_000)),
            ("-c statement_timeout=1d", Some(86_400_000)),
            ("-c statement_timeout=30000000us", Some(30_000)),
            ("-c statement_timeout=1500ms", Some(1500)),
            ("-c statement_timeout=1.5min -c x=1", Some(90_000)),
            ("-c statement_timeout=100us", Some(0)),
            ("-c statement_timeout=30\\ s", Some(30_000)),
            ("--statement-timeout=1h", Some(3_600_000)),
            (
                "-c statement_timeout=1s -cstatement_timeout=2s",
                Some(2_000),
            ),
            ("-c lock_timeout=1h -c my.statement_timeout=2h", None),
            ("-c statement_timeout=1week", None),
            ("-c statement_timeout=60000d", None),
        ] {
            let got = dsn_statement_timeout(o).map(|d| d.as_millis());
            assert_eq!(got, want, "{o}");
        }
    }

    /// Connections that die silently: an idle one is replaced before use, a
    /// call on one gives up in time and closes it, and a write whose answer
    /// was lost is neither lost nor reported as done twice.
    #[tokio::test]
    async fn frozen_connections_do_not_block_callers() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let part = |k: &str| db.dsn.split_whitespace().find_map(|p| p.strip_prefix(k));
        let server = format!(
            "{}:{}",
            part("host=").unwrap(),
            part("port=").unwrap_or("5432")
        );
        let proxy = crate::testproxy::Proxy::start(&server).await;
        let (addr, port) = proxy.addr.split_once(':').unwrap();
        // (Without TLS: the proxy looks for the text of statements.)
        let dsn = format!("{} host={addr} port={port} sslmode=disable", db.dsn);
        let mut s = Postgres::connect(&format!("{dsn} options='-c search_path={}'", db.schema), 2)
            .await
            .unwrap();
        s.op_timeout = std::time::Duration::from_millis(500);
        let deadline = std::time::Duration::from_secs(3);

        // A read gives up and the connection leaves the pool.
        proxy.freeze();
        let r = timeout(deadline, s.list_holds(None, 1, Page::default())).await;
        assert!(matches!(r, Ok(Err(StoreError::Other(_)))), "{r:?}");
        assert_eq!(s.pool_size(), 0);
        s.ping().await.unwrap();

        // The server applies these, the answers are lost.
        let (msg, a) = (id(), id());
        proxy.freeze_on("COMMIT");
        timeout(
            deadline,
            s.create_message(&message(&msg), &[att(&a, &msg, "x", Status::Pending)]),
        )
        .await
        .unwrap()
        .unwrap();
        proxy.freeze_on(&a);
        timeout(
            deadline,
            s.set_verdict(&a, Status::Clean, "", None, Utc::now()),
        )
        .await
        .unwrap()
        .unwrap();
        // Another verdict is still a conflict.
        let r = s.set_verdict(&a, Status::Clean, "", None, Utc::now()).await;
        assert_eq!(r, Err(StoreError::Conflict));
        let h = hold(&id(), Utc::now());
        proxy.freeze_on("COMMIT");
        let r = timeout(deadline, s.create_hold_once(&h, "k1"))
            .await
            .unwrap();
        assert!(matches!(r, Ok(None)), "the hold is the caller's own: {r:?}");
        proxy.freeze_on("REJECTED");
        timeout(
            deadline,
            s.decide_hold(&h.id, HoldStatus::Rejected, "x", "", Utc::now()),
        )
        .await
        .unwrap()
        .unwrap();
        // Not repeatable: reported as unknown.
        proxy.freeze_on("COMMIT");
        let ev = DownloadEvent {
            attachment_id: a.clone(),
            user: "u".into(),
            remote_ip: String::new(),
            user_agent: String::new(),
            at: Utc::now(),
        };
        let r = timeout(deadline, s.record_download(ev)).await.unwrap();
        assert!(matches!(r, Err(StoreError::Unknown(_))), "{r:?}");
        assert_eq!(s.get_attachment(&a).await.unwrap().download_count, 1);

        // An idle connection is checked before it is used.
        s.ping().await.unwrap();
        s.op_timeout = std::time::Duration::from_secs(60);
        tokio::time::sleep(PING_IDLE + std::time::Duration::from_millis(100)).await;
        proxy.freeze();
        timeout(PING_TIMEOUT * 2, s.get_hold(&h.id))
            .await
            .unwrap()
            .unwrap();
        s.pool.close();
        db.drop().await;
    }

    #[tokio::test]
    async fn hold_decision_and_keyset() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let base = Utc::now() - Duration::hours(2);
        let ids: Vec<String> = (0..3).map(|_| id()).collect();
        for (i, hid) in ids.iter().enumerate() {
            s.create_hold(&hold(hid, base + Duration::minutes(i as i64)))
                .await
                .unwrap();
        }
        // a hold without findings round-trips as None
        let bare = id();
        let mut h = hold(&bare, base - Duration::minutes(10));
        h.findings = None;
        s.create_hold(&h).await.unwrap();
        assert_eq!(s.get_hold(&bare).await.unwrap().findings, None);

        let held = s
            .list_holds(Some(HoldStatus::Held), 50, Page::default())
            .await
            .unwrap();
        assert_eq!(held.len(), 4);
        assert_eq!(held[0].id, ids[2]); // newest first
        assert_eq!(held[0].findings, Some(json!([{"detector": "iban"}])));

        assert_eq!(
            s.get_hold_by_token_hash(&format!("th-{}", ids[0]))
                .await
                .unwrap()
                .id,
            ids[0]
        );

        // decide one
        s.decide_hold(&ids[1], HoldStatus::Rejected, "sec", "no", Utc::now())
            .await
            .unwrap();
        assert_eq!(
            s.decide_hold(&ids[1], HoldStatus::Released, "x", "", Utc::now())
                .await,
            Err(StoreError::Conflict)
        );
        assert_eq!(
            s.decide_hold(&id(), HoldStatus::Released, "x", "", Utc::now())
                .await,
            Err(StoreError::NotFound)
        );
        s.set_hold_reason(&ids[1], "updated").await.unwrap();
        assert_eq!(
            s.set_hold_reason(&ids[2], "x").await,
            Err(StoreError::Conflict),
            "still HELD"
        );
        // An overdue hold cannot be released (but can be rejected).
        let late = id();
        let mut lh = hold(&late, Utc::now() - Duration::hours(5));
        lh.expires_at = Utc::now() - Duration::seconds(1);
        s.create_hold(&lh).await.unwrap();
        assert_eq!(
            s.decide_hold(&late, HoldStatus::Released, "x", "", Utc::now())
                .await,
            Err(StoreError::Conflict)
        );
        s.decide_hold(&late, HoldStatus::Rejected, "x", "", Utc::now())
            .await
            .unwrap();
        let h1 = s.get_hold(&ids[1]).await.unwrap();
        assert_eq!(h1.status, HoldStatus::Rejected);
        assert_eq!(h1.decided_by, "sec");
        assert!(h1.decided_at.is_some());

        // status filter
        let rejected = s
            .list_holds(Some(HoldStatus::Rejected), 50, Page::default())
            .await
            .unwrap();
        assert_eq!(rejected.len(), 2); // ids[1] and the overdue hold
        assert_eq!(
            s.list_holds(Some(HoldStatus::Held), 50, Page::default())
                .await
                .unwrap()
                .len(),
            3
        );

        // reopen: only RELEASED -> HELD
        assert_eq!(s.reopen_hold(&ids[1]).await, Err(StoreError::Conflict));
        s.decide_hold(&ids[0], HoldStatus::Released, "sec", "ok", Utc::now())
            .await
            .unwrap();
        s.reopen_hold(&ids[0]).await.unwrap();
        let h0 = s.get_hold(&ids[0]).await.unwrap();
        assert_eq!(h0.status, HoldStatus::Held);
        assert!(h0.decided_at.is_none());
        assert!(h0.decided_by.is_empty() && h0.reason.is_empty());
        assert_eq!(s.reopen_hold(&id()).await, Err(StoreError::NotFound));

        // keyset paging: first page of 2, then the rest
        let page1 = s.list_holds(None, 2, Page::default()).await.unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].id, ids[2]);
        assert_eq!(page1[1].id, ids[1]);
        let last = &page1[1];
        let page2 = s
            .list_holds(
                None,
                2,
                Page {
                    before: Some(last.created_at),
                    before_id: last.id.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            page2.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(),
            vec![ids[0].as_str(), bare.as_str()]
        );

        // expired sweep: only HELD holds past expiry
        let exp = s
            .list_expired_holds(Utc::now() + Duration::hours(2), 10)
            .await
            .unwrap();
        assert_eq!(exp.len(), 3);
        db.drop().await;
    }

    #[tokio::test]
    async fn dlp_events_filter_prune_and_paging() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let old = Utc::now() - Duration::hours(48);
        let recent = Utc::now();
        let hold_id = id();
        let ev = |eid: &str, action: &str, sev: &str, at, hold: &str| DlpEvent {
            id: eid.into(),
            mail_from: "a".into(),
            rcpt_to: vec!["r@x".into()],
            subject: "s".into(),
            action: action.into(),
            severity: sev.into(),
            findings: Some(json!({"n": 1})),
            hold_id: hold.into(),
            at,
        };
        let (e1, e2, e3) = (id(), id(), id());
        s.record_dlp_event(&ev(&e1, "block", "high", old, ""))
            .await
            .unwrap();
        s.record_dlp_event(&ev(&e2, "notify", "low", recent, ""))
            .await
            .unwrap();
        s.record_dlp_event(&ev(&e3, "hold", "high", recent, &hold_id))
            .await
            .unwrap();

        let blocked = s
            .list_dlp_events(
                EventFilter {
                    action: "block".into(),
                    ..Default::default()
                },
                50,
                Page::default(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].id, e1);
        assert_eq!(blocked[0].hold_id, "");

        let high = s
            .list_dlp_events(
                EventFilter {
                    severity: "high".into(),
                    ..Default::default()
                },
                50,
                Page::default(),
            )
            .await
            .unwrap();
        assert_eq!(high.len(), 2);
        assert_eq!(high[0].id, e3);
        assert_eq!(high[0].hold_id, hold_id);
        assert_eq!(high[0].findings, Some(json!({"n": 1})));

        // keyset paging over all events (e2/e3 share a timestamp: id DESC)
        let all = s
            .list_dlp_events(EventFilter::default(), 50, Page::default())
            .await
            .unwrap();
        assert_eq!(all.len(), 3);
        let p1 = s
            .list_dlp_events(EventFilter::default(), 1, Page::default())
            .await
            .unwrap();
        let p2 = s
            .list_dlp_events(
                EventFilter::default(),
                5,
                Page {
                    before: Some(p1[0].at),
                    before_id: p1[0].id.clone(),
                },
            )
            .await
            .unwrap();
        let mut seen: Vec<String> = p1.iter().chain(p2.iter()).map(|e| e.id.clone()).collect();
        assert_eq!(seen, all.iter().map(|e| e.id.clone()).collect::<Vec<_>>());
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 3);

        // prune events older than 24h -> drops e1
        let n = s
            .prune_audit_events(Utc::now() - Duration::hours(24))
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(
            s.list_dlp_events(EventFilter::default(), 50, Page::default())
                .await
                .unwrap()
                .len(),
            2
        );
        db.drop().await;
    }

    #[tokio::test]
    async fn admin_actions_record_and_list() {
        let Some(db) = TestDb::new().await else {
            return;
        };
        let s = &db.store;
        let base = Utc::now();
        for i in 0..3i64 {
            s.record_admin_action(AdminAction {
                id: format!("x{i}"),
                at: base + Duration::seconds(i),
                actor: "admin".into(),
                action: "release".into(),
                target: format!("h{i}"),
                detail: String::new(),
                source: "portal".into(),
                result: "ok".into(),
            })
            .await
            .unwrap();
        }
        let all = s.list_admin_actions(50, Page::default()).await.unwrap();
        assert_eq!(
            all.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            vec!["x2", "x1", "x0"]
        );
        assert_eq!(all[0].target, "h2");
        let rest = s
            .list_admin_actions(
                50,
                Page {
                    before: Some(all[0].at),
                    before_id: all[0].id.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            rest.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            vec!["x1", "x0"]
        );
        db.drop().await;
    }
}
