//! Persistence interface for the gateway. Port of the Go `internal/store`.
//! `Store` is the async trait implemented by the in-memory store (here) and,
//! later, the Postgres store. Keyset pagination orders by (time DESC, id DESC).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value as Json;

use crate::model::{
    AdminAction, Attachment, DlpEvent, DownloadEvent, Hold, HoldStatus, Message, Status,
};

pub mod memory;
pub mod postgres;
pub use memory::Memory;

/// Store error.
#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    NotFound,
    Conflict,
    Other(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::NotFound => write!(f, "store: not found"),
            StoreError::Conflict => write!(f, "store: state conflict"),
            StoreError::Other(e) => write!(f, "store: {e}"),
        }
    }
}
impl std::error::Error for StoreError {}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Narrows a DLP event listing. Empty fields match anything.
#[derive(Clone, Debug, Default)]
pub struct EventFilter {
    pub action: String,
    pub severity: String,
}

/// Keyset pagination cursor. Rows are ordered (time DESC, id DESC); a set cursor
/// returns only rows strictly before this position.
#[derive(Clone, Debug, Default)]
pub struct Page {
    pub before: Option<DateTime<Utc>>,
    pub before_id: String,
}

impl Page {
    pub fn set(&self) -> bool {
        self.before.is_some()
    }
}

/// The persistence interface.
#[async_trait]
pub trait Store: Send + Sync {
    async fn ping(&self) -> Result<()>;

    /// Inserts a message and its attachments atomically. A duplicate message
    /// or attachment id is a `Conflict` and inserts nothing.
    async fn create_message(&self, m: &Message, atts: &[Attachment]) -> Result<()>;
    async fn get_message(&self, id: &str) -> Result<Message>;
    async fn get_attachment(&self, id: &str) -> Result<Attachment>;
    async fn get_attachment_by_token_hash(&self, h: &str) -> Result<Attachment>;
    async fn set_verdict(
        &self,
        id: &str,
        status: Status,
        threat: &str,
        detail: Option<Json>,
        at: DateTime<Utc>,
    ) -> Result<()>;
    /// The newest original (not itself reused, see [`is_reused`])
    /// CLEAN/MALICIOUS verdict for `sha256` analyzed at or after `since`.
    async fn find_reusable_verdict(&self, sha256: &str, since: DateTime<Utc>)
        -> Result<Attachment>;
    /// Bumps attempts/queued_at of a still-PENDING attachment. `Conflict` when
    /// a verdict landed meanwhile (the caller must not enqueue it again).
    async fn mark_requeued(&self, id: &str, at: DateTime<Utc>) -> Result<()>;
    async fn record_download(&self, ev: DownloadEvent) -> Result<()>;
    /// PENDING attachments queued before `older_than`, oldest `queued_at` first.
    async fn list_stale_pending(
        &self,
        older_than: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<Attachment>>;
    /// Non-EXPIRED attachments past `expires_at`, oldest `expires_at` first.
    async fn list_expired(&self, now: DateTime<Utc>, limit: usize) -> Result<Vec<Attachment>>;
    async fn mark_expired(&self, id: &str, at: DateTime<Utc>) -> Result<()>;

    async fn create_hold(&self, h: &Hold) -> Result<()>;
    /// The hold recorded under idempotency `key` that is still live at
    /// `now` (expires after it), whatever its status. `NotFound` otherwise.
    async fn find_hold_by_idempotency_key(&self, key: &str, now: DateTime<Utc>) -> Result<Hold>;
    /// Inserts `h` under idempotency `key`, atomically with respect to other
    /// inserts of the same key, unless a hold with that key is live at
    /// `h.created_at`: that hold is returned and nothing is inserted.
    async fn create_hold_once(&self, h: &Hold, key: &str) -> Result<Option<Hold>>;
    async fn get_hold(&self, id: &str) -> Result<Hold>;
    async fn get_hold_by_token_hash(&self, th: &str) -> Result<Hold>;
    async fn list_holds(
        &self,
        status: Option<HoldStatus>,
        limit: usize,
        page: Page,
    ) -> Result<Vec<Hold>>;
    /// Moves a HELD hold to `status`. `Conflict` when it is no longer HELD, or
    /// (for RELEASED) when it is already past `expires_at`.
    async fn decide_hold(
        &self,
        id: &str,
        status: HoldStatus,
        by: &str,
        reason: &str,
        at: DateTime<Utc>,
    ) -> Result<()>;
    async fn reopen_hold(&self, id: &str) -> Result<()>;
    /// Overwrites the decision reason of an already-decided hold (e.g. to flag
    /// a release whose relay outcome is unknown).
    async fn set_hold_reason(&self, id: &str, reason: &str) -> Result<()>;
    async fn list_expired_holds(&self, now: DateTime<Utc>, limit: usize) -> Result<Vec<Hold>>;

    async fn record_dlp_event(&self, ev: &DlpEvent) -> Result<()>;
    async fn list_dlp_events(
        &self,
        filter: EventFilter,
        limit: usize,
        page: Page,
    ) -> Result<Vec<DlpEvent>>;
    async fn prune_audit_events(&self, cutoff: DateTime<Utc>) -> Result<i64>;

    async fn record_admin_action(&self, a: AdminAction) -> Result<()>;
    async fn list_admin_actions(&self, limit: usize, page: Page) -> Result<Vec<AdminAction>>;
}

/// Key of a reused verdict's detail naming the original analysis row.
pub const REUSED_FROM: &str = "reused_from";

/// The attachment's verdict was copied from another row (its detail carries
/// [`REUSED_FROM`]) rather than produced by an analysis.
pub fn is_reused(a: &Attachment) -> bool {
    a.verdict_detail
        .as_ref()
        .and_then(|d| d.get(REUSED_FROM))
        .is_some()
}

/// Orders by (time DESC, id DESC): row (a) sorts before (b).
pub(crate) fn before_key(
    at: DateTime<Utc>,
    aid: &str,
    bt: DateTime<Utc>,
    bid: &str,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if at == bt {
        bid.cmp(aid) // id DESC
    } else if at > bt {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

/// Reports whether (t,id) belongs on a page strictly after `page`.
pub(crate) fn after_cursor(t: DateTime<Utc>, id: &str, page: &Page) -> bool {
    match page.before {
        None => true,
        Some(b) if t == b => id < page.before_id.as_str(),
        Some(b) => t < b,
    }
}

/// Backend conformance for hold idempotency (run against every store).
#[cfg(test)]
pub(crate) mod conformance {
    use super::*;
    use chrono::Duration;

    fn hold(id: &str, created_at: DateTime<Utc>, ttl: Duration) -> Hold {
        Hold {
            id: id.into(),
            token_hash: format!("th-{id}"),
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@y".into()],
            subject: "s".into(),
            storage_key: format!("holds/{id}"),
            size: 1,
            findings: None,
            status: HoldStatus::Held,
            created_at,
            expires_at: created_at + ttl,
            decided_at: None,
            decided_by: String::new(),
            reason: String::new(),
        }
    }

    fn id() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    pub(crate) async fn hold_idempotency(s: std::sync::Arc<dyn Store>) {
        let now = Utc::now();
        let key = format!("k-{}", id());
        // An expired hold with the key does not count.
        let old = hold(&id(), now - Duration::hours(2), Duration::hours(1));
        assert_eq!(
            s.create_hold_once(&old, &key).await.unwrap().map(|h| h.id),
            None
        );
        assert_eq!(
            s.find_hold_by_idempotency_key(&key, now)
                .await
                .map(|h| h.id),
            Err(StoreError::NotFound)
        );
        let live = hold(&id(), now, Duration::hours(3));
        assert!(s.create_hold_once(&live, &key).await.unwrap().is_none());
        assert_eq!(
            s.find_hold_by_idempotency_key(&key, now).await.unwrap().id,
            live.id
        );
        // A repeat returns the live hold and inserts nothing.
        let dup = hold(&id(), now, Duration::hours(3));
        assert_eq!(
            s.create_hold_once(&dup, &key).await.unwrap().map(|h| h.id),
            Some(live.id.clone())
        );
        assert_eq!(
            s.get_hold(&dup.id).await.map(|h| h.id),
            Err(StoreError::NotFound)
        );
        // A decided hold still answers repeats until it expires.
        s.decide_hold(&live.id, HoldStatus::Released, "admin", "", now)
            .await
            .unwrap();
        assert_eq!(
            s.find_hold_by_idempotency_key(&key, now).await.unwrap().id,
            live.id
        );
        assert_eq!(
            s.find_hold_by_idempotency_key(&key, now + Duration::hours(4))
                .await
                .map(|h| h.id),
            Err(StoreError::NotFound)
        );
        // Unkeyed holds and other keys never match.
        let plain = hold(&id(), now, Duration::hours(3));
        s.create_hold(&plain).await.unwrap();
        assert_eq!(
            s.find_hold_by_idempotency_key("other", now)
                .await
                .map(|h| h.id),
            Err(StoreError::NotFound)
        );
        // Concurrent inserts of one key: exactly one wins.
        let key2 = format!("k-{}", id());
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let (s, key2) = (s.clone(), key2.clone());
                tokio::spawn(async move {
                    let h = hold(&id(), Utc::now(), Duration::hours(3));
                    s.create_hold_once(&h, &key2).await.unwrap().is_none()
                })
            })
            .collect();
        let mut won = 0;
        for t in tasks {
            won += usize::from(t.await.unwrap());
        }
        assert_eq!(won, 1);

        // Leave no HELD hold behind (shared databases list expired ones).
        let mut ids = vec![old.id.clone(), plain.id.clone()];
        ids.push(s.find_hold_by_idempotency_key(&key2, now).await.unwrap().id);
        for hid in ids {
            s.decide_hold(&hid, HoldStatus::Rejected, "test", "cleanup", Utc::now())
                .await
                .unwrap();
        }
        assert!(s
            .list_holds(Some(HoldStatus::Held), 100, Page::default())
            .await
            .unwrap()
            .is_empty());
    }
}
