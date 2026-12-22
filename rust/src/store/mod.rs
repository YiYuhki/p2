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
    /// A write whose outcome is unknown: the connection failed or timed out
    /// before the answer came. It may have been applied, or be applied yet.
    Unknown(String),
    Other(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::NotFound => write!(f, "store: not found"),
            StoreError::Conflict => write!(f, "store: state conflict"),
            StoreError::Unknown(e) => write!(f, "store: outcome unknown: {e}"),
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
    /// Records a verdict for a PENDING attachment; a CLEAN/MALICIOUS verdict
    /// also replaces a timeout ERROR ([`is_timeout_error`]): a late result
    /// of a backlogged analysis still counts. `Conflict` otherwise.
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
    async fn mark_requeued(
        &self,
        id: &str,
        queued_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<()>;
    /// Records that the job of the current attempt (queued at `queued_at`)
    /// never reached the queue: `attempts` drops to 0, so the attempt is not
    /// consumed and the next sweep lists the attachment whatever its age.
    /// `Conflict` if it is no longer PENDING or was requeued meanwhile.
    async fn mark_not_queued(&self, id: &str, queued_at: DateTime<Utc>) -> Result<()>;
    /// Returns an ERROR attachment to PENDING with a fresh attempt budget
    /// (admin action). `Conflict` if it is not ERROR.
    async fn reanalyze(&self, id: &str, at: DateTime<Utc>) -> Result<()>;
    /// Records that the analyzer fetched a PENDING attachment's content
    /// (sets `picked_at`, increments `picked_count`; no-op otherwise).
    /// `NotFound` for an unknown id.
    async fn mark_picked(&self, id: &str, at: DateTime<Utc>) -> Result<()>;
    async fn record_download(&self, ev: DownloadEvent) -> Result<()>;
    /// PENDING attachments whose last activity, the later of `queued_at` and
    /// `picked_at`, is before `older_than`, or whose job never reached the
    /// queue (`attempts` 0), or whose content was fetched
    /// more than `max_picks` times whatever their activity (an analyzer that
    /// keeps fetching the content without ever answering cannot keep one
    /// PENDING forever); oldest `queued_at` first.
    async fn list_stale_pending(
        &self,
        older_than: DateTime<Utc>,
        max_picks: i32,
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
    /// The hold has its event ([`Store::announce_hold`]).
    async fn hold_announced(&self, id: &str) -> Result<bool>;
    /// Gives a HELD hold its review token and its event `ev`, atomically,
    /// unless it already has an event or was decided. True: done, and the
    /// caller sends the notices with that token (one caller per hold).
    async fn announce_hold(&self, id: &str, token_hash: &str, ev: &DlpEvent) -> Result<bool>;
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
    /// Handles RELEASED holds whose relay was abandoned (claimed before
    /// `decided_before` and still marked in flight): those marked
    /// [`HOLD_RELAY_PENDING`] are HELD again, those marked [`HOLD_RELAYING`]
    /// get `unknown_reason`. Returns the ids of both.
    async fn recover_stale_releases(
        &self,
        decided_before: DateTime<Utc>,
        unknown_reason: &str,
    ) -> Result<(Vec<String>, Vec<String>)>;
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

/// Reason recorded on a RELEASED hold while its relay is in flight. A hold
/// still carrying it long after the release was claimed was abandoned (the
/// process died); nothing was handed to the next hop yet, so it can be
/// reopened.
pub const HOLD_RELAY_PENDING: &str = "relay pending";
/// Like [`HOLD_RELAY_PENDING`], but the next hop may have accepted the
/// message, so an abandoned hold is only flagged.
pub const HOLD_RELAYING: &str = "relaying";

/// Key of the janitor's give-up detail marking an ERROR as a timeout (no
/// analyzer result), which a late CLEAN/MALICIOUS verdict may replace.
pub const TIMED_OUT: &str = "timed_out";

/// The ERROR verdict was the janitor giving up on a stalled analysis.
pub fn is_timeout_error(a: &Attachment) -> bool {
    a.status == Status::Error
        && a.verdict_detail
            .as_ref()
            .and_then(|d| d.get(TIMED_OUT))
            .and_then(|v| v.as_bool())
            == Some(true)
}

/// Whether a verdict with `status` may still be recorded for `a`.
pub fn accepts_verdict(a: &Attachment, status: Status) -> bool {
    a.status == Status::Pending
        || (matches!(status, Status::Clean | Status::Malicious) && is_timeout_error(a))
}

/// Key of a reused verdict's detail naming the original analysis row.
pub const REUSED_FROM: &str = "reused_from";

/// Threat name of an attachment marked MALICIOUS by the blocked-extension
/// policy (not by an analysis).
pub const BLOCKED_EXTENSION_THREAT: &str = "blocked.extension";

/// `reason` in the verdict detail of a blocked-extension row.
pub const BLOCKED_EXTENSION_REASON: &str = "blocked_extension";

/// The verdict was produced by extension policy, not by analyzing the
/// bytes (detail `reason: blocked_extension`, or the policy threat name for
/// rows written before the detail existed). Never a reuse source: the same
/// bytes under an allowed name must be analyzed.
pub fn is_policy_verdict(a: &Attachment) -> bool {
    a.threat_name == BLOCKED_EXTENSION_THREAT
        || a.verdict_detail
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(|r| r.as_str())
            == Some(BLOCKED_EXTENSION_REASON)
}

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

    /// An attempt is counted once, whoever sweeps; one whose job never reached
    /// the queue is given back and listed at once.
    pub(crate) async fn attempts(s: std::sync::Arc<dyn Store>) {
        let now = Utc::now();
        let m = Message {
            id: id(),
            received_at: Some(now),
            ..Default::default()
        };
        let aid = id();
        let att = Attachment {
            id: aid.clone(),
            message_id: m.id.clone(),
            filename: "a.pdf".into(),
            content_type: "application/pdf".into(),
            size: 1,
            sha256: "s".into(),
            storage_key: format!("k/{aid}"),
            token_hash: format!("th-{aid}"),
            status: Status::Pending,
            threat_name: String::new(),
            verdict_detail: None,
            attempts: 1,
            created_at: now,
            updated_at: now,
            queued_at: now,
            picked_at: None,
            picked_count: 0,
            analyzed_at: None,
            expires_at: now + Duration::days(1),
            download_count: 0,
            last_downloaded_at: None,
        };
        s.create_message(&m, std::slice::from_ref(&att))
            .await
            .unwrap();
        let cutoff = now - Duration::hours(1);
        let listed = |v: Vec<Attachment>| v.iter().any(|a| a.id == aid);
        assert!(!listed(
            s.list_stale_pending(cutoff, 9, 1000).await.unwrap()
        ));
        // (With the time as the caller has it, before the store rounded it.)
        s.mark_not_queued(&aid, att.queued_at).await.unwrap();
        assert!(listed(s.list_stale_pending(cutoff, 9, 1000).await.unwrap()));
        let a = s.get_attachment(&aid).await.unwrap();
        assert_eq!(a.attempts, 0);

        let later = now + Duration::minutes(1);
        s.mark_requeued(&aid, a.queued_at, later).await.unwrap();
        // Another instance that listed it at the same time.
        let again = s.mark_requeued(&aid, a.queued_at, later).await;
        assert_eq!(again, Err(StoreError::Conflict));
        let not = s.mark_not_queued(&aid, a.queued_at).await;
        assert_eq!(not, Err(StoreError::Conflict));
        assert_eq!(s.get_attachment(&aid).await.unwrap().attempts, 1);
        let none = s.mark_not_queued(&id(), now).await;
        assert_eq!(none, Err(StoreError::NotFound));
    }

    /// Go's RecoverStaleReleases.
    pub(crate) async fn stale_releases(s: std::sync::Arc<dyn Store>) {
        let now = Utc::now();
        let old = now - Duration::minutes(20);
        let mut ids = Vec::new();
        for (reason, at) in [
            (HOLD_RELAY_PENDING, old),
            (HOLD_RELAYING, old),
            (HOLD_RELAY_PENDING, now),
            (HOLD_RELAYING, now),
            ("", old),
        ] {
            let h = hold(&id(), now - Duration::hours(1), Duration::hours(9));
            s.create_hold(&h).await.unwrap();
            s.decide_hold(&h.id, HoldStatus::Released, "a@x", reason, at)
                .await
                .unwrap();
            ids.push(h.id);
        }
        let cutoff = now - Duration::minutes(15);
        let (reopened, flagged) = s.recover_stale_releases(cutoff, "unknown").await.unwrap();
        assert_eq!(reopened, [ids[0].clone()]);
        assert_eq!(flagged, [ids[1].clone()]);
        let h = s.get_hold(&ids[0]).await.unwrap();
        assert_eq!((h.status, h.decided_at), (HoldStatus::Held, None));
        assert_eq!((h.decided_by.as_str(), h.reason.as_str()), ("", ""));
        let h = s.get_hold(&ids[1]).await.unwrap();
        assert_eq!(h.status, HoldStatus::Released);
        assert_eq!(h.reason, "unknown");
        for i in &ids[2..] {
            assert_eq!(s.get_hold(i).await.unwrap().status, HoldStatus::Released);
        }
        let r = s.recover_stale_releases(cutoff, "unknown").await.unwrap();
        assert_eq!(r, (vec![], vec![]));
    }

    /// Only an ERROR attachment is analyzed again, with nothing left of its
    /// earlier attempts and verdict.
    pub(crate) async fn reanalyze(s: std::sync::Arc<dyn Store>) {
        let now = Utc::now();
        let m = Message {
            id: id(),
            received_at: Some(now),
            attachment_count: 1,
            ..Default::default()
        };
        let aid = id();
        let queued = now - Duration::hours(1);
        let att = Attachment {
            id: aid.clone(),
            message_id: m.id.clone(),
            filename: "a.pdf".into(),
            content_type: "application/pdf".into(),
            size: 1,
            sha256: "s".into(),
            storage_key: format!("k/{aid}"),
            token_hash: format!("th-{aid}"),
            status: Status::Pending,
            threat_name: String::new(),
            verdict_detail: None,
            attempts: 1,
            created_at: queued,
            updated_at: queued,
            queued_at: queued,
            picked_at: None,
            picked_count: 0,
            analyzed_at: None,
            expires_at: now + Duration::days(1),
            download_count: 0,
            last_downloaded_at: None,
        };
        s.create_message(&m, &[att]).await.unwrap();
        assert_eq!(s.reanalyze(&id(), now).await, Err(StoreError::NotFound));
        assert_eq!(s.reanalyze(&aid, now).await, Err(StoreError::Conflict));
        s.mark_picked(&aid, now).await.unwrap();
        let queued = s.get_attachment(&aid).await.unwrap().queued_at;
        s.mark_requeued(&aid, queued, now).await.unwrap();
        let detail = serde_json::json!({TIMED_OUT: true});
        s.set_verdict(&aid, Status::Error, "x", Some(detail), now)
            .await
            .unwrap();
        s.reanalyze(&aid, now).await.unwrap();
        let a = s.get_attachment(&aid).await.unwrap();
        assert_eq!((a.status, a.attempts), (Status::Pending, 1));
        assert_eq!((a.threat_name.as_str(), a.picked_count), ("", 0));
        assert!(a.verdict_detail.is_none() && a.picked_at.is_none() && a.analyzed_at.is_none());
        assert!(a.queued_at > queued);
        s.set_verdict(&aid, Status::Clean, "", None, now)
            .await
            .unwrap();
        assert_eq!(s.reanalyze(&aid, now).await, Err(StoreError::Conflict));
    }

    /// Picks delay staleness; a timeout ERROR yields to a late CLEAN /
    /// MALICIOUS verdict, nothing else does.
    pub(crate) async fn picks_and_timeouts(s: std::sync::Arc<dyn Store>) {
        let now = Utc::now();
        let queued = now - Duration::hours(1);
        let m = Message {
            id: id(),
            message_id: "<m@x>".into(),
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@y".into()],
            subject: "s".into(),
            remote_addr: "192.0.2.1".into(),
            received_at: Some(queued),
            attachment_count: 3,
        };
        let att = |aid: &str| Attachment {
            id: aid.into(),
            message_id: m.id.clone(),
            filename: "a.pdf".into(),
            content_type: "application/pdf".into(),
            size: 1,
            sha256: format!("sha-{aid}"),
            storage_key: format!("k/{aid}"),
            token_hash: format!("th-{aid}"),
            status: Status::Pending,
            threat_name: String::new(),
            verdict_detail: None,
            attempts: 1,
            created_at: queued,
            updated_at: queued,
            queued_at: queued,
            picked_at: None,
            picked_count: 0,
            analyzed_at: None,
            expires_at: now + Duration::days(1),
            download_count: 0,
            last_downloaded_at: None,
        };
        let (p, t, e) = (id(), id(), id());
        s.create_message(&m, &[att(&p), att(&t), att(&e)])
            .await
            .unwrap();
        let cutoff = now - Duration::minutes(10);
        let stale = |v: Vec<Attachment>| -> Vec<String> { v.into_iter().map(|a| a.id).collect() };
        let never = i32::MAX;
        assert!(stale(s.list_stale_pending(cutoff, never, 10).await.unwrap()).contains(&p));
        // Picked a minute ago: queued long ago, but not stale.
        s.mark_picked(&p, now - Duration::minutes(1)).await.unwrap();
        let a = s.get_attachment(&p).await.unwrap();
        assert!(a.picked_at.is_some());
        assert_eq!(a.picked_count, 1);
        let listed = stale(s.list_stale_pending(cutoff, never, 10).await.unwrap());
        assert!(!listed.contains(&p) && listed.contains(&t));
        assert!(stale(s.list_stale_pending(now, never, 10).await.unwrap()).contains(&p));
        // Fetched more than `max_picks` times: listed although just picked.
        let listed = stale(s.list_stale_pending(cutoff, 1, 10).await.unwrap());
        assert!(!listed.contains(&p));
        s.mark_picked(&p, now - Duration::minutes(1)).await.unwrap();
        assert_eq!(s.get_attachment(&p).await.unwrap().picked_count, 2);
        let listed = stale(s.list_stale_pending(cutoff, 1, 10).await.unwrap());
        assert!(listed.contains(&p) && listed.contains(&t));
        // The pick count only lists picked attachments: one never picked
        // (just re-queued) is not listed by it.
        let queued = s.get_attachment(&t).await.unwrap().queued_at;
        s.mark_requeued(&t, queued, now).await.unwrap();
        let listed = stale(s.list_stale_pending(cutoff, 1, 10).await.unwrap());
        assert!(listed.contains(&p) && !listed.contains(&t));
        assert_eq!(s.mark_picked(&id(), now).await, Err(StoreError::NotFound));

        // Timeout ERROR (janitor give-up) vs analyzer ERROR.
        let timeout = serde_json::json!({"reason": "analysis timeout", TIMED_OUT: true});
        s.set_verdict(&t, Status::Error, "", Some(timeout), now)
            .await
            .unwrap();
        s.set_verdict(
            &e,
            Status::Error,
            "",
            Some(serde_json::json!({"x": 1})),
            now,
        )
        .await
        .unwrap();
        assert!(is_timeout_error(&s.get_attachment(&t).await.unwrap()));
        assert!(!is_timeout_error(&s.get_attachment(&e).await.unwrap()));
        // Picks of a final attachment are ignored.
        s.mark_picked(&t, now).await.unwrap();
        let a = s.get_attachment(&t).await.unwrap();
        assert!(a.picked_at.is_none() && a.picked_count == 0);
        assert_eq!(
            s.set_verdict(&t, Status::Error, "", None, now).await,
            Err(StoreError::Conflict)
        );
        s.set_verdict(&t, Status::Clean, "", None, now)
            .await
            .unwrap();
        assert_eq!(s.get_attachment(&t).await.unwrap().status, Status::Clean);
        assert_eq!(
            s.set_verdict(&t, Status::Malicious, "x", None, now).await,
            Err(StoreError::Conflict)
        );
        assert_eq!(
            s.set_verdict(&e, Status::Clean, "", None, now).await,
            Err(StoreError::Conflict)
        );
    }

    /// Extension-policy MALICIOUS rows (detail reason or, for older rows,
    /// the policy threat name) are never reuse sources; analyses are.
    pub(crate) async fn policy_verdicts_not_reused(s: std::sync::Arc<dyn Store>) {
        let now = Utc::now();
        let m = Message {
            id: id(),
            message_id: "<p@x>".into(),
            received_at: Some(now),
            attachment_count: 3,
            ..Default::default()
        };
        let sha = format!("sha-{}", id());
        let row = |status: Status, threat: &str, detail: Option<serde_json::Value>| Attachment {
            id: id(),
            message_id: m.id.clone(),
            filename: "x.exe".into(),
            content_type: "application/octet-stream".into(),
            size: 1,
            sha256: sha.clone(),
            storage_key: format!("k/{}", id()),
            token_hash: format!("th-{}", id()),
            status,
            threat_name: threat.into(),
            verdict_detail: detail,
            attempts: 1,
            created_at: now,
            updated_at: now,
            queued_at: now,
            picked_at: None,
            picked_count: 0,
            analyzed_at: Some(now),
            expires_at: now + Duration::days(1),
            download_count: 0,
            last_downloaded_at: None,
        };
        let blocked = row(
            Status::Malicious,
            BLOCKED_EXTENSION_THREAT,
            Some(serde_json::json!({"reason": BLOCKED_EXTENSION_REASON})),
        );
        let legacy = row(Status::Malicious, BLOCKED_EXTENSION_THREAT, None);
        s.create_message(&m, &[blocked, legacy]).await.unwrap();
        let since = now - Duration::hours(1);
        assert_eq!(
            s.find_reusable_verdict(&sha, since).await.err(),
            Some(StoreError::NotFound)
        );
        // A real (older) analysis of the same bytes is still reusable.
        let mut clean = row(Status::Clean, "", None);
        clean.analyzed_at = Some(now - Duration::minutes(5));
        let m2 = Message {
            id: id(),
            ..m.clone()
        };
        clean.message_id = m2.id.clone();
        let cid = clean.id.clone();
        s.create_message(&m2, &[clean]).await.unwrap();
        assert_eq!(s.find_reusable_verdict(&sha, since).await.unwrap().id, cid);
    }

    pub(crate) async fn hold_announcement(s: std::sync::Arc<dyn Store>) {
        let event = |hold: &str| crate::model::DlpEvent {
            id: id(),
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@y".into()],
            subject: "s".into(),
            action: "hold".into(),
            severity: "high".into(),
            findings: None,
            hold_id: hold.into(),
            at: Utc::now(),
        };
        let h = hold(&id(), Utc::now(), Duration::hours(3));
        s.create_hold(&h).await.unwrap();
        assert!(!s.hold_announced(&h.id).await.unwrap());
        // Concurrent callers: one wins, and its token is the hold's.
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let (s, ev, token) = (s.clone(), event(&h.id), format!("t-{}", id()));
                tokio::spawn(async move {
                    let won = s.announce_hold(&ev.hold_id, &token, &ev).await.unwrap();
                    won.then_some((token, ev.id))
                })
            })
            .collect();
        let mut won = Vec::new();
        for t in tasks {
            won.extend(t.await.unwrap());
        }
        assert_eq!(won.len(), 1);
        assert_eq!(s.get_hold(&h.id).await.unwrap().token_hash.trim(), won[0].0);
        assert!(s.hold_announced(&h.id).await.unwrap());
        let evs = s
            .list_dlp_events(EventFilter::default(), 1000, Page::default())
            .await
            .unwrap();
        let evs: Vec<_> = evs.iter().filter(|e| e.hold_id == h.id).collect();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].id, won[0].1);
        // A decided hold is not announced, and an unknown one is an error.
        let done = hold(&id(), Utc::now(), Duration::hours(3));
        s.create_hold(&done).await.unwrap();
        for hid in [&h.id, &done.id] {
            s.decide_hold(hid, HoldStatus::Rejected, "test", "", Utc::now())
                .await
                .unwrap();
        }
        assert!(!s
            .announce_hold(&done.id, "t", &event(&done.id))
            .await
            .unwrap());
        assert!(!s.hold_announced(&done.id).await.unwrap());
        assert_ne!(s.get_hold(&done.id).await.unwrap().token_hash.trim(), "t");
        let missing = id();
        assert_eq!(
            s.announce_hold(&missing, "t", &event(&missing)).await,
            Err(StoreError::NotFound)
        );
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
