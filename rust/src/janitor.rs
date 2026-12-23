//! Background workers and adapters that tie the services together. Port of the
//! Go `Service.ResultHandler`/`ApplyVerdict`, `Service.Janitor`/`SweepOnce`,
//! the outbound hold janitor, `notify.SMTPSender`, and the release path of the
//! DLP review (a released hold is relayed to the outbound next hop).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use chrono::{DateTime, Utc};

use crate::metrics::Metrics;
use crate::model::{Attachment, HoldStatus, Job, JobObject, Status, Verdict};
use crate::queue::{HandlerError, Priority, Queue, ResultHandler};
use crate::smtpclient::Options as SmtpOptions;
use crate::storage::Storage;
use crate::store::{Store, StoreError};

const MAX_DETAIL_BYTES: usize = 64 << 10;

/// Strips control characters and truncates to 256 bytes on a char boundary.
pub fn sanitize_threat_name(s: &str) -> String {
    let mut out: String = s.chars().filter(|&c| !(c < ' ' || c == '\u{7f}')).collect();
    if out.len() > 256 {
        let mut i = 256;
        while !out.is_char_boundary(i) {
            i -= 1;
        }
        out.truncate(i);
    }
    out
}

/// Sends a plain UTF-8 notice mail via the upstream relay.
pub struct SmtpMailer {
    opts: SmtpOptions,
    from: String,
    display_name: String,
}

impl SmtpMailer {
    pub fn new(opts: SmtpOptions, from: &str, display_name: &str) -> Self {
        SmtpMailer {
            opts,
            from: from.to_string(),
            display_name: display_name.to_string(),
        }
    }

    /// Builds the RFC 5322 message (base64 UTF-8 body, RFC 2047 subject).
    pub fn build(&self, to: &[String], subject: &str, body: &str, now: DateTime<Utc>) -> Vec<u8> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let enc = encoded_words;
        let domain = self
            .from
            .rsplit_once('@')
            .map(|(_, d)| d)
            .unwrap_or("localhost");
        let from = if self.display_name.is_empty() {
            format!("<{}>", self.from)
        } else {
            format!("{} <{}>", enc(&self.display_name), self.from)
        };
        let body = b64.encode(body.replace("\r\n", "\n").replace('\n', "\r\n"));
        let wrapped: Vec<&str> = body
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "From: {from}\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <{}@{domain}>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\nAuto-Submitted: auto-generated\r\n\r\n{}\r\n",
            to.join(", ").replace(['\r', '\n'], " "),
            enc(subject),
            now.format("%a, %d %b %Y %H:%M:%S +0000"),
            uuid::Uuid::new_v4(),
            wrapped.join("\r\n")
        )
        .into_bytes()
    }

    pub async fn send_to(&self, to: &[String], subject: &str, body: &str) -> Result<(), String> {
        if self.from.is_empty() {
            return Err("mailer: no sender address configured".into());
        }
        let to = valid_recipients(to)?;
        let msg = self.build(&to, subject, body, Utc::now());
        crate::smtpclient::send(&self.opts, &self.from, &to, &msg)
            .await
            .map_err(|e| e.to_string())
    }
}

/// `s` as RFC 2047 encoded words of at most 75 characters, folded.
fn encoded_words(s: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut out = String::new();
    let mut rest = s;
    loop {
        let mut n = rest.len().min(45);
        while !rest.is_char_boundary(n) {
            n -= 1;
        }
        out.push_str(&format!("=?UTF-8?B?{}?=", b64.encode(&rest[..n])));
        rest = &rest[n..];
        if rest.is_empty() {
            return out;
        }
        out.push_str("\r\n ");
    }
}

/// Drops (and logs) recipients that are not valid mailboxes, so one bad
/// address does not sink a whole notice; errors when none remain.
fn valid_recipients(to: &[String]) -> Result<Vec<String>, String> {
    let (ok, bad): (Vec<String>, Vec<String>) = to
        .iter()
        .cloned()
        .partition(|t| crate::mailbox::valid_mailbox(t));
    if !bad.is_empty() {
        tracing::warn!(
            skipped = ?bad,
            "notice: skipping recipients that are not plain mailboxes"
        );
    }
    if ok.is_empty() {
        return Err("mailer: no valid recipient address".into());
    }
    Ok(ok)
}

#[async_trait]
impl crate::portal::Mailer for SmtpMailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), String> {
        self.send_to(&[to.to_string()], subject, body).await
    }
}

/// Default time a message's verdict notice waits for the verdicts of its
/// other attachments before it is sent with what has landed.
pub const NOTICE_WINDOW: Duration = Duration::from_secs(30);

/// Pending batches kept in memory; beyond this, notices are sent at once.
const NOTICE_MAX_BATCHES: usize = 10_000;

/// Attachment lines listed per notice.
const NOTICE_MAX_LINES: usize = 50;

/// One attachment's final verdict, waiting to be reported.
#[derive(Clone, Debug)]
struct NoticeItem {
    filename: String,
    status: Status,
    threat: String,
}

/// Verdicts of one message collected for a single notice.
struct NoticeBatch {
    subject: String,
    rcpt: Vec<String>,
    /// Verdicts expected before the notice is sent early (attachments of
    /// the message; blocked ones never get a verdict, so the window flushes).
    expected: usize,
    items: Vec<NoticeItem>,
}

/// Applies analyzer verdicts (queue consumer), optionally notifying the
/// original recipients once final CLEAN/MALICIOUS verdicts land: one notice
/// per message summarizing its attachments, sent when every attachment has a
/// verdict or after a short window, whichever comes first.
pub struct VerdictHandler {
    store: Arc<dyn Store>,
    metrics: Arc<Metrics>,
    notifier: Option<Arc<SmtpMailer>>,
    webhook: Option<Arc<crate::webhook::Notifier>>,
    window: Duration,
    batches: Arc<std::sync::Mutex<std::collections::HashMap<String, NoticeBatch>>>,
}

/// The `inbound_verdict` security event for a MALICIOUS attachment.
fn malicious_event(
    attachment_id: &str,
    threat: &str,
    m: Option<&crate::model::Message>,
) -> crate::webhook::Event {
    crate::webhook::Event {
        kind: "inbound_verdict".into(),
        at: Some(Utc::now()),
        status: "MALICIOUS".into(),
        threat: threat.to_string(),
        attachment: attachment_id.to_string(),
        mail_from: m.map(|m| m.mail_from.clone()).unwrap_or_default(),
        rcpt_to: m.map(|m| m.rcpt_to.clone()).unwrap_or_default(),
        subject: m.map(|m| m.subject.clone()).unwrap_or_default(),
        ..Default::default()
    }
}

impl VerdictHandler {
    pub fn new(store: Arc<dyn Store>, metrics: Arc<Metrics>) -> Self {
        VerdictHandler {
            store,
            metrics,
            notifier: None,
            webhook: None,
            window: NOTICE_WINDOW,
            batches: Arc::default(),
        }
    }

    /// Posts an `inbound_verdict` security event for every MALICIOUS verdict.
    pub fn with_webhook(mut self, w: Option<Arc<crate::webhook::Notifier>>) -> Self {
        self.webhook = w;
        self
    }

    pub fn with_notifier(mut self, n: Arc<SmtpMailer>) -> Self {
        self.notifier = Some(n);
        self
    }

    /// Sets how long a message's notice waits for its other verdicts.
    pub fn with_notice_window(mut self, d: Duration) -> Self {
        self.window = d;
        self
    }

    /// Attaches a notifier built by `make` when `enabled`.
    pub fn with_notifier_opt(self, enabled: bool, make: impl FnOnce() -> Arc<SmtpMailer>) -> Self {
        if enabled {
            self.with_notifier(make())
        } else {
            self
        }
    }

    /// Validates and records a verdict.
    pub async fn apply(&self, v: &Verdict) -> Result<(), HandlerError> {
        if uuid::Uuid::parse_str(&v.attachment_id).is_err() {
            return Err(HandlerError::Permanent("bad attachment_id".into()));
        }
        if !matches!(v.status, Status::Clean | Status::Malicious | Status::Error) {
            return Err(HandlerError::Permanent(
                "status must be CLEAN, MALICIOUS or ERROR".into(),
            ));
        }
        if let Some(d) = &v.detail {
            if serde_json::to_vec(d).map(|b| b.len()).unwrap_or(0) > MAX_DETAIL_BYTES {
                return Err(HandlerError::Permanent("detail too large".into()));
            }
        }
        let threat = sanitize_threat_name(&v.threat_name);
        match self
            .store
            .set_verdict(
                &v.attachment_id,
                v.status,
                &threat,
                v.detail.clone(),
                Utc::now(),
            )
            .await
        {
            Ok(()) => {
                let label = format!("{:?}", v.status).to_lowercase();
                self.metrics.verdicts.with_label_values(&[&label]).inc();
                tracing::info!(
                    attachment = v.attachment_id,
                    status = v.status.as_str(),
                    threat,
                    "verdict applied"
                );
                self.after_verdict(v, &threat).await;
                Ok(())
            }
            Err(StoreError::Conflict) => {
                tracing::info!(
                    attachment = v.attachment_id,
                    "verdict ignored (already decided)"
                );
                Ok(())
            }
            Err(StoreError::NotFound) => Err(HandlerError::Permanent("unknown attachment".into())),
            Err(e) => Err(HandlerError::Transient(e.to_string())),
        }
    }

    /// Posts the `inbound_verdict` security event for a MALICIOUS verdict
    /// recorded without analysis (copied from an identical attachment by
    /// verdict reuse). No recipient notice: the relayed message already
    /// carries the verdict in its banner. The attachment and its message
    /// must already be stored. Returns whether the event was queued.
    pub async fn announce_reused_malicious(&self, attachment_id: &str, threat: &str) -> bool {
        let Some(w) = self.webhook.clone() else {
            return false;
        };
        let m = match self.store.get_attachment(attachment_id).await {
            Ok(a) => self.store.get_message(&a.message_id).await.ok(),
            Err(_) => None,
        };
        w.send(malicious_event(attachment_id, threat, m.as_ref()))
    }

    async fn after_verdict(&self, v: &Verdict, threat: &str) {
        let webhook = self
            .webhook
            .clone()
            .filter(|_| v.status == Status::Malicious);
        if self.notifier.is_none() && webhook.is_none() {
            return;
        }
        if !matches!(v.status, Status::Clean | Status::Malicious) {
            return;
        }
        // One best-effort lookup enriches both the webhook and the notice.
        let a = self.store.get_attachment(&v.attachment_id).await.ok();
        let m = match &a {
            Some(a) => self.store.get_message(&a.message_id).await.ok(),
            None => None,
        };
        if let Some(w) = webhook {
            w.send(malicious_event(&v.attachment_id, threat, m.as_ref()));
        }
        let Some(notifier) = self.notifier.clone() else {
            return;
        };
        let (Some(a), Some(m)) = (a, m) else {
            return;
        };
        if m.rcpt_to.is_empty() {
            return;
        }
        let item = NoticeItem {
            filename: a.filename,
            status: v.status,
            threat: threat.to_string(),
        };
        let (ready, start_timer) = {
            let mut b = self.batches.lock().unwrap_or_else(|e| e.into_inner());
            let new = !b.contains_key(&m.id);
            if new && b.len() >= NOTICE_MAX_BATCHES {
                // Too many open batches: report this verdict on its own.
                let one = NoticeBatch {
                    subject: m.subject,
                    rcpt: m.rcpt_to,
                    expected: 1,
                    items: vec![item],
                };
                (Some(one), false)
            } else {
                let e = b.entry(m.id.clone()).or_insert_with(|| NoticeBatch {
                    subject: m.subject,
                    rcpt: m.rcpt_to,
                    expected: usize::try_from(m.attachment_count).unwrap_or(1).max(1),
                    items: Vec::new(),
                });
                e.items.push(item);
                if e.items.len() >= e.expected {
                    (b.remove(&m.id), false)
                } else {
                    (None, new)
                }
            }
        };
        if let Some(batch) = ready {
            spawn_notice(notifier, batch);
        } else if start_timer {
            let (batches, id, window) = (self.batches.clone(), m.id, self.window);
            tokio::spawn(async move {
                tokio::time::sleep(window).await;
                let batch = batches
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
                if let Some(batch) = batch {
                    send_notice(notifier, batch).await;
                }
            });
        }
    }

    /// Sends the notices still waiting for other verdicts (shutdown).
    pub fn flush_notices(&self) {
        let Some(n) = &self.notifier else { return };
        let batches = std::mem::take(&mut *self.batches.lock().unwrap_or_else(|e| e.into_inner()));
        for b in batches.into_values() {
            spawn_notice(n.clone(), b);
        }
    }
}

/// [`send_notice`] in the background, counted from now on.
fn spawn_notice(n: Arc<SmtpMailer>, b: NoticeBatch) {
    let inflight = crate::shutdown::notices().enter();
    tokio::spawn(async move {
        let _inflight = inflight;
        send_notice(n, b).await;
    });
}

/// Renders one message's verdict summary (subject, body).
fn render_notice(b: &NoticeBatch) -> (String, String) {
    let blocked = b
        .items
        .iter()
        .filter(|i| i.status == Status::Malicious)
        .count();
    let subj = if blocked > 0 {
        "[보안] 첨부파일이 차단되었습니다"
    } else {
        "[보안] 첨부파일 검사 완료"
    };
    let mut body = format!(
        "받으신 메일({:?})의 첨부파일 {}개에 대한 보안 검사 결과입니다.\n\n",
        b.subject,
        b.items.len()
    );
    for i in b.items.iter().take(NOTICE_MAX_LINES) {
        if i.status == Status::Malicious {
            body.push_str(&format!(
                " - {}: 차단됨 (위협: {})\n",
                i.filename,
                if i.threat.is_empty() {
                    "탐지"
                } else {
                    &i.threat
                }
            ));
        } else {
            body.push_str(&format!(" - {}: 검사 통과\n", i.filename));
        }
    }
    if b.items.len() > NOTICE_MAX_LINES {
        body.push_str(&format!(" - 외 {}개\n", b.items.len() - NOTICE_MAX_LINES));
    }
    body.push('\n');
    if blocked > 0 {
        body.push_str("차단된 파일은 내려받을 수 없습니다. 문의는 보안 담당자에게 연락하세요.\n");
    }
    if blocked < b.items.len() {
        body.push_str(
            "검사를 통과한 파일은 원본 메일 본문의 다운로드 링크에서 받으실 수 있습니다.\n",
        );
    }
    (subj.to_string(), body)
}

/// Sends a batch's notice to its recipients, a message for each: the envelope
/// also holds the Bcc recipients, whom the others must not learn of.
async fn send_notice(n: Arc<SmtpMailer>, b: NoticeBatch) {
    let _inflight = crate::shutdown::notices().enter();
    let (subj, body) = render_notice(&b);
    let mut rcpt = b.rcpt;
    rcpt.sort_by_key(|r| r.to_ascii_lowercase());
    rcpt.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    for r in &rcpt {
        if let Err(e) = n.send_to(std::slice::from_ref(r), &subj, &body).await {
            tracing::warn!(err = e, "verdict notice send failed");
        }
    }
}

#[async_trait]
impl ResultHandler for VerdictHandler {
    async fn handle(&self, v: &Verdict) -> Result<(), HandlerError> {
        self.apply(v).await
    }
}

/// Periodic maintenance: re-queue stalled analyses (giving up after
/// `max_attempts`), delete expired attachments, expire undecided DLP holds and
/// prune old audit events.
pub struct Janitor {
    pub store: Arc<dyn Store>,
    pub storage: Arc<dyn Storage>,
    pub queue: Arc<dyn Queue>,
    pub analysis_timeout: Duration,
    pub max_attempts: i32,
    pub audit_retention: Option<Duration>,
    /// Internal API base advertised in re-queued jobs (see [`job_for`]).
    pub advertise_url: String,
    /// Tells the sender/admins when an undecided DLP hold expires.
    pub hold_notifier: Option<Arc<crate::notify::Notifier>>,
    /// Counts failed re-queues (`secmail_enqueue_failures_total`),
    /// analyses given up on (`secmail_verdicts_total{status="error"}`) and
    /// expired holds (`secmail_holds_total`).
    pub metrics: Option<Arc<Metrics>>,
}

/// The admin action for an ERROR attachment: back to PENDING with a fresh
/// attempt budget, and queued again.
pub struct Reanalyzer {
    pub store: Arc<dyn Store>,
    pub storage: Arc<dyn Storage>,
    pub queue: Arc<dyn Queue>,
    pub metrics: Arc<Metrics>,
    pub advertise_url: String,
}

impl Reanalyzer {
    /// `Conflict` if the attachment is not ERROR.
    pub async fn reanalyze(&self, id: &str) -> Result<(), StoreError> {
        self.store.reanalyze(id, Utc::now()).await?;
        let a = self.store.get_attachment(id).await?;
        tracing::info!(attachment = %id, "attachment re-analysis requested");
        let job = job_for(&a, self.storage.as_ref(), &self.advertise_url);
        enqueue_initial(
            self.store.as_ref(),
            self.queue.as_ref(),
            &self.metrics,
            job,
            a.queued_at,
            "reanalyze",
        )
        .await;
        Ok(())
    }
}

/// Queues the first job of an attachment recorded as PENDING with one attempt.
/// When the queue refuses it the attempt is given back, so the next sweep
/// queues it instead of waiting for it to look stale.
pub async fn enqueue_initial(
    store: &dyn Store,
    queue: &dyn Queue,
    metrics: &Metrics,
    job: Job,
    queued_at: DateTime<Utc>,
    source: &str,
) {
    let id = job.attachment_id.clone();
    let Err(e) = queue.enqueue(job, Priority::High).await else {
        return;
    };
    metrics.enqueue_failures.with_label_values(&[source]).inc();
    tracing::error!(attachment = %id, err = %e, source, "enqueue failed; janitor will retry");
    match store.mark_not_queued(&id, queued_at).await {
        Ok(()) | Err(StoreError::Conflict) => {}
        Err(e) => tracing::error!(attachment = %id, err = %e, "mark not queued"),
    }
}

/// How old an unfinished upload (left by a crash) is before it is removed, and
/// how often they are looked for.
const STALE_UPLOAD: Duration = Duration::from_secs(24 * 3600);

/// Builds the analysis job for an attachment (analyzer contract). With an
/// `advertise_url` (the internal API base the analyzer reaches) the job
/// carries `content_url`/`verdict_url`; the bundled analyzer needs both.
pub fn job_for(a: &Attachment, storage: &dyn Storage, advertise_url: &str) -> Job {
    let base = advertise_url.trim_end_matches('/');
    let (content_url, verdict_url) = if base.is_empty() {
        (String::new(), String::new())
    } else {
        (
            format!("{base}/internal/v1/attachments/{}/content", a.id),
            format!("{base}/internal/v1/attachments/{}/verdict", a.id),
        )
    };
    Job {
        version: 1,
        attachment_id: a.id.clone(),
        message_id: a.message_id.clone(),
        filename: a.filename.clone(),
        content_type: a.content_type.clone(),
        size: a.size,
        sha256: a.sha256.clone(),
        storage: JobObject {
            kind: storage.kind().to_string(),
            bucket: storage.bucket().to_string(),
            key: a.storage_key.clone(),
        },
        content_url,
        verdict_url,
        attempt: a.attempts,
        enqueued_at: Utc::now(),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepStats {
    pub requeued: usize,
    /// Stalled analyses whose job was never picked up since it was queued
    /// (still waiting in a backlog): the attempt is counted, no duplicate
    /// job is enqueued.
    pub waiting: usize,
    pub gave_up: usize,
    /// Re-queues that failed (queue unreachable): no attempt was consumed,
    /// the next sweep tries again.
    pub enqueue_failed: usize,
    pub expired: usize,
    pub holds_expired: usize,
    /// Abandoned releases put back to HELD / flagged as possibly delivered.
    pub releases_reopened: usize,
    pub releases_flagged: usize,
    pub pruned: i64,
    /// Store listings that failed this sweep (each is logged).
    pub errors: usize,
}

impl Janitor {
    pub async fn sweep_once(&self, now: DateTime<Utc>) -> SweepStats {
        let mut st = SweepStats::default();
        let timeout = chrono::Duration::from_std(self.analysis_timeout)
            .unwrap_or(chrono::Duration::minutes(10));
        // Crash-loop bound: an analyzer that keeps fetching the content
        // without ever answering keeps the attachment fresh (never stale).
        // Each fetch is counted; once there are more fetches than attempts
        // allowed the attachment is listed whatever its activity, and given
        // up on (as is a stale one fetched `max_attempts` times). Counting
        // fetches rather than time since creation means a backlog (one early
        // pick, then hours in the queue) does not end in ERROR.
        let max_attempts = self.max_attempts.max(1);
        let stale = self
            .store
            .list_stale_pending(now - timeout, max_attempts, 500)
            .await
            .unwrap_or_else(|e| {
                tracing::error!(err = %e, "janitor: list stale");
                st.errors += 1;
                Vec::new()
            });
        for mut a in stale {
            if a.attempts >= self.max_attempts || a.picked_count >= max_attempts {
                // Marked as a timeout: a late CLEAN/MALICIOUS verdict from
                // a backlogged analyzer still replaces it.
                let detail = serde_json::json!({
                    "reason": "analysis timeout",
                    (crate::store::TIMED_OUT): true,
                    "attempts": a.attempts,
                    "picks": a.picked_count,
                });
                match self
                    .store
                    .set_verdict(&a.id, Status::Error, "analysis timeout", Some(detail), now)
                    .await
                {
                    Ok(()) => {
                        st.gave_up += 1;
                        if let Some(m) = &self.metrics {
                            m.verdicts.with_label_values(&["error"]).inc();
                        }
                        tracing::warn!(attachment = %a.id, attempts = a.attempts, "janitor: analysis gave up");
                    }
                    Err(StoreError::Conflict) => {} // a verdict arrived
                    Err(e) => {
                        tracing::error!(attachment = %a.id, err = %e, "janitor: mark error")
                    }
                }
                continue;
            }
            // Only enqueue another job when the last one was demonstrably
            // taken (content fetched since it was queued: the analysis
            // stalled or crashed), once for the original job in case it was
            // lost (or never queued: ingest enqueue failed), and always for
            // the final attempt (in case the queue lost its data). A job
            // never picked up otherwise is still in the backlog; more copies
            // would only pile up behind it, so only the attempt is counted.
            let picked = a.picked_at.is_some_and(|p| p >= a.queued_at);
            let first = a.attempts <= 1;
            let last = a.attempts + 1 >= self.max_attempts;
            if !picked && !first && !last {
                match self.store.mark_requeued(&a.id, a.queued_at, now).await {
                    Ok(()) => st.waiting += 1,
                    Err(StoreError::Conflict) => {}
                    Err(e) => tracing::error!(attachment = %a.id, err = %e, "janitor: requeue"),
                }
                continue;
            }
            // Enqueue first, then count the attempt: when the queue is down
            // the attempt is not consumed and the next sweep tries again.
            a.attempts += 1;
            if let Err(e) = self
                .queue
                .enqueue(
                    job_for(&a, self.storage.as_ref(), &self.advertise_url),
                    Priority::Normal,
                )
                .await
            {
                tracing::error!(attachment = %a.id, err = %e, "janitor: enqueue failed; retrying next sweep");
                st.enqueue_failed += 1;
                if let Some(m) = &self.metrics {
                    m.enqueue_failures.with_label_values(&["janitor"]).inc();
                }
                continue;
            }
            match self.store.mark_requeued(&a.id, a.queued_at, now).await {
                Ok(()) => st.requeued += 1,
                // A verdict landed since the listing: the extra job's result
                // is ignored.
                Err(StoreError::Conflict) => {}
                Err(e) => tracing::error!(attachment = %a.id, err = %e, "janitor: requeue"),
            }
        }
        let expired = self.store.list_expired(now, 500).await.unwrap_or_else(|e| {
            tracing::error!(err = %e, "janitor: list expired");
            st.errors += 1;
            Vec::new()
        });
        for a in expired {
            if let Err(e) = self.storage.delete(&a.storage_key).await {
                tracing::error!(attachment = %a.id, err = %e, "janitor: delete object");
                continue;
            }
            match self.store.mark_expired(&a.id, now).await {
                Ok(_) => st.expired += 1,
                Err(e) => {
                    tracing::error!(attachment = %a.id, err = %e, "janitor: mark expired")
                }
            }
        }
        self.recover_stale_releases(now, &mut st).await;
        let holds = self
            .store
            .list_expired_holds(now, 500)
            .await
            .unwrap_or_else(|e| {
                tracing::error!(err = %e, "janitor: list expired holds");
                st.errors += 1;
                Vec::new()
            });
        for h in holds {
            let done = self
                .store
                .decide_hold(&h.id, HoldStatus::Expired, "system", "검토 기한 만료", now)
                .await;
            match done {
                Ok(_) => {}
                // Decided in the meantime.
                Err(StoreError::Conflict | StoreError::NotFound) => continue,
                Err(e) => {
                    tracing::error!(hold = h.id, err = %e, "expire hold");
                    continue;
                }
            }
            let _ = self.storage.delete(&h.storage_key).await;
            st.holds_expired += 1;
            count_hold(&self.metrics, "expired");
            tracing::info!(
                hold = h.id,
                status = "EXPIRED",
                by = "system",
                "hold closed"
            );
            if let Some(n) = &self.hold_notifier {
                n.hold_expired(&h);
            }
        }
        if let Some(r) = self.audit_retention.filter(|d| !d.is_zero()) {
            let cutoff = now - chrono::Duration::from_std(r).unwrap_or(chrono::Duration::days(365));
            match self.store.prune_audit_events(cutoff).await {
                Ok(n) => {
                    st.pruned = n;
                    if n > 0 {
                        let older_than = crate::logging::nanos(r);
                        tracing::info!(rows = n, older_than, "janitor: pruned audit events");
                    }
                }
                Err(e) => tracing::error!(err = %e, "janitor: prune audit events"),
            }
        }
        st
    }

    /// Finds releases abandoned halfway (the process died between claiming a
    /// hold and recording the relay's outcome): one not yet handed to the
    /// next hop is reopened for another approval; one that may have reached
    /// it is flagged [`RELAY_UNKNOWN`] (stored copy kept) for follow-up.
    async fn recover_stale_releases(&self, now: DateTime<Utc>, st: &mut SweepStats) {
        let before = now
            - chrono::Duration::from_std(STALE_RELEASE_AFTER).unwrap_or(chrono::Duration::hours(1));
        let (reopened, flagged) = match self
            .store
            .recover_stale_releases(before, RELAY_UNKNOWN)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(err = %e, "recover stale releases");
                st.errors += 1;
                return;
            }
        };
        for hold in reopened {
            st.releases_reopened += 1;
            count_hold(&self.metrics, "release_reopened");
            tracing::warn!(hold, "abandoned release reopened");
        }
        for hold in flagged {
            st.releases_flagged += 1;
            count_hold(&self.metrics, "relay_unknown");
            tracing::error!(hold, "abandoned release flagged: relay result unknown");
        }
    }

    /// Sweeps every `interval` until `shutdown` turns true.
    pub async fn run(self, interval: Duration, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let interval = if interval.is_zero() {
            Duration::from_secs(60)
        } else {
            interval
        };
        let mut uploads = std::time::UNIX_EPOCH; // when to look for unfinished ones
        loop {
            self.sweep_once(Utc::now()).await;
            let now = std::time::SystemTime::now();
            if now >= uploads {
                uploads = now + STALE_UPLOAD;
                match self.storage.remove_stale_uploads(now - STALE_UPLOAD).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(files = n, "janitor: removed unfinished uploads"),
                    Err(e) => tracing::error!(err = %e, "janitor: unfinished uploads"),
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                r = shutdown.changed() => { if r.is_err() || *shutdown.borrow() { return; } }
            }
        }
    }
}

/// Counts a DLP hold event (`secmail_holds_total`, labels as in the Go
/// gateway).
fn count_hold(metrics: &Option<Arc<Metrics>>, event: &str) {
    if let Some(m) = metrics {
        m.holds.with_label_values(&[event]).inc();
    }
}

/// Reason recorded on a RELEASED hold whose relay may or may not have landed.
pub const RELAY_UNKNOWN: &str = "relay result unknown";

/// Outcome of relaying one message.
#[derive(Debug)]
pub enum RelayOutcome {
    /// Accepted for at least one recipient; `refused` lists the recipients
    /// the next hop refused for good (5xx) at RCPT ("addr (reply)"), which
    /// were not sent to.
    Delivered { refused: Vec<String> },
    /// Failed before the next hop could have accepted the message.
    NotSent(String),
    /// Failed after the whole message was handed over, without a definite
    /// reply: the next hop may have accepted (and will deliver) it.
    Unknown(String),
}

/// Relays a message by `deadline`, classifying failures by whether it may
/// have been accepted. A recipient refused for good (5xx) at RCPT is skipped
/// and reported, and the message goes to the others. When none is accepted,
/// or one is refused temporarily (4xx), nothing is sent to anyone: the hold
/// can be released again for all of them, while that recipient's mail would
/// be lost if the others got theirs. QUIT errors are ignored (the message was
/// already accepted).
pub async fn relay(
    opts: &SmtpOptions,
    from: &str,
    to: &[String],
    msg: &[u8],
    deadline: tokio::time::Instant,
) -> RelayOutcome {
    use crate::smtpclient::{Client, Error};
    let mut c = match tokio::time::timeout_at(deadline, Client::dial(opts)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return RelayOutcome::NotSent(e.to_string()),
        Err(_) => return RelayOutcome::NotSent("connecting took too long".into()),
    };
    c.set_deadline(deadline);
    let utf8 = !from.is_ascii() || !to.iter().all(|t| t.is_ascii());
    if let Err(e) = c.mail(from, utf8).await {
        return RelayOutcome::NotSent(e.to_string());
    }
    let mut refused = Vec::new();
    for t in to {
        match c.rcpt(t).await {
            Ok(()) => {}
            Err(
                e @ Error::Smtp {
                    code: 500..=599, ..
                },
            ) => refused.push(format!("{t} ({e})")),
            Err(e) => {
                if !e.connection_lost() {
                    let _ = c.quit().await;
                }
                return RelayOutcome::NotSent(format!("{t}: {e}"));
            }
        }
    }
    if refused.len() == to.len() {
        let _ = c.quit().await;
        return RelayOutcome::NotSent(format!("all recipients refused: {}", refused.join("; ")));
    }
    match c.data(msg).await {
        Ok(()) => {
            let _ = c.quit().await;
            RelayOutcome::Delivered { refused }
        }
        Err(Error::Unknown(e)) => RelayOutcome::Unknown(e),
        Err(e) => RelayOutcome::NotSent(e.to_string()),
    }
}

/// Prefix of the reason recorded on a released hold some of whose recipients
/// the next hop refused.
pub const RELEASED_WITH_FAILURES: &str = "released with failures";
/// Longest such reason (bytes).
const MAX_FAILURES_REASON: usize = 1000;

/// Bound on one release relay (connect through the final reply); at its end
/// the connection is closed. Well above the next-hop client's own timeouts
/// for a normal delivery.
pub const RELEASE_RELAY_TIMEOUT: Duration = Duration::from_secs(8 * 60);
/// Bound on marking a claimed hold "relaying".
const RELEASE_MARK_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// Bound on recording the relay's outcome.
const RELEASE_RECORD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a release may stay marked in flight before the janitor treats it
/// as abandoned. Longer than a live release can take, so one in progress is
/// never flagged or reopened.
pub const STALE_RELEASE_AFTER: Duration = Duration::from_secs(15 * 60);

/// DLP review decisions that relay a released hold to the outbound next hop.
pub struct RelayHoldReviewer {
    store: Arc<dyn Store>,
    storage: Arc<dyn Storage>,
    next_hop: SmtpOptions,
    relay_timeout: Duration,
    metrics: Option<Arc<Metrics>>,
}

impl RelayHoldReviewer {
    pub fn new(store: Arc<dyn Store>, storage: Arc<dyn Storage>, next_hop: SmtpOptions) -> Self {
        RelayHoldReviewer {
            store,
            storage,
            next_hop,
            relay_timeout: RELEASE_RELAY_TIMEOUT,
            metrics: None,
        }
    }

    /// Counts released and rejected holds (`secmail_holds_total`).
    pub fn with_metrics(mut self, m: Arc<Metrics>) -> Self {
        self.metrics = Some(m);
        self
    }

    /// Overrides [`RELEASE_RELAY_TIMEOUT`].
    pub fn with_relay_timeout(mut self, d: Duration) -> Self {
        self.relay_timeout = d;
        self
    }
}

/// A store call of a release under way, bounded: a store that hangs must not
/// hold up what comes after it.
async fn bounded<T>(
    max: Duration,
    f: impl std::future::Future<Output = Result<T, StoreError>>,
) -> Result<T, StoreError> {
    tokio::time::timeout(max, f)
        .await
        .unwrap_or_else(|_| Err(StoreError::Other("timed out".into())))
}

/// Records the outcome of a claimed (RELEASED) hold's relay.
async fn finish_release(
    store: &dyn Store,
    storage: &dyn Storage,
    hold: &crate::model::Hold,
    by: &str,
    outcome: RelayOutcome,
    metrics: &Option<Arc<Metrics>>,
) -> Result<(), StoreError> {
    let id = hold.id.as_str();
    const RECORD: Duration = RELEASE_RECORD_TIMEOUT;
    match outcome {
        RelayOutcome::Delivered { refused } => {
            let reason = if refused.is_empty() {
                count_hold(metrics, "released");
                tracing::info!(hold = id, by, "hold released");
                String::new()
            } else {
                // Those would fail on every retry: the hold is finished,
                // with the failures recorded and told to the sender.
                count_hold(metrics, "released_partial");
                tracing::warn!(
                    hold = id,
                    by,
                    failed = refused.len(),
                    "hold released with recipient failures"
                );
                crate::portal::truncate(
                    &format!("{RELEASED_WITH_FAILURES}: {}", refused.join("; ")),
                    MAX_FAILURES_REASON,
                )
            };
            match bounded(RECORD, store.set_hold_reason(id, &reason)).await {
                // Only masked findings are kept after delivery.
                Ok(()) => drop(storage.delete(&hold.storage_key).await),
                // Still marked "relaying": the janitor will flag it as
                // possibly delivered, so the stored copy is kept for that.
                Err(e) => tracing::error!(hold = id, err = %e, "record hold relay outcome"),
            }
            Ok(())
        }
        RelayOutcome::NotSent(e) => {
            if let Err(e) = bounded(RECORD, store.reopen_hold(id)).await {
                tracing::error!(hold = id, err = %e, "reopen hold after failed release");
            }
            Err(StoreError::Other(format!("relay released message: {e}")))
        }
        RelayOutcome::Unknown(e) => {
            // The message may already have been accepted: never reopen (a
            // second release would duplicate it). Keep RELEASED, flagged,
            // and keep the stored copy for manual follow-up.
            count_hold(metrics, "relay_unknown");
            tracing::error!(hold = id, err = e, "relay result unknown for released hold");
            if let Err(e) = bounded(RECORD, store.set_hold_reason(id, RELAY_UNKNOWN)).await {
                tracing::error!(hold = id, err = %e, "flag hold relay result unknown");
            }
            Err(StoreError::Other(format!("{RELAY_UNKNOWN}: {e}")))
        }
    }
}

#[async_trait]
impl crate::portal::HoldReviewer for RelayHoldReviewer {
    async fn release(&self, id: &str, by: &str) -> Result<(), StoreError> {
        let h = self.store.get_hold(id).await?;
        if h.status != HoldStatus::Held {
            return Err(StoreError::Conflict);
        }
        let raw = self
            .storage
            .get(&h.storage_key)
            .await
            .map_err(|e| StoreError::Other(format!("load held message: {e}")))?;
        // Claim first so two reviewers cannot both relay; undo on failure.
        // The claim is marked until the relay's outcome is recorded, so one
        // abandoned by a crash is found (Janitor::recover_stale_releases).
        self.store
            .decide_hold(
                id,
                HoldStatus::Released,
                by,
                crate::store::HOLD_RELAY_PENDING,
                Utc::now(),
            )
            .await?;
        // From here the release runs detached, under its own time limits and
        // a graceful-shutdown guard: a dropped HTTP request (client
        // disconnect, handler timeout) cannot leave it half done.
        let (store, storage, next_hop) = (
            self.store.clone(),
            self.storage.clone(),
            self.next_hop.clone(),
        );
        let (by, timeout) = (by.to_string(), self.relay_timeout);
        let metrics = self.metrics.clone();
        let task = tokio::spawn(async move {
            let _inflight = crate::shutdown::global().enter();
            // From here on the next hop may accept the message: a crash must
            // not lead to a reopen (and a second delivery).
            let relaying = store.set_hold_reason(&h.id, crate::store::HOLD_RELAYING);
            let outcome = match bounded(RELEASE_MARK_TIMEOUT, relaying).await {
                Ok(()) => {
                    let deadline = tokio::time::Instant::now() + timeout;
                    relay(&next_hop, &h.mail_from, &h.rcpt_to, &raw, deadline).await
                }
                Err(e) => RelayOutcome::NotSent(e.to_string()),
            };
            finish_release(&*store, &*storage, &h, &by, outcome, &metrics).await
        });
        task.await
            .map_err(|e| StoreError::Other(format!("release task: {e}")))?
    }

    async fn reject(&self, id: &str, by: &str, reason: &str) -> Result<(), StoreError> {
        let h = self.store.get_hold(id).await?;
        self.store
            .decide_hold(id, HoldStatus::Rejected, by, reason, Utc::now())
            .await?;
        let _ = self.storage.delete(&h.storage_key).await;
        count_hold(&self.metrics, "rejected");
        tracing::info!(hold = id, status = "REJECTED", by, "hold closed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Hold;
    use crate::portal::HoldReviewer;
    use crate::storage::Fs;
    use crate::store::Memory;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    async fn deps() -> (Arc<Memory>, Arc<dyn Storage>, Arc<crate::queue::Memory>) {
        let dir = std::env::temp_dir().join(format!("secmail-jan-{}", uuid::Uuid::new_v4()));
        (
            Arc::new(Memory::new()),
            Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap()),
            Arc::new(crate::queue::Memory::new()),
        )
    }

    fn att(id: &str, created: DateTime<Utc>, attempts: i32, expires: DateTime<Utc>) -> Attachment {
        Attachment {
            id: id.into(),
            message_id: "m1".into(),
            filename: "a.pdf".into(),
            content_type: "application/pdf".into(),
            size: 3,
            sha256: "x".into(),
            storage_key: format!("k/{id}"),
            token_hash: format!("t{id}"),
            status: Status::Pending,
            threat_name: String::new(),
            verdict_detail: None,
            attempts,
            created_at: created,
            updated_at: created,
            queued_at: created,
            picked_at: None,
            picked_count: 0,
            analyzed_at: None,
            expires_at: expires,
            download_count: 0,
            last_downloaded_at: None,
        }
    }

    fn msg() -> crate::model::Message {
        crate::model::Message {
            id: "m1".into(),
            message_id: String::new(),
            mail_from: "a@x.org".into(),
            rcpt_to: vec!["b@corp.test".into()],
            subject: "s".into(),
            remote_addr: String::new(),
            received_at: None,
            attachment_count: 2,
        }
    }

    #[tokio::test]
    async fn verdict_handler_classifies() {
        let (store, _s, _q) = deps().await;
        let id = uuid::Uuid::new_v4().to_string();
        let now = Utc::now();
        store
            .create_message(&msg(), &[att(&id, now, 1, now + chrono::Duration::days(1))])
            .await
            .unwrap();
        let h = VerdictHandler::new(store.clone(), Arc::new(Metrics::new()));
        let v = |s: Status| Verdict {
            attachment_id: id.clone(),
            status: s,
            threat_name: "Eicar\u{7}".into(),
            detail: None,
        };
        assert!(matches!(
            h.apply(&v(Status::Pending)).await,
            Err(HandlerError::Permanent(_))
        ));
        h.apply(&v(Status::Malicious)).await.unwrap();
        assert_eq!(
            store.get_attachment(&id).await.unwrap().threat_name,
            "Eicar"
        );
        h.apply(&v(Status::Clean)).await.unwrap(); // duplicate → ignored
        assert_eq!(
            store.get_attachment(&id).await.unwrap().status,
            Status::Malicious
        );
        let unknown = Verdict {
            attachment_id: uuid::Uuid::new_v4().to_string(),
            status: Status::Clean,
            threat_name: String::new(),
            detail: None,
        };
        assert!(matches!(
            h.apply(&unknown).await,
            Err(HandlerError::Permanent(_))
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn malicious_verdict_posts_webhook_event() {
        let (store, _s, _q) = deps().await;
        let (bad, good) = (
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
        );
        let now = Utc::now();
        let far = now + chrono::Duration::days(1);
        store
            .create_message(&msg(), &[att(&bad, now, 1, far), att(&good, now, 1, far)])
            .await
            .unwrap();
        let cap = Arc::new(crate::webhook::Capture::default());
        let h = VerdictHandler::new(store.clone(), Arc::new(Metrics::new()))
            .with_webhook(Some(cap.notifier()));
        let v = |id: &str, s: Status| Verdict {
            attachment_id: id.into(),
            status: s,
            threat_name: "Eicar".into(),
            detail: None,
        };
        h.apply(&v(&good, Status::Clean)).await.unwrap();
        h.apply(&v(&bad, Status::Malicious)).await.unwrap();
        h.apply(&v(&bad, Status::Malicious)).await.unwrap(); // duplicate: no event
        let posts = cap.wait(2).await;
        assert_eq!(posts.len(), 1, "{posts:?}");
        assert_eq!(posts[0]["type"], "inbound_verdict");
        assert_eq!(posts[0]["status"], "MALICIOUS");
        assert_eq!(posts[0]["threat"], "Eicar");
        assert_eq!(posts[0]["attachment"], bad.as_str());
        assert_eq!(posts[0]["mail_from"], msg().mail_from.as_str());
    }

    #[tokio::test]
    async fn sweep_requeues_gives_up_and_expires() {
        let (store, storage, queue) = deps().await;
        let now = Utc::now();
        let old = now - chrono::Duration::hours(1);
        let far = now + chrono::Duration::days(1);
        store
            .create_message(
                &msg(),
                &[
                    att("a1", old, 1, far),
                    att("a2", old, 3, far),
                    att("a3", old, 1, now - chrono::Duration::seconds(1)),
                ],
            )
            .await
            .unwrap();
        storage.put("k/a3", b"zzz").await.unwrap();
        let m = Arc::new(Metrics::new());
        store
            .create_hold(&Hold {
                expires_at: now - chrono::Duration::seconds(1),
                ..hold("x1")
            })
            .await
            .unwrap();
        let j = Janitor {
            store: store.clone(),
            storage: storage.clone(),
            queue: queue.clone(),
            analysis_timeout: Duration::from_secs(600),
            max_attempts: 3,
            audit_retention: None,
            advertise_url: "http://secmail:8081/".into(),
            hold_notifier: None,
            metrics: Some(m.clone()),
        };
        let st = j.sweep_once(now).await;
        assert_eq!(st.gave_up, 1);
        // What SecmailAnalysisErrors watches.
        assert_eq!(m.verdicts.with_label_values(&["error"]).get(), 1);
        assert_eq!(
            store.get_attachment("a2").await.unwrap().status,
            Status::Error
        );
        assert!(st.requeued >= 1);
        let jobs = queue.snapshot();
        let a1 = jobs
            .iter()
            .find(|j| j.attachment_id == "a1" && j.attempt == 2)
            .expect("a1 re-queued");
        assert_eq!(
            a1.content_url,
            "http://secmail:8081/internal/v1/attachments/a1/content"
        );
        assert_eq!(
            a1.verdict_url,
            "http://secmail:8081/internal/v1/attachments/a1/verdict"
        );
        assert_eq!(st.holds_expired, 1);
        assert_eq!(m.holds.with_label_values(&["expired"]).get(), 1);
        assert_eq!(st.expired, 1);
        assert!(storage.get("k/a3").await.is_err());
    }

    /// Minimal SMTP sink recording the DATA payload.
    async fn sink() -> (String, tokio::sync::oneshot::Receiver<Vec<u8>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut c = BufReader::new(s);
            c.write_all(b"220 sink\r\n").await.unwrap();
            let mut tx = Some(tx);
            loop {
                let mut line = String::new();
                if c.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let up = line.to_ascii_uppercase();
                if up.starts_with("DATA") {
                    c.write_all(b"354 go\r\n").await.unwrap();
                    let d = crate::smtpclient::read_data(&mut c, 0).await.unwrap();
                    if let Some(t) = tx.take() {
                        let _ = t.send(d);
                    }
                    c.write_all(b"250 ok\r\n").await.unwrap();
                } else if up.starts_with("QUIT") {
                    c.write_all(b"221 bye\r\n").await.unwrap();
                    break;
                } else {
                    c.write_all(b"250 ok\r\n").await.unwrap();
                }
            }
        });
        (addr, rx)
    }

    fn hold(id: &str) -> Hold {
        let now = Utc::now();
        Hold {
            id: id.into(),
            token_hash: format!("th{id}"),
            mail_from: "alice@corp.test".into(),
            rcpt_to: vec!["ext@partner.example".into()],
            subject: "q".into(),
            storage_key: format!("holds/{id}"),
            size: 10,
            findings: None,
            status: HoldStatus::Held,
            created_at: now,
            expires_at: now + chrono::Duration::days(1),
            decided_at: None,
            decided_by: String::new(),
            reason: String::new(),
        }
    }

    #[tokio::test]
    async fn release_relays_and_failure_reopens() {
        let (store, storage, _q) = deps().await;
        store.create_hold(&hold("h1")).await.unwrap();
        storage
            .put("holds/h1", b"Subject: q\r\n\r\nbody\r\n")
            .await
            .unwrap();
        let (addr, rx) = sink().await;
        let r = RelayHoldReviewer::new(
            store.clone(),
            storage.clone(),
            SmtpOptions {
                addr,
                ..Default::default()
            },
        );
        r.release("h1", "admin@corp.test").await.unwrap();
        assert_eq!(rx.await.unwrap(), b"Subject: q\r\n\r\nbody\r\n");
        assert_eq!(
            store.get_hold("h1").await.unwrap().status,
            HoldStatus::Released
        );
        assert_eq!(r.release("h1", "x").await, Err(StoreError::Conflict));

        // Unreachable next hop: the hold goes back to HELD.
        store.create_hold(&hold("h2")).await.unwrap();
        storage.put("holds/h2", b"x\r\n").await.unwrap();
        let r = RelayHoldReviewer::new(
            store.clone(),
            storage.clone(),
            SmtpOptions {
                addr: "127.0.0.1:1".into(),
                timeout: Duration::from_secs(2),
                ..Default::default()
            },
        );
        assert!(r.release("h2", "admin").await.is_err());
        assert_eq!(store.get_hold("h2").await.unwrap().status, HoldStatus::Held);
        r.reject("h2", "admin", "pii").await.unwrap();
        assert_eq!(
            store.get_hold("h2").await.unwrap().status,
            HoldStatus::Rejected
        );
    }

    /// SMTP sink whose behaviour after the message body is scripted:
    /// `after_data` is the reply to the end of DATA (None: drop the
    /// connection without replying); QUIT is never answered.
    async fn scripted_sink(after_data: Option<&'static str>) -> String {
        scripted_sink_delayed(after_data, Duration::ZERO, None).await
    }

    /// [`scripted_sink`] that waits `delay` before the reply to the end of
    /// DATA and counts received messages in `got`.
    async fn scripted_sink_delayed(
        after_data: Option<&'static str>,
        delay: Duration,
        got: Option<Arc<std::sync::atomic::AtomicUsize>>,
    ) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut c = BufReader::new(s);
            c.write_all(b"220 sink\r\n").await.unwrap();
            loop {
                let mut line = String::new();
                if c.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let up = line.to_ascii_uppercase();
                if up.starts_with("DATA") {
                    c.write_all(b"354 go\r\n").await.unwrap();
                    crate::smtpclient::read_data(&mut c, 0).await.unwrap();
                    if let Some(g) = &got {
                        g.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    tokio::time::sleep(delay).await;
                    match after_data {
                        Some(r) => c.write_all(r.as_bytes()).await.unwrap(),
                        None => return, // accepted? nobody knows
                    }
                } else if up.starts_with("QUIT") {
                    return; // drop without 221
                } else {
                    c.write_all(b"250 ok\r\n").await.unwrap();
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn release_outcomes_after_data() {
        let (store, storage, _q) = deps().await;
        let m = Arc::new(Metrics::new());
        let reviewer = |addr: String| {
            RelayHoldReviewer::new(
                store.clone(),
                storage.clone(),
                SmtpOptions {
                    addr,
                    timeout: Duration::from_secs(5),
                    ..Default::default()
                },
            )
            .with_metrics(m.clone())
        };
        // QUIT error after an accepted message: success.
        store.create_hold(&hold("q1")).await.unwrap();
        storage.put("holds/q1", b"x\r\n").await.unwrap();
        reviewer(scripted_sink(Some("250 queued\r\n")).await)
            .release("q1", "admin")
            .await
            .unwrap();
        assert_eq!(
            store.get_hold("q1").await.unwrap().status,
            HoldStatus::Released
        );
        assert!(storage.get("holds/q1").await.is_err(), "copy deleted");

        // Definite rejection of the message: reopened.
        store.create_hold(&hold("q2")).await.unwrap();
        storage.put("holds/q2", b"x\r\n").await.unwrap();
        assert!(reviewer(scripted_sink(Some("554 no\r\n")).await)
            .release("q2", "admin")
            .await
            .is_err());
        assert_eq!(store.get_hold("q2").await.unwrap().status, HoldStatus::Held);

        // Connection lost after the body: maybe sent -> stays RELEASED.
        store.create_hold(&hold("q3")).await.unwrap();
        storage.put("holds/q3", b"x\r\n").await.unwrap();
        assert!(reviewer(scripted_sink(None).await)
            .release("q3", "admin")
            .await
            .is_err());
        let h = store.get_hold("q3").await.unwrap();
        assert_eq!(h.status, HoldStatus::Released);
        assert_eq!(h.reason, RELAY_UNKNOWN);
        assert!(storage.get("holds/q3").await.is_ok(), "copy kept");

        store.create_hold(&hold("q4")).await.unwrap();
        reviewer(String::new())
            .reject("q4", "admin", "no")
            .await
            .unwrap();
        // Partly refused recipients (the relay is tested on its own).
        let partial = RelayOutcome::Delivered {
            refused: vec!["x@y.z (550)".into()],
        };
        finish_release(
            &*store,
            &*storage,
            &hold("q3"),
            "admin",
            partial,
            &Some(m.clone()),
        )
        .await
        .unwrap();
        for l in ["released", "released_partial", "relay_unknown", "rejected"] {
            assert_eq!(m.holds.with_label_values(&[l]).get(), 1, "{l}");
        }
    }

    /// A claimed release finishes on its own even when the caller (the HTTP
    /// request) is dropped mid-relay; while in flight — and if the process
    /// died then — the hold is marked, never a bare RELEASED.
    #[tokio::test]
    async fn release_survives_dropped_caller_and_is_flagged_in_flight() {
        let (store, storage, _q) = deps().await;
        store.create_hold(&hold("d1")).await.unwrap();
        storage.put("holds/d1", b"x\r\n").await.unwrap();
        let got = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let addr = scripted_sink_delayed(
            Some("250 queued\r\n"),
            Duration::from_millis(500),
            Some(got.clone()),
        )
        .await;
        let r = RelayHoldReviewer::new(
            store.clone(),
            storage.clone(),
            SmtpOptions {
                addr,
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
        );
        // The caller gives up (request dropped) while the relay waits.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), r.release("d1", "admin"))
                .await
                .is_err()
        );
        let h = store.get_hold("d1").await.unwrap();
        assert_eq!(h.status, HoldStatus::Released);
        assert_eq!(
            h.reason,
            crate::store::HOLD_RELAYING,
            "marked while in flight"
        );
        // ...and the relay still completes and records its outcome.
        let mut done = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if storage.get("holds/d1").await.is_err() {
                done = true;
                break;
            }
        }
        assert!(done, "release finished after the caller was dropped");
        let h = store.get_hold("d1").await.unwrap();
        assert_eq!(h.status, HoldStatus::Released);
        assert_eq!(h.reason, "", "outcome recorded");
        assert_eq!(got.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// TestReleaseAllRefusedOrTemporaryReopens, and a relay cut off before
    /// the message was handed over: nothing was sent, so it is reopened.
    #[tokio::test]
    async fn release_with_a_temporary_refusal_sends_to_nobody() {
        let (store, storage, _q) = deps().await;
        let (addr, mut rx) = multi_sink().await;
        let reviewer = |addr: String| {
            RelayHoldReviewer::new(
                store.clone(),
                storage.clone(),
                SmtpOptions {
                    addr,
                    timeout: Duration::from_secs(5),
                    ..Default::default()
                },
            )
        };
        let r = reviewer(addr);
        for (id, rcpt) in [
            ("r1", ["bad1@partner.example", "bad2@partner.example"]),
            ("r2", ["ok@partner.example", "later@partner.example"]),
            ("r3", ["bad@partner.example", "later@partner.example"]),
        ] {
            let mut h = hold(id);
            h.rcpt_to = rcpt.map(String::from).to_vec();
            store.create_hold(&h).await.unwrap();
            storage.put(&format!("holds/{id}"), b"x\r\n").await.unwrap();
            assert!(r.release(id, "admin").await.is_err(), "{id}");
            let h = store.get_hold(id).await.unwrap();
            assert_eq!((h.status, &h.reason[..]), (HoldStatus::Held, ""), "{id}");
            assert!(storage.get(&format!("holds/{id}")).await.is_ok(), "{id}");
        }
        assert!(rx.try_recv().is_err(), "nothing sent");
        // A next hop that never says a word.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent = l.local_addr().unwrap().to_string();
        let r = reviewer(silent).with_relay_timeout(Duration::from_millis(200));
        assert!(r.release("r1", "admin").await.is_err());
        assert_eq!(store.get_hold("r1").await.unwrap().status, HoldStatus::Held);
    }

    /// TestJanitorRecoversAbandonedReleases: with rows the Go gateway left.
    #[tokio::test]
    async fn janitor_recovers_abandoned_releases() {
        let (store, storage, queue) = deps().await;
        let now = Utc::now();
        let old = now - chrono::Duration::hours(1);
        for (id, reason, at) in [
            ("a1", "relay pending", old),
            ("a2", "relaying", old),
            ("a3", "relay pending", now),
            ("a4", "", old),
        ] {
            store.create_hold(&hold(id)).await.unwrap();
            storage.put(&format!("holds/{id}"), b"x\r\n").await.unwrap();
            store
                .decide_hold(id, HoldStatus::Released, "admin", reason, at)
                .await
                .unwrap();
        }
        let m = Arc::new(Metrics::new());
        let j = Janitor {
            store: store.clone(),
            storage: storage.clone(),
            queue,
            analysis_timeout: Duration::from_secs(600),
            max_attempts: 3,
            audit_retention: None,
            advertise_url: String::new(),
            hold_notifier: None,
            metrics: Some(m.clone()),
        };
        let st = j.sweep_once(now).await;
        assert_eq!((st.releases_reopened, st.releases_flagged), (1, 1));
        for (id, status, reason) in [
            ("a1", HoldStatus::Held, ""),
            ("a2", HoldStatus::Released, RELAY_UNKNOWN),
            ("a3", HoldStatus::Released, "relay pending"),
            ("a4", HoldStatus::Released, ""),
        ] {
            let h = store.get_hold(id).await.unwrap();
            assert_eq!((h.status, &h.reason[..]), (status, reason), "{id}");
            assert!(storage.get(&format!("holds/{id}")).await.is_ok(), "{id}");
        }
        for l in ["release_reopened", "relay_unknown"] {
            assert_eq!(m.holds.with_label_values(&[l]).get(), 1, "{l}");
        }
        // The reopened one can be released, once.
        let (addr, mut rx) = multi_sink().await;
        let r = RelayHoldReviewer::new(
            store.clone(),
            storage.clone(),
            SmtpOptions {
                addr,
                ..Default::default()
            },
        );
        r.release("a1", "admin").await.unwrap();
        assert!(rx.recv().await.is_some());
        assert_eq!(r.release("a1", "admin").await, Err(StoreError::Conflict));
        assert_eq!(j.sweep_once(now).await, SweepStats::default());
    }

    /// TestStaleReleaseThresholdExceedsReleaseDuration.
    #[test]
    fn stale_release_threshold_exceeds_release_duration() {
        // The outcome is recorded with at most two calls.
        let longest = RELEASE_MARK_TIMEOUT + RELEASE_RELAY_TIMEOUT + 2 * RELEASE_RECORD_TIMEOUT;
        assert!(STALE_RELEASE_AFTER > longest + Duration::from_secs(60));
    }

    /// A relay that never finishes is cut off by the release's own time
    /// limit and flagged RELAY_UNKNOWN (never reopened: it may have landed).
    #[tokio::test]
    async fn release_relay_timeout_is_flagged_unknown() {
        let (store, storage, _q) = deps().await;
        store.create_hold(&hold("t1")).await.unwrap();
        storage.put("holds/t1", b"x\r\n").await.unwrap();
        let addr = scripted_sink_delayed(Some("250 ok\r\n"), Duration::from_secs(30), None).await;
        let r = RelayHoldReviewer::new(
            store.clone(),
            storage.clone(),
            SmtpOptions {
                addr,
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
        )
        .with_relay_timeout(Duration::from_millis(300));
        let e = r.release("t1", "admin").await.unwrap_err();
        assert!(e.to_string().contains("timed out"), "{e}");
        let h = store.get_hold("t1").await.unwrap();
        assert_eq!(h.status, HoldStatus::Released);
        assert_eq!(h.reason, RELAY_UNKNOWN);
        assert!(storage.get("holds/t1").await.is_ok(), "copy kept");
    }

    /// A backlogged analyzer: staleness runs from the last pick, a job never
    /// picked up is not duplicated, and a result arriving after the janitor
    /// gave up still replaces the timeout ERROR.
    #[tokio::test]
    async fn backlog_does_not_pile_jobs_and_late_verdicts_apply() {
        let (store, storage, queue) = deps().await;
        let now = Utc::now();
        let old = now - chrono::Duration::hours(1);
        let far = now + chrono::Duration::days(1);
        let picked = |id: &str, at: DateTime<Utc>| Attachment {
            picked_at: Some(at),
            picked_count: 0,
            ..att(id, old, 2, far)
        };
        let gave_up = uuid::Uuid::new_v4().to_string();
        store
            .create_message(
                &msg(),
                &[
                    att("waiting", old, 2, far),
                    picked("stalled", now - chrono::Duration::minutes(30)),
                    picked("working", now - chrono::Duration::minutes(1)),
                    att("last", old, 3, far),
                    att(&gave_up, old, 4, far),
                ],
            )
            .await
            .unwrap();
        let j = Janitor {
            store: store.clone(),
            storage,
            queue: queue.clone(),
            analysis_timeout: Duration::from_secs(600),
            max_attempts: 4,
            audit_retention: None,
            advertise_url: String::new(),
            hold_notifier: None,
            metrics: None,
        };
        let st = j.sweep_once(now).await;
        assert_eq!((st.requeued, st.waiting, st.gave_up), (2, 1, 1), "{st:?}");
        let mut jobs: Vec<String> = queue
            .snapshot()
            .into_iter()
            .map(|j| j.attachment_id)
            .collect();
        jobs.sort();
        assert_eq!(jobs, ["last", "stalled"]);
        // Never picked: the attempt counts, its queued job is not copied.
        assert_eq!(store.get_attachment("waiting").await.unwrap().attempts, 3);
        // The final attempt is always queued (the queue may have lost the
        // job), never picked or not.
        assert_eq!(store.get_attachment("last").await.unwrap().attempts, 4);
        // Picked a minute ago: still being analyzed, untouched.
        assert_eq!(store.get_attachment("working").await.unwrap().attempts, 2);
        // Given up as a timeout; the backlogged analyzer's CLEAN still lands.
        let a = store.get_attachment(&gave_up).await.unwrap();
        assert!(crate::store::is_timeout_error(&a), "{a:?}");
        let h = VerdictHandler::new(store.clone(), Arc::new(Metrics::new()));
        h.apply(&Verdict {
            attachment_id: gave_up.clone(),
            status: Status::Clean,
            threat_name: String::new(),
            detail: None,
        })
        .await
        .unwrap();
        assert_eq!(
            store.get_attachment(&gave_up).await.unwrap().status,
            Status::Clean
        );
    }

    /// A queue that refuses every job while `down` is set.
    struct FlakyQueue {
        inner: crate::queue::Memory,
        down: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl Queue for FlakyQueue {
        async fn enqueue(&self, job: Job, priority: Priority) -> Result<(), String> {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("queue down".into());
            }
            self.inner.enqueue(job, priority).await
        }
    }

    /// A queue outage at ingest and during the next sweeps: every sweep tries
    /// again (not only once the attachment is stale), no attempt is consumed
    /// while jobs cannot be queued, the failures are counted, and once the
    /// queue is back the attachment is queued and its verdict applies. The
    /// same for an outage when a stale analysis is queued again.
    #[tokio::test]
    async fn queue_outage_does_not_consume_attempts() {
        crate::logging::capture::start();
        let (store, storage, _) = deps().await;
        let queue = Arc::new(FlakyQueue {
            inner: crate::queue::Memory::new(),
            down: std::sync::atomic::AtomicBool::new(true),
        });
        let metrics = Arc::new(Metrics::new());
        let svc = crate::service::Service::new(
            store.clone(),
            storage.clone(),
            queue.clone(),
            metrics.clone(),
            "https://sec.test".into(),
            Duration::from_secs(86400),
            "gw".into(),
            &[],
        );
        let env = crate::gateway::Envelope {
            mail_from: "a@ext.test".into(),
            rcpt_to: vec!["b@corp.test".into()],
            remote_addr: "192.0.2.1:25".into(),
            helo: "ext.test".into(),
            tls: false,
            queue_id: "Q1".into(),
        };
        let raw = "From: a@ext.test\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee file\r\n\
             --B\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"a.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--B--\r\n";
        svc.quarantine_shared(&env, bytes::Bytes::from(raw), false)
            .await
            .unwrap()
            .message
            .expect("quarantined");
        assert_eq!(
            metrics
                .enqueue_failures
                .with_label_values(&["ingest"])
                .get(),
            1
        );
        let now = Utc::now();
        let pending = store
            .list_stale_pending(now + chrono::Duration::days(1), i32::MAX, 10)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        let id = pending[0].id.clone();
        assert_eq!(pending[0].attempts, 0);
        let logged = crate::logging::capture::matching(&id);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert_eq!(logged[0]["level"], "ERROR");
        assert_eq!(logged[0]["msg"], "enqueue failed; janitor will retry");
        assert_eq!(logged[0]["source"], "ingest");
        assert_eq!(logged[0]["err"], "queue down");

        let j = Janitor {
            store: store.clone(),
            storage,
            queue: queue.clone(),
            analysis_timeout: Duration::from_secs(600),
            max_attempts: 2,
            audit_retention: None,
            advertise_url: String::new(),
            hold_notifier: None,
            metrics: Some(metrics.clone()),
        };
        let at = |s: i64| now + chrono::Duration::seconds(s);
        for k in 1..=16 {
            let st = j.sweep_once(at(10 * k)).await;
            assert_eq!(
                (st.enqueue_failed, st.requeued, st.gave_up),
                (1, 0, 0),
                "{st:?}"
            );
            let a = store.get_attachment(&id).await.unwrap();
            assert_eq!((a.status, a.attempts), (Status::Pending, 0));
        }
        let failures = || {
            let m = &metrics.enqueue_failures;
            m.with_label_values(&["janitor"]).get()
        };
        assert_eq!(failures(), 16);
        // Back up: queued at the next sweep, as the first attempt.
        queue.down.store(false, std::sync::atomic::Ordering::SeqCst);
        let st = j.sweep_once(at(170)).await;
        assert_eq!((st.enqueue_failed, st.requeued), (0, 1), "{st:?}");
        let jobs = queue.inner.snapshot();
        assert_eq!(jobs.len(), 1);
        assert_eq!(
            (jobs[0].attachment_id.as_str(), jobs[0].attempt),
            (id.as_str(), 1)
        );
        assert_eq!(store.get_attachment(&id).await.unwrap().attempts, 1);
        assert_eq!(j.sweep_once(at(180)).await, SweepStats::default());
        // Down again when it is stale: the last attempt is not burnt.
        queue.down.store(true, std::sync::atomic::Ordering::SeqCst);
        for k in [800, 900] {
            assert_eq!(j.sweep_once(at(k)).await.enqueue_failed, 1);
            let a = store.get_attachment(&id).await.unwrap();
            assert_eq!((a.status, a.attempts), (Status::Pending, 1));
        }
        queue.down.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(j.sweep_once(at(910)).await.requeued, 1);
        let jobs = queue.inner.snapshot();
        assert_eq!((jobs.len(), jobs[1].attempt), (2, 2));
        assert_eq!(failures(), 18);
        let h = VerdictHandler::new(store.clone(), metrics.clone());
        h.apply(&Verdict {
            attachment_id: id.clone(),
            status: Status::Clean,
            threat_name: String::new(),
            detail: None,
        })
        .await
        .unwrap();
        assert_eq!(
            store.get_attachment(&id).await.unwrap().status,
            Status::Clean
        );
    }

    /// An analyzer that keeps fetching the content without ever answering
    /// (crash loop) keeps the attachment fresh, but not forever: once it was
    /// fetched more than `max_attempts` times it is a timeout ERROR, and a
    /// late verdict still applies.
    #[tokio::test]
    async fn crash_looping_analyzer_cannot_keep_pending_forever() {
        let (store, storage, queue) = deps().await;
        let now = Utc::now();
        let id = uuid::Uuid::new_v4().to_string();
        store
            .create_message(
                &msg(),
                &[att(
                    &id,
                    now - chrono::Duration::minutes(5),
                    2,
                    now + chrono::Duration::days(1),
                )],
            )
            .await
            .unwrap();
        let j = Janitor {
            store: store.clone(),
            storage,
            queue: queue.clone(),
            analysis_timeout: Duration::from_secs(600),
            max_attempts: 3,
            audit_retention: None,
            advertise_url: String::new(),
            hold_notifier: None,
            metrics: None,
        };
        // Fetched 30 s before every sweep: never stale.
        for k in 0..4 {
            let t = now + chrono::Duration::minutes(k);
            store
                .mark_picked(&id, t - chrono::Duration::seconds(30))
                .await
                .unwrap();
            let st = j.sweep_once(t).await;
            if k < 3 {
                assert_eq!(st, SweepStats::default(), "{} picks", k + 1);
                let a = store.get_attachment(&id).await.unwrap();
                assert_eq!(a.status, Status::Pending);
            } else {
                assert_eq!(st.gave_up, 1, "more picks than attempts: {st:?}");
            }
        }
        let a = store.get_attachment(&id).await.unwrap();
        assert!(crate::store::is_timeout_error(&a), "{a:?}");
        assert!(queue.snapshot().is_empty());
        let h = VerdictHandler::new(store.clone(), Arc::new(Metrics::new()));
        h.apply(&Verdict {
            attachment_id: id.clone(),
            status: Status::Malicious,
            threat_name: "Eicar".into(),
            detail: None,
        })
        .await
        .unwrap();
        assert_eq!(
            store.get_attachment(&id).await.unwrap().status,
            Status::Malicious
        );
    }

    /// A single early pick followed by a long backlog (created hours ago,
    /// far beyond timeout x max_attempts x 2) is not given up on while
    /// attempts remain: only the pick count and the attempts bound it.
    #[tokio::test]
    async fn backlog_after_one_early_pick_is_not_an_error() {
        let (store, storage, queue) = deps().await;
        let now = Utc::now();
        let created = now - chrono::Duration::hours(6);
        let id = uuid::Uuid::new_v4().to_string();
        store
            .create_message(
                &msg(),
                &[att(&id, created, 1, now + chrono::Duration::days(1))],
            )
            .await
            .unwrap();
        store
            .mark_picked(&id, created + chrono::Duration::minutes(1))
            .await
            .unwrap();
        // Re-queued (the pick was before the job was queued again) and
        // waiting in the backlog ever since, then picked a minute ago.
        store
            .mark_requeued(
                &id,
                store.get_attachment(&id).await.unwrap().queued_at,
                now - chrono::Duration::hours(5),
            )
            .await
            .unwrap();
        store
            .mark_picked(&id, now - chrono::Duration::minutes(1))
            .await
            .unwrap();
        let j = Janitor {
            store: store.clone(),
            storage,
            queue: queue.clone(),
            analysis_timeout: Duration::from_secs(600),
            max_attempts: 3,
            audit_retention: None,
            advertise_url: String::new(),
            hold_notifier: None,
            metrics: None,
        };
        assert_eq!(j.sweep_once(now).await, SweepStats::default());
        let a = store.get_attachment(&id).await.unwrap();
        assert_eq!(
            (a.status, a.attempts, a.picked_count),
            (Status::Pending, 2, 2)
        );
        // Stale again with the attempts left: re-queued, not an ERROR.
        let later = now + chrono::Duration::minutes(15);
        let st = j.sweep_once(later).await;
        assert_eq!((st.requeued, st.gave_up), (1, 0), "{st:?}");
        // Picked a third time (max_attempts) and stale once more: given up.
        store.mark_picked(&id, later).await.unwrap();
        let st = j.sweep_once(later + chrono::Duration::minutes(15)).await;
        assert_eq!(st.gave_up, 1, "{st:?}");
        assert!(crate::store::is_timeout_error(
            &store.get_attachment(&id).await.unwrap()
        ));
    }

    #[tokio::test]
    async fn sweep_skips_requeue_when_verdict_landed() {
        let (store, storage, queue) = deps().await;
        let now = Utc::now();
        let old = now - chrono::Duration::hours(1);
        store
            .create_message(
                &msg(),
                &[att("r1", old, 1, now + chrono::Duration::days(1))],
            )
            .await
            .unwrap();
        store
            .set_verdict("r1", Status::Clean, "", None, now)
            .await
            .unwrap();
        assert_eq!(
            store.mark_requeued("r1", old, now).await,
            Err(StoreError::Conflict)
        );
        let j = Janitor {
            store: store.clone(),
            storage,
            queue: queue.clone(),
            analysis_timeout: Duration::from_secs(600),
            max_attempts: 3,
            audit_retention: None,
            advertise_url: "http://secmail:8081/".into(),
            hold_notifier: None,
            metrics: None,
        };
        let st = j.sweep_once(now).await;
        assert_eq!(st.requeued, 0);
        assert!(queue.snapshot().is_empty());
    }

    #[tokio::test]
    async fn mailer_builds_and_sends() {
        let (addr, rx) = sink().await;
        let m = SmtpMailer::new(
            SmtpOptions {
                addr,
                ..Default::default()
            },
            "noreply@corp.test",
            "보안메일",
        );
        m.send_to(&["u@corp.test".into()], "인증 코드", "코드: 123456")
            .await
            .unwrap();
        let raw = rx.await.unwrap();
        let p = mailparse::parse_mail(&raw).unwrap();
        use mailparse::MailHeaderMap;
        assert_eq!(p.headers.get_first_value("Subject").unwrap(), "인증 코드");
        assert!(p.get_body().unwrap().contains("123456"));
        assert_eq!(sanitize_threat_name(&"가".repeat(200)).len(), 255);
    }

    #[tokio::test]
    async fn mailer_refuses_routing_hack_recipients() {
        // Nothing listens here: invalid addresses must be refused before any
        // connection is attempted.
        let opts = SmtpOptions {
            addr: "127.0.0.1:1".into(),
            ..Default::default()
        };
        for bad in [
            "attacker@evil.org@corp.test",
            "attacker%evil.org@corp.test",
            "evil.org!attacker@corp.test",
        ] {
            let r =
                crate::smtpclient::send(&opts, "noreply@corp.test", &[bad.into()], b"x\r\n").await;
            assert!(
                matches!(r, Err(crate::smtpclient::Error::Smtp { code: 553, .. })),
                "{bad}: {r:?}"
            );
            let m = SmtpMailer::new(opts.clone(), "noreply@corp.test", "x");
            let e = m.send_to(&[bad.into()], "s", "b").await.unwrap_err();
            assert!(e.contains("no valid recipient"), "{e}");
        }
        // Valid recipients in a mixed list are still sent; invalid ones dropped.
        let (addr, rx) = sink().await;
        let m = SmtpMailer::new(
            SmtpOptions {
                addr,
                ..Default::default()
            },
            "noreply@corp.test",
            "x",
        );
        m.send_to(
            &["a%evil.org@corp.test".into(), "u@corp.test".into()],
            "s",
            "b",
        )
        .await
        .unwrap();
        assert!(!rx.await.unwrap().is_empty());
    }

    /// Multi-connection SMTP sink: refuses RCPT for addresses starting with
    /// "bad", reports each accepted message as (recipients, data).
    async fn multi_sink() -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<(Vec<String>, Vec<u8>)>,
    ) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut c = BufReader::new(s);
                    c.write_all(b"220 sink\r\n").await.unwrap();
                    let mut rcpts = Vec::new();
                    loop {
                        let mut line = String::new();
                        if c.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let up = line.to_ascii_uppercase();
                        if up.starts_with("RCPT TO:<LATER") {
                            c.write_all(b"451 4.7.1 try again\r\n").await.unwrap();
                        } else if up.starts_with("RCPT TO:<BAD") {
                            c.write_all(b"550 no such user\r\n").await.unwrap();
                        } else if up.starts_with("RCPT") {
                            rcpts.push(line.trim()[9..].trim_matches(['<', '>']).to_string());
                            c.write_all(b"250 ok\r\n").await.unwrap();
                        } else if up.starts_with("DATA") {
                            c.write_all(b"354 go\r\n").await.unwrap();
                            let d = crate::smtpclient::read_data(&mut c, 0).await.unwrap();
                            let _ = tx.send((std::mem::take(&mut rcpts), d));
                            c.write_all(b"250 ok\r\n").await.unwrap();
                        } else if up.starts_with("QUIT") {
                            c.write_all(b"221 bye\r\n").await.unwrap();
                            return;
                        } else {
                            c.write_all(b"250 ok\r\n").await.unwrap();
                        }
                    }
                });
            }
        });
        (addr, rx)
    }

    #[tokio::test]
    async fn release_tolerates_refused_recipients() {
        let (store, storage, _q) = deps().await;
        let (addr, mut rx) = multi_sink().await;
        let r = RelayHoldReviewer::new(
            store.clone(),
            storage.clone(),
            SmtpOptions {
                addr,
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
        );
        // One refused recipient: delivered to the others, refusal recorded.
        let mut h = hold("p1");
        h.rcpt_to = vec![
            "ok1@partner.example".into(),
            "bad@partner.example".into(),
            "ok2@partner.example".into(),
        ];
        store.create_hold(&h).await.unwrap();
        storage.put("holds/p1", b"x\r\n").await.unwrap();
        r.release("p1", "admin").await.unwrap();
        let (rcpts, _) = rx.recv().await.unwrap();
        assert_eq!(rcpts, ["ok1@partner.example", "ok2@partner.example"]);
        let got = store.get_hold("p1").await.unwrap();
        assert_eq!(got.status, HoldStatus::Released);
        assert!(
            got.reason.starts_with(RELEASED_WITH_FAILURES)
                && got.reason.contains("bad@partner.example"),
            "{}",
            got.reason
        );
        // Every recipient refused: reopened (nothing was sent).
        let mut h = hold("p2");
        h.rcpt_to = vec!["bad1@partner.example".into(), "bad2@partner.example".into()];
        store.create_hold(&h).await.unwrap();
        storage.put("holds/p2", b"x\r\n").await.unwrap();
        let e = r.release("p2", "admin").await.unwrap_err();
        assert!(e.to_string().contains("all recipients refused"), "{e}");
        assert_eq!(store.get_hold("p2").await.unwrap().status, HoldStatus::Held);
    }

    fn notice_att(id: &str, msg: &str, name: &str) -> Attachment {
        let now = Utc::now();
        let mut a = att(id, now, 1, now + chrono::Duration::days(1));
        a.message_id = msg.into();
        a.filename = name.into();
        a.token_hash = format!("t{id}");
        a
    }

    #[tokio::test]
    async fn verdict_notices_are_batched_per_message() {
        let (store, _s, _q) = deps().await;
        let (addr, mut rx) = multi_sink().await;
        let mailer = Arc::new(SmtpMailer::new(
            SmtpOptions {
                addr,
                timeout: Duration::from_secs(30),
                ..Default::default()
            },
            "noreply@corp.test",
            "gw",
        ));
        let h = VerdictHandler::new(store.clone(), Arc::new(Metrics::new()))
            .with_notifier(mailer)
            .with_notice_window(Duration::from_millis(300));
        let id = || uuid::Uuid::new_v4().to_string();
        let v = |id: &str, s: Status| Verdict {
            attachment_id: id.into(),
            status: s,
            threat_name: "Eicar".into(),
            detail: None,
        };
        // Message 1: two attachments, two recipients -> a notice for each,
        // which lists both attachments and names nobody else.
        let (a1, a2) = (id(), id());
        let mut m = msg();
        m.id = "n1".into();
        m.rcpt_to = vec!["u1@corp.test".into(), "u2@corp.test".into()];
        store
            .create_message(
                &m,
                &[
                    notice_att(&a1, "n1", "a.pdf"),
                    notice_att(&a2, "n1", "b.exe"),
                ],
            )
            .await
            .unwrap();
        h.apply(&v(&a1, Status::Clean)).await.unwrap();
        h.apply(&v(&a2, Status::Malicious)).await.unwrap();
        for want in ["u1@corp.test", "u2@corp.test"] {
            let (rcpts, data) = tokio::time::timeout(Duration::from_secs(60), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rcpts, [want]);
            let p = mailparse::parse_mail(&data).unwrap();
            use mailparse::MailHeaderMap;
            assert_eq!(p.headers.get_first_value("To").unwrap(), want);
            let body = p.get_body().unwrap();
            assert!(
                body.contains("a.pdf: 검사 통과") && body.contains("b.exe: 차단됨 (위협: Eicar)"),
                "{body}"
            );
        }
        // Message 2: only one of its two attachments gets a verdict -> sent
        // after the window. A refused recipient does not stop the others.
        let (b1, b2) = (id(), id());
        let mut m = msg();
        m.id = "n2".into();
        m.rcpt_to = [
            "bad@corp.test",
            "r1@corp.test",
            "R1@corp.test",
            "r2@corp.test",
        ]
        .map(String::from)
        .into();
        store
            .create_message(
                &m,
                &[
                    notice_att(&b1, "n2", "c.pdf"),
                    notice_att(&b2, "n2", "d.pdf"),
                ],
            )
            .await
            .unwrap();
        h.apply(&v(&b1, Status::Clean)).await.unwrap();
        for want in ["r1@corp.test", "r2@corp.test"] {
            let (r, d) = tokio::time::timeout(Duration::from_secs(60), rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(String::from_utf8_lossy(&d).contains("Subject:"));
            assert_eq!(r, [want]);
        }
        // Nothing else was sent (no per-attachment notices).
        assert!(tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .is_err());
        // A batch still waiting for its other verdict is sent at shutdown.
        let h = h.with_notice_window(Duration::from_secs(3600));
        let (c1, c2) = (id(), id());
        let mut m = msg();
        m.id = "n3".into();
        m.rcpt_to = vec!["u3@corp.test".into()];
        store
            .create_message(
                &m,
                &[
                    notice_att(&c1, "n3", "e.pdf"),
                    notice_att(&c2, "n3", "f.pdf"),
                ],
            )
            .await
            .unwrap();
        h.apply(&v(&c1, Status::Clean)).await.unwrap();
        h.flush_notices();
        assert!(crate::shutdown::notices().count() > 0);
        assert!(
            crate::shutdown::notices()
                .wait_idle(Duration::from_secs(60))
                .await
        );
        assert_eq!(rx.try_recv().unwrap().0, ["u3@corp.test"]);
    }
}
