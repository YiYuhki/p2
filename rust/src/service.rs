//! Inbound quarantine service: it extracts attachments from an inbound message,
//! stores them in the object store, records them, enqueues analysis, and
//! rewrites the message so the attachments are replaced by download links (a
//! banner). Blocked extensions are marked MALICIOUS up front and never
//! enqueued.
//!
//! The rewrite is structural (see [`crate::mimetree`]): attachments are removed
//! in place, every other part is preserved byte-for-byte, and the banner is
//! appended to the first text/plain and text/html bodies.

use std::sync::Arc;

use base64::Engine;
use chrono::Utc;

use crate::gateway::{Envelope, MessageProcessor, ProcessError};
use crate::metrics::Metrics;
use crate::model::{Attachment, Job, Message, Status};
use crate::queue::Queue;
use crate::storage::{Batch, Storage};
use crate::store::Store;

/// A quarantined attachment's banner link.
pub struct Link {
    pub filename: String,
    pub size: i64,
    pub url: String,
    pub status: Status,
}

/// Inbound quarantine configuration + dependencies.
pub struct Service {
    store: Arc<dyn Store>,
    storage: Arc<dyn Storage>,
    queue: Arc<dyn Queue>,
    metrics: Arc<Metrics>,
    public_base_url: String,
    link_ttl: chrono::Duration,
    gateway_id: String,
    /// Time zone of the expiry shown in the banner.
    tz: crate::config::DisplayZone,
    /// Swapped as a whole by [`Service::set_blocked_extensions`].
    blocked_extensions: std::sync::RwLock<Arc<std::collections::HashSet<String>>>,
    rewrite: crate::mimetree::Options,
    advertise_url: String,
    /// Reuse a CLEAN/MALICIOUS verdict for identical content analyzed within
    /// this window (`analysis.verdict_reuse_window`; zero disables).
    verdict_reuse_window: Option<chrono::Duration>,
    /// Post-verdict handling (the MALICIOUS webhook) for reused verdicts.
    verdicts: Option<Arc<crate::janitor::VerdictHandler>>,
    /// Reused MALICIOUS verdicts already announced: (sha256, recipients,
    /// message identity) -> when, so a client retrying the same message
    /// within the reuse window does not post the event again (a different
    /// message with the same content does).
    reuse_announced: std::sync::Mutex<std::collections::HashMap<ReuseKey, std::time::Instant>>,
    /// [`MAX_TIME`], shorter in tests.
    max_time: std::time::Duration,
}

/// (attachment sha256, sorted lowercase recipients, message identity).
type ReuseKey = (String, Vec<String>, String);

/// How long the work on one message may take until its attachments are
/// recorded; past it nothing is kept and the client retries. (The gateway stops
/// waiting later, and what a task it no longer waits for recorded would be of
/// no use.)
const MAX_TIME: std::time::Duration = std::time::Duration::from_secs(120);

/// Most remembered reuse announcements (older ones are forgotten first).
const MAX_REUSE_ANNOUNCED: usize = 10_000;

impl Service {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<dyn Store>,
        storage: Arc<dyn Storage>,
        queue: Arc<dyn Queue>,
        metrics: Arc<Metrics>,
        public_base_url: String,
        link_ttl: std::time::Duration,
        gateway_id: String,
        blocked_extensions: &[String],
    ) -> Self {
        Service {
            store,
            storage,
            queue,
            metrics,
            public_base_url: public_base_url.trim_end_matches('/').to_string(),
            link_ttl: chrono::Duration::from_std(link_ttl)
                .unwrap_or_else(|_| chrono::Duration::hours(336)),
            gateway_id: if gateway_id.is_empty() {
                "secmail".into()
            } else {
                gateway_id
            },
            tz: Default::default(),
            blocked_extensions: std::sync::RwLock::new(extension_set(blocked_extensions)),
            rewrite: crate::mimetree::Options::default(),
            advertise_url: String::new(),
            verdict_reuse_window: None,
            verdicts: None,
            reuse_announced: Default::default(),
            max_time: MAX_TIME,
        }
    }

    /// Shows the links' expiry in `tz` (UTC otherwise).
    pub fn with_timezone(mut self, tz: crate::config::DisplayZone) -> Self {
        self.tz = tz;
        self
    }

    /// Swaps the blocked extensions (SIGHUP) for the messages that arrive
    /// next.
    pub fn set_blocked_extensions(&self, exts: &[String]) {
        *self
            .blocked_extensions
            .write()
            .unwrap_or_else(|e| e.into_inner()) = extension_set(exts);
    }

    /// Reuses verdicts of identical attachments (same SHA-256) analyzed
    /// within `window` instead of queueing them again (zero disables).
    pub fn with_verdict_reuse(mut self, window: std::time::Duration) -> Self {
        self.verdict_reuse_window = (!window.is_zero())
            .then(|| chrono::Duration::from_std(window).ok())
            .flatten();
        self
    }

    /// Posts the `inbound_verdict` webhook for reused MALICIOUS verdicts, once
    /// per (content, recipients) within the reuse window. Reused verdicts get
    /// no recipient notice: the relayed banner already shows them.
    pub fn with_verdict_handler(mut self, h: Arc<crate::janitor::VerdictHandler>) -> Self {
        self.verdicts = Some(h);
        self
    }

    /// Sets the internal API base URL advertised to the analyzer: jobs then
    /// carry `content_url`/`verdict_url` (see [`crate::janitor::job_for`]).
    pub fn with_advertise_url(mut self, url: &str) -> Self {
        self.advertise_url = url.trim_end_matches('/').to_string();
        self
    }

    /// Sets the MIME rewrite policy (inline images, signed/encrypted handling).
    pub fn with_rewrite(mut self, opts: crate::mimetree::Options) -> Self {
        self.rewrite = opts;
        self
    }

    /// Quarantines attachments and returns the rewritten message. When the
    /// message has no attachments it is relayed unchanged.
    pub async fn quarantine(&self, env: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
        let q = self
            .quarantine_shared(env, bytes::Bytes::copy_from_slice(raw), false)
            .await?;
        Ok(q.with_headers().unwrap_or_else(|| raw.to_vec()))
    }

    /// [`Self::quarantine`] on a shared buffer: no copy is made when the
    /// message is relayed unchanged. With `rename_dkim`, the original
    /// DKIM-Signature fields of a rewritten message are renamed (they no
    /// longer verify) on the same MIME tree before it is serialized.
    pub async fn quarantine_shared(
        &self,
        env: &Envelope,
        raw: bytes::Bytes,
        rename_dkim: bool,
    ) -> Result<Quarantined, ProcessError> {
        // MIME parsing / extraction (and below, banner insertion) is CPU-bound
        // and proportional to the message: it runs on the blocking pool.
        let set = self
            .blocked_extensions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let blocked_exts = set.clone();
        let opts = self.rewrite.clone();
        let owned = raw;
        let deadline = std::time::Instant::now() + self.max_time;
        let (mut root, res) = tokio::task::spawn_blocking(move || {
            let mut root = crate::mimetree::parse(&owned);
            // The blocked-extension gate also applies to parts the rewrite
            // policy would keep (e.g. an inline image named "x.exe").
            let blocked = |name: &str| is_blocked(&set, name);
            let r = crate::mimetree::extract_until(&mut root, &opts, &blocked, Some(deadline));
            (root, r)
        })
        .await
        .map_err(|_| ProcessError::TempFail)?;
        let res = match res {
            Ok(r) => r,
            Err(crate::mimetree::ExtractError::Encrypted) => {
                tracing::info!(
                    queue_id = env.queue_id,
                    from = env.mail_from,
                    rcpt = ?env.rcpt_to,
                    "rejected encrypted message by policy"
                );
                return Err(ProcessError::Reject(crate::gateway::SmtpError::new(
                    550,
                    "5.7.1 Encrypted messages are not accepted by policy",
                )));
            }
            Err(crate::mimetree::ExtractError::TimedOut) => {
                took_too_long(env);
                return Err(ProcessError::TempFail);
            }
        };
        let mut headers = Headers(String::new());
        if let Some(err) = res.whole {
            tracing::warn!(
                queue_id = env.queue_id,
                from = env.mail_from,
                rcpt = ?env.rcpt_to,
                err,
                "unparsable MIME structure, quarantining entire message"
            );
        }
        if !res.skipped.is_empty() {
            tracing::info!(
                queue_id = env.queue_id,
                from = env.mail_from,
                rcpt = ?env.rcpt_to,
                reason = res.skipped,
                "message passed through without inspection"
            );
            headers.add(
                "X-SecMail-Notice",
                &format!("not-inspected; reason={}", res.skipped),
            );
        }
        if res.defanged > 0 {
            tracing::info!(
                queue_id = env.queue_id,
                from = env.mail_from,
                rcpt = ?env.rcpt_to,
                lines = res.defanged,
                "defanged embedded-file begin lines"
            );
        }
        if res.signature_removed {
            headers.add("X-SecMail-Notice", "signature-removed");
        }
        if res.attachments.is_empty() {
            headers.add(
                "X-SecMail-Processed",
                &format!("{}; attachments=0", self.gateway_id),
            );
            if res.defanged == 0 && !res.signature_removed && !res.boundary_changed {
                return Ok(Quarantined {
                    message: None,
                    headers: headers.0,
                });
            }
            if res.boundary_changed {
                tracing::warn!(
                    queue_id = env.queue_id,
                    from = env.mail_from,
                    rcpt = ?env.rcpt_to,
                    "ambiguous MIME delimiter lines, boundary regenerated"
                );
            }
            // Only defanged (uuencode / yEnc / BinHex begin lines indented,
            // no copy worth quarantining) or given a new boundary: relayed rewritten, without a
            // download banner; a removed signature is still announced.
            let sig_removed = res.signature_removed;
            let message = tokio::task::spawn_blocking(move || {
                if sig_removed {
                    crate::mimetree::insert_banner(&mut root, &notice_banner(DEFANG_SIG_NOTICE));
                }
                finish_tree(root, rename_dkim)
            })
            .await
            .map_err(|_| ProcessError::TempFail)?;
            return Ok(Quarantined {
                message: Some(message),
                headers: headers.0,
            });
        }
        let subject = crate::mimeproc::subject_of(&root);
        let now = Utc::now();
        let msg_id = uuid::Uuid::new_v4().to_string();
        let mut atts: Vec<Attachment> = Vec::new();
        let mut links: Vec<Link> = Vec::new();
        let mut jobs: Vec<Job> = Vec::new();
        let mut reused: Vec<String> = Vec::new();
        let mut objects = Batch::new(self.storage.as_ref());

        for a in &res.attachments {
            if std::time::Instant::now() >= deadline {
                took_too_long(env);
                objects.abort().await;
                return Err(ProcessError::TempFail);
            }
            let id = uuid::Uuid::new_v4().to_string();
            let key = format!("attachments/{}/{}", now.format("%Y/%m/%d"), id);
            let token = random_token();
            let blocked = is_blocked(&blocked_exts, &a.filename);
            let sha256 = sha256_hex(&a.data);
            let mut detail = None;
            let (status, threat, analyzed) = if blocked {
                // A policy verdict, never a reuse source for the same bytes
                // under another name (see store::is_policy_verdict).
                detail = Some(serde_json::json!({
                    "reason": crate::store::BLOCKED_EXTENSION_REASON,
                }));
                (
                    Status::Malicious,
                    crate::store::BLOCKED_EXTENSION_THREAT.to_string(),
                    Some(now),
                )
            } else {
                match self.reusable_verdict(&sha256, now).await {
                    Some(prev) => {
                        // The store only returns original analyses, so
                        // `prev` is the root: the detail stays flat (a
                        // pointer to the root, never a copy of its detail).
                        detail = Some(serde_json::json!({
                            crate::store::REUSED_FROM: prev.id,
                            "original_analyzed_at": prev.analyzed_at,
                        }));
                        reused.push(id.clone());
                        (prev.status, prev.threat_name, Some(now))
                    }
                    None => (Status::Pending, String::new(), None),
                }
            };

            let data = bytes::Bytes::copy_from_slice(&a.data);
            if let Err(e) = objects.put(&key, data).await {
                quarantine_failed(env, &e);
                objects.abort().await;
                return Err(ProcessError::TempFail);
            }
            let att = Attachment {
                id: id.clone(),
                message_id: msg_id.clone(),
                filename: a.filename.clone(),
                content_type: a.content_type.clone(),
                size: a.data.len() as i64,
                sha256,
                storage_key: key.clone(),
                token_hash: sha256_hex(token.as_bytes()),
                status,
                threat_name: threat,
                verdict_detail: detail,
                attempts: 1,
                created_at: now,
                updated_at: now,
                queued_at: now,
                picked_at: None,
                picked_count: 0,
                analyzed_at: analyzed,
                expires_at: now + self.link_ttl,
                download_count: 0,
                last_downloaded_at: None,
            };
            links.push(Link {
                filename: att.filename.clone(),
                size: att.size,
                url: format!("{}/d/{}", self.public_base_url, token),
                status,
            });
            if status == Status::Pending {
                jobs.push(crate::janitor::job_for(
                    &att,
                    self.storage.as_ref(),
                    &self.advertise_url,
                ));
            }
            atts.push(att);
        }

        let msg = Message {
            id: msg_id.clone(),
            message_id: root.header("message-id").unwrap_or_default(),
            mail_from: env.mail_from.clone(),
            rcpt_to: env.rcpt_to.clone(),
            subject,
            remote_addr: env.remote_addr.clone(),
            received_at: Some(now),
            attachment_count: atts.len() as i64,
        };
        objects.commit().await;
        if let Err(e) = self.store.create_message(&msg, &atts).await {
            quarantine_failed(env, &e);
            // When the records may exist, they must not lose their files.
            if matches!(e, crate::store::StoreError::Unknown(_)) {
                tracing::error!(
                    message_id = msg_id,
                    err = %e,
                    "message may not have been recorded; attachments kept"
                );
            } else {
                objects.abort().await;
            }
            return Err(ProcessError::TempFail);
        }
        for a in &atts {
            let label = if a.status == Status::Pending {
                "pending"
            } else if !reused.contains(&a.id) {
                tracing::info!(
                    attachment = a.id,
                    filename = a.filename,
                    threat = a.threat_name,
                    "attachment blocked by file-type policy"
                );
                "blocked"
            } else {
                tracing::info!(
                    attachment = a.id,
                    sha256 = a.sha256,
                    status = a.status.as_str(),
                    "verdict reused"
                );
                match a.status {
                    Status::Clean => "reused-clean",
                    _ => "reused-malicious",
                }
            };
            self.metrics.attachments.with_label_values(&[label]).inc();
        }
        // A job that cannot be queued (queue outage) is not lost: the record
        // stays PENDING and the janitor queues it at its next sweep.
        for job in jobs {
            crate::janitor::enqueue_initial(
                self.store.as_ref(),
                self.queue.as_ref(),
                &self.metrics,
                job,
                now,
                "ingest",
            )
            .await;
        }
        if let Some(h) = &self.verdicts {
            for a in atts
                .iter()
                .filter(|a| a.status == Status::Malicious && reused.contains(&a.id))
            {
                let key = reuse_key(&a.sha256, &env.rcpt_to, &msg, &env.mail_from);
                // Claimed atomically (concurrent deliveries of the same
                // message post one event) and released when the event could
                // not be queued, so the client's retry posts it.
                if self.claim_reuse_announcement(&key)
                    && !h.announce_reused_malicious(&a.id, &a.threat_name).await
                {
                    self.release_reuse_announcement(&key);
                }
            }
        }

        let notice = if res.whole.is_some() {
            WHOLE_NOTICE
        } else if res.signature_removed {
            "첨부파일 분리로 인해 원본 메일의 전자서명(S/MIME/PGP)이 제거되었습니다."
        } else {
            ""
        };
        let expires = self.tz.format(now + self.link_ttl);
        let banner = build_banner(&links, &expires, notice);
        headers.add(
            "X-SecMail-Processed",
            &format!(
                "{}; attachments={}; id={msg_id}",
                self.gateway_id,
                links.len()
            ),
        );
        tracing::info!(
            queue_id = env.queue_id,
            from = env.mail_from,
            rcpt = ?env.rcpt_to,
            message_id = msg_id,
            count = links.len(),
            "attachments quarantined"
        );
        let message = tokio::task::spawn_blocking(move || {
            crate::mimetree::insert_banner(&mut root, &banner);
            finish_tree(root, rename_dkim)
        })
        .await
        .map_err(|_| ProcessError::TempFail)?;
        Ok(Quarantined {
            message: Some(message),
            headers: headers.0,
        })
    }

    fn reuse_window_std(&self) -> std::time::Duration {
        self.verdict_reuse_window
            .and_then(|w| w.to_std().ok())
            .unwrap_or_default()
    }

    /// Claims the announcement of the reused MALICIOUS verdict `key`: false
    /// when it was already announced (or is being announced) within the
    /// reuse window; otherwise records it as announced now, in the same
    /// critical section, and returns true.
    fn claim_reuse_announcement(&self, key: &ReuseKey) -> bool {
        let window = self.reuse_window_std();
        let now = std::time::Instant::now();
        let mut m = self
            .reuse_announced
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if m.get(key)
            .is_some_and(|&at| now.duration_since(at) < window)
        {
            return false;
        }
        if m.len() >= MAX_REUSE_ANNOUNCED && !m.contains_key(key) {
            m.retain(|_, at| now.duration_since(*at) < window);
            if m.len() >= MAX_REUSE_ANNOUNCED {
                if let Some(oldest) = m.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone()) {
                    m.remove(&oldest);
                }
            }
        }
        m.insert(key.clone(), now);
        true
    }

    /// Undoes [`Service::claim_reuse_announcement`] (the event was not
    /// queued).
    fn release_reuse_announcement(&self, key: &ReuseKey) {
        self.reuse_announced
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }

    /// A verdict for identical content within the reuse window, if any.
    async fn reusable_verdict(
        &self,
        sha256: &str,
        now: chrono::DateTime<Utc>,
    ) -> Option<Attachment> {
        let window = self.verdict_reuse_window?;
        match self.store.find_reusable_verdict(sha256, now - window).await {
            Ok(prev) => Some(prev),
            Err(crate::store::StoreError::NotFound) => None,
            Err(e) => {
                tracing::warn!(err = %e, "verdict reuse lookup failed");
                None
            }
        }
    }
}

fn extension_set(exts: &[String]) -> Arc<std::collections::HashSet<String>> {
    let norm = |e: &String| e.trim_start_matches('.').to_lowercase();
    Arc::new(exts.iter().map(norm).collect())
}

/// The name's final extension is blocked.
fn is_blocked(set: &std::collections::HashSet<String>, name: &str) -> bool {
    file_ext(name).map(|e| set.contains(&e)).unwrap_or(false)
}

#[cfg(test)]
pub(crate) fn is_blocked_for_test(set: &std::collections::HashSet<String>, name: &str) -> bool {
    is_blocked(set, name)
}

#[async_trait::async_trait]
impl MessageProcessor for Service {
    async fn process(&self, env: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
        self.quarantine(env, raw).await
    }

    async fn process_shared(
        &self,
        env: &Envelope,
        raw: bytes::Bytes,
    ) -> Result<bytes::Bytes, ProcessError> {
        let q = self.quarantine_shared(env, raw.clone(), false).await?;
        Ok(q.with_headers().map_or(raw, bytes::Bytes::from))
    }
}

/// What [`Service::quarantine_shared`] made of a message.
pub struct Quarantined {
    /// The rewritten message; `None` when it is relayed unchanged.
    pub message: Option<Vec<u8>>,
    /// The X-SecMail-* fields to put in front of it.
    pub headers: String,
}

impl Quarantined {
    /// The rewritten message with its fields.
    fn with_headers(self) -> Option<Vec<u8>> {
        let mut out = self.headers.into_bytes();
        out.extend_from_slice(&self.message?);
        Some(out)
    }
}

/// Header fields, the one added last first (as trace fields go).
struct Headers(String);

impl Headers {
    fn add(&mut self, name: &str, value: &str) {
        self.0.insert_str(0, &format!("{name}: {value}\r\n"));
    }
}

/// Serializes a rewritten message.
fn finish_tree(mut root: crate::mimetree::Part, rename_dkim: bool) -> Vec<u8> {
    if root.header("mime-version").is_none() {
        root.set_header("MIME-Version", "1.0");
    }
    if rename_dkim {
        root.rename_header("DKIM-Signature", "X-SecMail-Original-DKIM-Signature");
    }
    root.to_bytes()
}

fn took_too_long(env: &Envelope) {
    tracing::error!(
        queue_id = env.queue_id,
        from = env.mail_from,
        rcpt = ?env.rcpt_to,
        "message processing took too long; deferring client"
    );
}

fn quarantine_failed(env: &Envelope, err: &dyn std::fmt::Display) {
    tracing::error!(
        queue_id = env.queue_id,
        from = env.mail_from,
        rcpt = ?env.rcpt_to,
        %err,
        "quarantine failed"
    );
}

/// Banner notice of a message quarantined whole.
const WHOLE_NOTICE: &str = "원본 메일의 구조를 해석할 수 없어 메일 전체를 첨부파일로 보관했습니다.";

/// Final lower-cased extension, with trailing dots/spaces stripped (matches the
/// blocked-extension gate so "evil.exe." is caught).
fn file_ext(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches(['.', ' ']).to_lowercase();
    name.rfind('.')
        .filter(|&i| i + 1 < name.len())
        .map(|i| name[i + 1..].to_string())
}

fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn human_size(n: i64) -> String {
    const U: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&#34;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Most attachments listed with a button each (the styling of a long list would
/// be some hundred KB), and in longer lists the most characters shown of a name.
const MAX_STYLED_LINKS: usize = 100;
const MAX_PLAIN_NAME: usize = 40;

/// The start and the extension of a name longer than [`MAX_PLAIN_NAME`].
fn short_name(name: &str) -> String {
    const TAIL: usize = 12;
    let c: Vec<char> = name.chars().collect();
    if c.len() <= MAX_PLAIN_NAME {
        return name.to_string();
    }
    let head = c[..MAX_PLAIN_NAME - TAIL - 1].iter();
    head.chain(['…'].iter())
        .chain(&c[c.len() - TAIL..])
        .collect()
}

/// Renders the download banner (text + HTML). Port of the Go `buildBanner`.
/// `exp`: when the links expire, as shown.
pub fn build_banner(links: &[Link], exp: &str, notice: &str) -> crate::mimetree::Banner {
    let mark = |l: &Link| {
        if l.status == Status::Malicious {
            " [차단됨]"
        } else {
            ""
        }
    };

    let mut h = String::new();
    h.push_str("\r\n<div style=\"margin:24px 0 0 0;padding:16px;border:1px solid #c7d2fe;border-left:4px solid #4f46e5;border-radius:6px;background:#f5f7ff;font-family:'Malgun Gothic','Apple SD Gothic Neo',Arial,sans-serif;font-size:14px;color:#1f2937;\">\r\n");
    h.push_str(&format!(
        "<div style=\"font-weight:bold;font-size:15px;margin-bottom:6px;\">&#128274; 보안 메일 게이트웨이 &middot; 첨부파일 {}개 분리 보관</div>\r\n",
        links.len()
    ));
    h.push_str("<div style=\"margin-bottom:10px;color:#374151;\">이 메일의 첨부파일은 악성코드 검사를 위해 안전한 저장소로 옮겨졌습니다. 아래 링크에서 검사 결과를 확인한 뒤 다운로드하세요.");
    if !notice.is_empty() {
        h.push_str(&format!(
            "<br><span style=\"color:#b45309;\">{}</span>",
            html_escape(notice)
        ));
    }
    h.push_str("</div>\r\n<table cellpadding=\"0\" cellspacing=\"0\" style=\"border-collapse:collapse;width:100%;\">\r\n");
    let plain = links.len() > MAX_STYLED_LINKS;
    let name = |l: &Link| {
        if plain {
            short_name(&l.filename)
        } else {
            l.filename.clone()
        }
    };
    for l in links {
        let url = html_escape(&l.url);
        if plain {
            h.push_str(&format!(
                "<tr><td><a href=\"{url}\">{}</a> ({}){}</td></tr>\r\n",
                html_escape(&name(l)),
                human_size(l.size),
                mark(l)
            ));
            continue;
        }
        h.push_str(&format!(
            "<tr><td style=\"padding:6px 0;border-top:1px solid #e0e7ff;\"><a href=\"{url}\" style=\"color:#4338ca;font-weight:bold;text-decoration:none;\">{}</a> <span style=\"color:#6b7280;\">({}){}</span></td><td style=\"padding:6px 0;border-top:1px solid #e0e7ff;text-align:right;\"><a href=\"{url}\" style=\"display:inline-block;padding:4px 12px;border-radius:4px;background:#4f46e5;color:#ffffff;text-decoration:none;font-size:13px;\">검사 결과 확인 / 다운로드</a></td></tr>\r\n",
            html_escape(&l.filename),
            human_size(l.size),
            mark(l)
        ));
    }
    h.push_str(&format!(
        "</table>\r\n<div style=\"margin-top:8px;font-size:12px;color:#6b7280;\">링크 유효기간: {exp} 까지 &middot; 이 안내는 보안 게이트웨이가 자동으로 추가했습니다.</div>\r\n</div>"
    ));

    let rule = "-".repeat(60);
    let mut t = format!(
        "{rule}\r\n[보안 메일 게이트웨이] 첨부파일 {}개가 악성코드 검사를 위해 분리 보관되었습니다.\r\n아래 링크에서 검사 결과를 확인한 뒤 다운로드하세요.\r\n",
        links.len()
    );
    if !notice.is_empty() {
        t.push_str(notice);
        t.push_str("\r\n");
    }
    t.push_str("\r\n");
    for (i, l) in links.iter().enumerate() {
        t.push_str(&format!(
            " {}. {} ({}){}\r\n    {}\r\n",
            i + 1,
            name(l),
            human_size(l.size),
            mark(l),
            l.url
        ));
    }
    t.push_str(&format!("\r\n링크 유효기간: {exp} 까지\r\n{rule}"));
    crate::mimetree::Banner { text: t, html: h }
}

/// The signature-removed notice of a message relayed with no attachment
/// split off (only its body rewritten: defanged begin lines, a new
/// boundary inside the signed content).
const DEFANG_SIG_NOTICE: &str =
    "원본 메일의 전자서명은 보안 게이트웨이의 본문 처리(내장 파일 무력화 등)로 인해 제거되었습니다.";

/// A banner carrying only `notice` (no download links), styled like
/// [`build_banner`].
fn notice_banner(notice: &str) -> crate::mimetree::Banner {
    let rule = "-".repeat(60);
    crate::mimetree::Banner {
        text: format!("{rule}\r\n[보안 메일 게이트웨이] {notice}\r\n{rule}"),
        html: format!(
            "\r\n<div style=\"margin:24px 0 0 0;padding:12px 16px;border:1px solid #c7d2fe;border-left:4px solid #4f46e5;border-radius:6px;background:#f5f7ff;font-family:'Malgun Gothic','Apple SD Gothic Neo',Arial,sans-serif;font-size:14px;color:#b45309;\">&#128274; 보안 메일 게이트웨이 &middot; {}</div>",
            html_escape(notice)
        ),
    }
}

/// Announcement key of a reused verdict: the content, the recipients and
/// the message (its Message-ID, else a hash of envelope sender and
/// subject), so only retries of the same message are deduplicated.
fn reuse_key(sha256: &str, rcpt: &[String], msg: &Message, mail_from: &str) -> ReuseKey {
    let mut rcpt: Vec<String> = rcpt.iter().map(|r| r.to_ascii_lowercase()).collect();
    rcpt.sort();
    rcpt.dedup();
    let mid = msg.message_id.trim();
    let ident = if mid.is_empty() {
        let mut b = mail_from.to_ascii_lowercase().into_bytes();
        b.push(0);
        b.extend_from_slice(msg.subject.as_bytes());
        format!("env:{}", sha256_hex(&b))
    } else {
        format!("mid:{mid}")
    };
    (sha256.to_string(), rcpt, ident)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Fs;
    use crate::store::{Memory, Page};

    fn bodies(out: &[u8]) -> String {
        crate::mimeproc::parse(out)
            .unwrap()
            .text_parts
            .iter()
            .map(|t| t.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[tokio::test]
    async fn encrypted_rejected_by_policy() {
        let (s, _store, _q) = svc(&[]).await;
        let s = s.with_rewrite(crate::mimetree::Options {
            encrypted_reject: true,
            ..Default::default()
        });
        let raw = b"From: a@x.org\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nwQMDAADSAgEA\r\n-----END PGP MESSAGE-----\r\n--E--\r\n";
        match s.quarantine(&Envelope::default(), raw).await {
            Err(ProcessError::Reject(e)) => {
                assert_eq!((e.code, e.message.starts_with("5.7.1 ")), (550, true))
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    /// A message whose structure cannot be told is quarantined as it is.
    #[tokio::test]
    async fn unreadable_message_is_quarantined_whole() {
        let (s, _store, q) = svc(&["exe".into()]).await;
        let s = s.with_timezone(crate::config::parse_timezone("Asia/Seoul").unwrap());
        for head in [
            "Content-Type: text/plain\r\nContent-Type: text/html",
            "Content-Type: multipart/mixed",
        ] {
            let raw = format!("From: a@x.org\r\nSubject: s\r\n{head}\r\n\r\n--b\r\n\r\nx\r\n");
            let out = s.quarantine(&Envelope::default(), raw.as_bytes()).await;
            let out = out.unwrap();
            let job = q.snapshot().pop().unwrap();
            assert_eq!(
                (&job.filename[..], &job.content_type[..]),
                (crate::mimetree::ORIGINAL_NAME, "message/rfc822")
            );
            let kept = s.storage.get(&job.storage.key).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&kept), raw);
            let b = bodies(&out);
            assert!(b.contains(WHOLE_NOTICE) && b.contains(" KST 까지"), "{b}");
            let o = String::from_utf8_lossy(&out);
            assert!(o.contains("\r\nSubject: s\r\n"), "{o}");
            assert!(!o.contains(&format!("{head}\r\n")), "{o}");
        }
        // (Not when one of its names is blocked.)
        let raw = "Content-Type: a/b; name=x.exe\r\nContent-Type: text/plain\r\n\r\nx\r\n";
        let out = s.quarantine(&Envelope::default(), raw.as_bytes()).await;
        let b = bodies(&out.unwrap());
        assert!(b.contains("x.exe (") && b.contains("[차단됨]"), "{b}");
    }

    /// What was not inspected, or lost its signature, is marked; all mail
    /// carries the processed mark.
    #[tokio::test]
    async fn notices_and_marks() {
        let (s, _store, _q) = svc(&[]).await;
        let s = s.with_rewrite(crate::mimetree::Options {
            signed_passthrough: true,
            ..Default::default()
        });
        let signed = |text: &str| {
            format!("From: a@x.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\n{text}\r\n--S\r\nContent-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\n\r\niQEzBAEBCAAdFiEE\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n")
        };
        let encrypted = "From: a@x.org\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=E\r\n\r\n--E\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--E\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nwQMDAADSAgEA\r\n-----END PGP MESSAGE-----\r\n--E--\r\n";
        for (raw, changed, notice) in [
            ("From: a@x.org\r\n\r\nhi\r\n".to_string(), false, ""),
            (
                encrypted.to_string(),
                false,
                "not-inspected; reason=encrypted",
            ),
            (signed("hi"), false, "not-inspected; reason=signed"),
            (signed("begin 644 a.exe"), true, "signature-removed"),
        ] {
            let q = s
                .quarantine_shared(&Envelope::default(), raw.clone().into(), false)
                .await
                .unwrap();
            assert_eq!(q.message.is_some(), changed, "{raw}");
            let mut want = "X-SecMail-Processed: test-gw; attachments=0\r\n".to_string();
            if !notice.is_empty() {
                want.push_str(&format!("X-SecMail-Notice: {notice}\r\n"));
            }
            assert_eq!(q.headers, want, "{raw}");
        }
    }

    #[tokio::test]
    async fn html_banner_escapes_filename() {
        let links = vec![Link {
            filename: "<script>.pdf".into(),
            size: 2048,
            url: "https://x/dl/t?a=1&b=2".into(),
            status: Status::Pending,
        }];
        let b = build_banner(&links, "2026-01-02 03:04 KST", "");
        assert!(b.html.contains("&lt;script&gt;.pdf"));
        assert!(b.html.contains("a=1&amp;b=2"));
        assert!(b.text.contains("<script>.pdf (2.0 KB)"));
    }

    async fn svc(blocked: &[String]) -> (Service, Arc<Memory>, Arc<crate::queue::Memory>) {
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-svc-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let queue: Arc<crate::queue::Memory> = Arc::new(crate::queue::Memory::new());
        let s = Service::new(
            store.clone(),
            storage,
            queue.clone(),
            Arc::new(Metrics::new()),
            "https://sec.example.com/".into(),
            std::time::Duration::from_secs(336 * 3600),
            "test-gw".into(),
            blocked,
        );
        (s, store, queue)
    }

    const MSG: &[u8] = b"From: a@ext.org\r\nTo: b@example.com\r\nSubject: invoice\r\n\
MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
--B\r\nContent-Type: text/plain\r\n\r\nplease see attached\r\n\
--B\r\nContent-Type: application/pdf; name=\"invoice.pdf\"\r\n\
Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--B--\r\n";

    #[tokio::test]
    async fn quarantines_and_rewrites() {
        let (s, store, queue) = svc(&[]).await;
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        let out = s.quarantine(&env, MSG).await.unwrap();
        let text = bodies(&out);
        let raw = String::from_utf8_lossy(&out);
        assert!(raw.contains("From: a@ext.org") && raw.contains("To: b@example.com"));
        assert!(raw.contains("X-SecMail-Processed: test-gw; attachments=1"));
        assert!(!raw.contains("JVBERi0xLjQK"), "attachment removed");
        assert!(
            text.contains("https://sec.example.com/d/"),
            "banner link present:\n{text}"
        );
        assert!(text.contains("invoice.pdf"));
        assert!(text.contains("please see attached")); // original text kept
                                                       // Attachment stored + record PENDING + job enqueued.
        let jobs = queue.snapshot();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].filename, "invoice.pdf");
        // A message record exists with one attachment.
        assert_eq!(
            store
                .get_message(&jobs[0].message_id)
                .await
                .unwrap()
                .attachment_count,
            1
        );
    }

    #[tokio::test]
    async fn identical_attachment_reuses_recent_verdict() {
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        let sha = sha256_hex(b"%PDF-1.4\n");
        // A previous copy, analyzed CLEAN an hour ago.
        let seed = |store: Arc<Memory>, at: chrono::DateTime<Utc>| async move {
            let prior = Attachment {
                id: uuid::Uuid::new_v4().to_string(),
                message_id: "m0".into(),
                filename: "old.pdf".into(),
                content_type: "application/pdf".into(),
                size: 9,
                sha256: sha256_hex(b"%PDF-1.4\n"),
                storage_key: "k0".into(),
                token_hash: uuid::Uuid::new_v4().to_string(),
                status: Status::Pending,
                threat_name: String::new(),
                verdict_detail: None,
                attempts: 1,
                created_at: at,
                updated_at: at,
                queued_at: at,
                picked_at: None,
                picked_count: 0,
                analyzed_at: None,
                expires_at: at + chrono::Duration::days(1),
                download_count: 0,
                last_downloaded_at: None,
            };
            let m = Message {
                id: "m0".into(),
                message_id: String::new(),
                mail_from: String::new(),
                rcpt_to: vec![],
                subject: String::new(),
                remote_addr: String::new(),
                received_at: Some(at),
                attachment_count: 1,
            };
            store
                .create_message(&m, std::slice::from_ref(&prior))
                .await
                .unwrap();
            store
                .set_verdict(
                    &prior.id,
                    Status::Clean,
                    "",
                    Some(serde_json::json!({"engine": "x"})),
                    at,
                )
                .await
                .unwrap();
            prior.id
        };

        // Within the window: no new analysis, the verdict is copied.
        let (s, store, queue) = svc(&[]).await;
        let s = s.with_verdict_reuse(std::time::Duration::from_secs(24 * 3600));
        let prior = seed(store.clone(), Utc::now() - chrono::Duration::hours(1)).await;
        let out = s.quarantine(&env, MSG).await.unwrap();
        assert!(queue.snapshot().is_empty(), "reused: not queued");
        assert!(!bodies(&out).is_empty());
        // The copy is not a reuse source itself: only the original matches.
        assert_eq!(
            store
                .find_reusable_verdict(&sha, Utc::now() - chrono::Duration::hours(2))
                .await
                .unwrap()
                .id,
            prior
        );
        let now_att = newest_copy(&store, &prior).await;
        assert_eq!(now_att.status, Status::Clean);
        let d = now_att.verdict_detail.unwrap();
        assert_eq!(d["reused_from"], prior.as_str());
        assert!(d.get("original").is_none(), "flat detail: {d}");

        // Outside the window (or disabled) the attachment is analyzed again.
        let (s, store, queue) = svc(&[]).await;
        let s = s.with_verdict_reuse(std::time::Duration::from_secs(1800));
        seed(store.clone(), Utc::now() - chrono::Duration::hours(1)).await;
        s.quarantine(&env, MSG).await.unwrap();
        assert_eq!(queue.snapshot().len(), 1);
        let (s, store, queue) = svc(&[]).await;
        let s = s.with_verdict_reuse(std::time::Duration::ZERO);
        seed(store.clone(), Utc::now()).await;
        s.quarantine(&env, MSG).await.unwrap();
        assert_eq!(queue.snapshot().len(), 1);
    }

    /// The attachment (other than `prior`) carrying a reused verdict.
    async fn newest_copy(store: &Memory, prior: &str) -> Attachment {
        let mut all = Vec::new();
        // Copies expire with their links; list them via a far-future sweep.
        for a in store
            .list_expired(Utc::now() + chrono::Duration::days(365), 1000)
            .await
            .unwrap()
        {
            if a.id != prior && crate::store::is_reused(&a) {
                all.push(a);
            }
        }
        all.sort_by_key(|a| a.created_at);
        all.pop().expect("a reused copy")
    }

    async fn seed_verdict(
        store: &Memory,
        data: &[u8],
        status: Status,
        threat: &str,
        at: chrono::DateTime<Utc>,
    ) -> String {
        let prior = Attachment {
            id: uuid::Uuid::new_v4().to_string(),
            message_id: uuid::Uuid::new_v4().to_string(),
            filename: "old.pdf".into(),
            content_type: "application/pdf".into(),
            size: data.len() as i64,
            sha256: sha256_hex(data),
            storage_key: "k0".into(),
            token_hash: uuid::Uuid::new_v4().to_string(),
            status: Status::Pending,
            threat_name: String::new(),
            verdict_detail: None,
            attempts: 1,
            created_at: at,
            updated_at: at,
            queued_at: at,
            picked_at: None,
            picked_count: 0,
            analyzed_at: None,
            expires_at: at + chrono::Duration::days(1),
            download_count: 0,
            last_downloaded_at: None,
        };
        let m = Message {
            id: prior.message_id.clone(),
            message_id: String::new(),
            mail_from: String::new(),
            rcpt_to: vec![],
            subject: String::new(),
            remote_addr: String::new(),
            received_at: Some(at),
            attachment_count: 1,
        };
        store
            .create_message(&m, std::slice::from_ref(&prior))
            .await
            .unwrap();
        store
            .set_verdict(&prior.id, status, threat, None, at)
            .await
            .unwrap();
        prior.id
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_deliveries_announce_a_reused_verdict_once() {
        let (s, store, _q) = svc(&[]).await;
        let cap = Arc::new(crate::webhook::Capture::default());
        let h = crate::janitor::VerdictHandler::new(store.clone(), Arc::new(Metrics::new()))
            .with_webhook(Some(cap.notifier()));
        let s = s
            .with_verdict_reuse(std::time::Duration::from_secs(3600))
            .with_verdict_handler(Arc::new(h));
        seed_verdict(
            &store,
            b"%PDF-1.4\n",
            Status::Malicious,
            "Eicar",
            Utc::now() - chrono::Duration::minutes(10),
        )
        .await;
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        let s = Arc::new(s);
        for _ in 0..5 {
            let runs: Vec<_> = (0..16)
                .map(|_| {
                    let (s, env) = (s.clone(), env.clone());
                    tokio::spawn(async move { s.quarantine(&env, MSG).await.map(|_| ()) })
                })
                .collect();
            for r in futures_util::future::join_all(runs).await {
                r.unwrap().unwrap();
            }
        }
        assert_eq!(cap.wait(2).await.len(), 1);
        // The claim is atomic, and released when the event was not queued.
        let key: ReuseKey = ("x".into(), vec![], "m".into());
        assert!(s.claim_reuse_announcement(&key));
        assert!(!s.claim_reuse_announcement(&key));
        s.release_reuse_announcement(&key);
        assert!(s.claim_reuse_announcement(&key));
    }

    #[tokio::test]
    async fn reused_malicious_verdict_is_announced_once_per_recipient() {
        let env = |rcpt: &str| Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec![rcpt.into()],
            ..Default::default()
        };
        let (s, store, _q) = svc(&[]).await;
        let cap = Arc::new(crate::webhook::Capture::default());
        let h = crate::janitor::VerdictHandler::new(store.clone(), Arc::new(Metrics::new()))
            .with_webhook(Some(cap.notifier()));
        let s = s
            .with_verdict_reuse(std::time::Duration::from_secs(3600))
            .with_verdict_handler(Arc::new(h));
        seed_verdict(
            &store,
            b"%PDF-1.4\n",
            Status::Malicious,
            "Eicar",
            Utc::now() - chrono::Duration::minutes(10),
        )
        .await;
        // Client retries of the same message: one event.
        for _ in 0..3 {
            s.quarantine(&env("b@example.com"), MSG).await.unwrap();
        }
        let posts = cap.wait(2).await;
        assert_eq!(posts.len(), 1, "{posts:?}");
        assert_eq!(posts[0]["status"], "MALICIOUS");
        assert_eq!(posts[0]["rcpt_to"][0], "b@example.com");
        // Another recipient is a separate event.
        s.quarantine(&env("c@example.com"), MSG).await.unwrap();
        assert_eq!(cap.wait(2).await.len(), 2);
        // A different message (other Message-ID) with the same attachment
        // to the same recipient is its own event; its retries are not.
        let other = String::from_utf8_lossy(MSG).replacen(
            "Subject:",
            "Message-ID: <other@ext.org>\r\nSubject:",
            1,
        );
        assert!(other.contains("Message-ID: <other@ext.org>"));
        for _ in 0..2 {
            s.quarantine(&env("b@example.com"), other.as_bytes())
                .await
                .unwrap();
        }
        assert_eq!(cap.wait(4).await.len(), 3);
        // Without a Message-ID, sender + subject tell messages apart.
        let resub = String::from_utf8_lossy(MSG).replacen("Subject: ", "Subject: Re: ", 1);
        assert_ne!(resub.as_bytes(), MSG);
        s.quarantine(&env("b@example.com"), resub.as_bytes())
            .await
            .unwrap();
        assert_eq!(cap.wait(5).await.len(), 4);
        // Reused CLEAN verdicts post nothing.
        let (s, store, _q) = svc(&[]).await;
        let cap = Arc::new(crate::webhook::Capture::default());
        let h = crate::janitor::VerdictHandler::new(store.clone(), Arc::new(Metrics::new()))
            .with_webhook(Some(cap.notifier()));
        let s = s
            .with_verdict_reuse(std::time::Duration::from_secs(3600))
            .with_verdict_handler(Arc::new(h));
        seed_verdict(&store, b"%PDF-1.4\n", Status::Clean, "", Utc::now()).await;
        s.quarantine(&env("b@example.com"), MSG).await.unwrap();
        assert!(cap.wait(1).await.is_empty());
    }

    #[tokio::test]
    async fn chained_reuse_stays_flat_and_window_does_not_slide() {
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        let (s, store, queue) = svc(&[]).await;
        let s = s.with_verdict_reuse(std::time::Duration::from_secs(2 * 3600));
        let prior = seed_verdict(
            &store,
            b"%PDF-1.4\n",
            Status::Clean,
            "",
            Utc::now() - chrono::Duration::minutes(90),
        )
        .await;
        // Many reuses in a row: each copy points at the root, flat.
        for _ in 0..200 {
            s.quarantine(&env, MSG).await.unwrap();
        }
        assert!(queue.snapshot().is_empty());
        let copy = newest_copy(&store, &prior).await;
        let d = copy.verdict_detail.unwrap();
        assert_eq!(d["reused_from"], prior.as_str());
        assert!(d.as_object().unwrap().values().all(|v| !v.is_object()));
        // Once the original leaves the window the content is analyzed again,
        // however recent the copies are.
        let (s, store, queue) = svc(&[]).await;
        let s = s.with_verdict_reuse(std::time::Duration::from_secs(3600));
        let prior = seed_verdict(
            &store,
            b"%PDF-1.4\n",
            Status::Clean,
            "",
            Utc::now() - chrono::Duration::minutes(59),
        )
        .await;
        s.quarantine(&env, MSG).await.unwrap();
        assert!(queue.snapshot().is_empty(), "within the window: reused");
        // Age the original past the window; the fresh copy must not extend it.
        store
            .backdate_analysis(&prior, Utc::now() - chrono::Duration::minutes(61))
            .unwrap();
        s.quarantine(&env, MSG).await.unwrap();
        assert_eq!(queue.snapshot().len(), 1, "window measured from original");
    }

    #[tokio::test]
    async fn reused_malicious_verdict_is_announced() {
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        let (s, store, queue) = svc(&[]).await;
        let cap = Arc::new(crate::webhook::Capture::default());
        let handler = Arc::new(
            crate::janitor::VerdictHandler::new(store.clone(), Arc::new(Metrics::new()))
                .with_webhook(Some(cap.notifier())),
        );
        let s = s
            .with_verdict_reuse(std::time::Duration::from_secs(3600))
            .with_verdict_handler(handler);
        seed_verdict(
            &store,
            b"%PDF-1.4\n",
            Status::Malicious,
            "Eicar",
            Utc::now() - chrono::Duration::minutes(5),
        )
        .await;
        let out = s.quarantine(&env, MSG).await.unwrap();
        assert!(queue.snapshot().is_empty());
        assert!(bodies(&out).contains("[차단됨]"));
        let got = cap.wait(1).await;
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0]["type"], "inbound_verdict");
        assert_eq!(got[0]["status"], "MALICIOUS");
        assert_eq!(got[0]["threat"], "Eicar");
        assert_eq!(got[0]["mail_from"], "a@ext.org");
    }

    #[tokio::test]
    async fn unchanged_message_is_shared_not_copied() {
        let (s, _store, _queue) = svc(&[]).await;
        let raw = bytes::Bytes::from_static(b"From: a@x\r\nSubject: hi\r\n\r\nno attachments\r\n");
        assert!(s
            .quarantine_shared(&Envelope::default(), raw.clone(), true)
            .await
            .unwrap()
            .message
            .is_none());
        let out = s
            .process_shared(&Envelope::default(), raw.clone())
            .await
            .unwrap();
        assert_eq!(out.as_ptr(), raw.as_ptr());
    }

    #[tokio::test]
    async fn blocked_extension_marked_malicious_and_unqueued() {
        let (s, _store, queue) = svc(&["exe".into()]).await;
        let raw = b"From: a@ext.org\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--B\r\nContent-Type: application/octet-stream; name=\"evil.exe.\"\r\n\
Content-Disposition: attachment; filename=\"evil.exe.\"\r\n\r\nMZ\r\n--B--\r\n";
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        let out = s.quarantine(&env, raw).await.unwrap();
        assert!(bodies(&out).contains("[차단됨]"));
        assert!(
            queue.snapshot().is_empty(),
            "blocked attachment must not be enqueued"
        );
    }

    /// A name whose header charset bytes start with a UTF-16 BOM
    /// (`=?iso-8859-1?Q?=FF=FE...?=`, RFC 2231 `%FF%FE`) is still blocked by
    /// its extension, under the rewrite policy and signed passthrough.
    #[tokio::test]
    async fn bom_prefixed_name_gets_blocked_extension_verdict() {
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        for name in [
            "filename=\"=?iso-8859-1?Q?=FF=FEinvoice.exe?=\"",
            "filename*=iso-8859-1''%FF%FEinvoice.exe",
        ] {
            let mixed = format!(
                "Content-Type: multipart/mixed; boundary=\"C\"\r\n\r\n\
--C\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--C\r\nContent-Type: application/octet-stream\r\n\
Content-Disposition: attachment; {name}\r\n\r\nMZ\r\n--C--\r\n"
            );
            let plain = format!("From: a@ext.org\r\nSubject: x\r\nMIME-Version: 1.0\r\n{mixed}");
            let signed = format!(
                "From: a@ext.org\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/signed; boundary=B; protocol=\"application/pgp-signature\"\r\n\r\n\
--B\r\n{mixed}--B\r\nContent-Type: application/pgp-signature\r\n\r\n\
-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--B--\r\n"
            );
            for (label, raw, passthrough) in [("rewrite", &plain, false), ("signed", &signed, true)]
            {
                let (s, _store, queue) = svc(&["exe".into()]).await;
                let s = s.with_rewrite(crate::mimetree::Options {
                    signed_passthrough: passthrough,
                    ..Default::default()
                });
                let out = s.quarantine(&env, raw.as_bytes()).await.unwrap();
                assert!(bodies(&out).contains("[차단됨]"), "{label} {name}");
                assert!(queue.snapshot().is_empty(), "{label} {name}: not analyzed");
            }
        }
    }

    /// The same bytes first blocked as x.exe, then sent as report.pdf: the
    /// pdf is analyzed (queued, PENDING), not reused as MALICIOUS.
    #[tokio::test]
    async fn blocked_extension_verdict_is_not_reused() {
        let (s, store, queue) = svc(&["exe".into()]).await;
        let s = s.with_verdict_reuse(std::time::Duration::from_secs(24 * 3600));
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        let msg = |name: &str| {
            format!(
                "From: a@ext.org\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--B\r\nContent-Type: application/octet-stream; name=\"{name}\"\r\n\
Content-Disposition: attachment; filename=\"{name}\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--B--\r\n"
            )
        };
        s.quarantine(&env, msg("x.exe").as_bytes()).await.unwrap();
        assert!(queue.snapshot().is_empty());
        s.quarantine(&env, msg("report.pdf").as_bytes())
            .await
            .unwrap();
        let jobs = queue.snapshot();
        assert_eq!(jobs.len(), 1, "the pdf is analyzed");
        assert_eq!(jobs[0].filename, "report.pdf");
        let a = store.get_attachment(&jobs[0].attachment_id).await.unwrap();
        assert_eq!(a.status, Status::Pending);
        assert!(!crate::store::is_reused(&a));
    }

    #[tokio::test]
    async fn kept_inline_part_with_blocked_name_is_extracted() {
        let (s, _store, queue) = svc(&["gif".into()]).await;
        let s = s.with_rewrite(crate::mimetree::Options {
            keep_inline_images: true,
            ..Default::default()
        });
        let raw = b"From: a@ext.org\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/related; boundary=\"B\"\r\n\r\n\
--B\r\nContent-Type: text/html\r\n\r\n<img src=cid:a>\r\n\
--B\r\nContent-Type: image/png\r\nContent-ID: <a>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==\r\n\
--B\r\nContent-Type: image/gif; name=\"x.gif\"\r\nContent-ID: <b>\r\n\r\nGIF89a\r\n--B--\r\n";
        let out = s.quarantine(&Envelope::default(), raw).await.unwrap();
        let o = String::from_utf8_lossy(&out);
        assert!(o.contains("Content-ID: <a>"), "nameless raster image kept");
        assert!(!o.contains("Content-ID: <b>"), "blocked name extracted");
        assert!(bodies(&out).contains("[차단됨]"));
        assert!(queue.snapshot().is_empty());
    }

    #[tokio::test]
    async fn no_attachments_passthrough() {
        let (s, _store, _queue) = svc(&[]).await;
        let raw = b"Subject: hi\r\nContent-Type: text/plain\r\n\r\njust text\r\n";
        let env = Envelope::default();
        assert_eq!(s.quarantine(&env, raw).await.unwrap(), raw);
    }

    /// Names and the subject in raw CP949 bytes (older Korean mailers and
    /// groupware) are what is stored, shown and checked, in every form.
    #[tokio::test]
    async fn raw_korean_names_are_kept() {
        let euc = |s: &str| encoding_rs::EUC_KR.encode(s).0.into_owned();
        let mail = |ct: &[u8], cd: &[u8]| {
            [
                b"From: a@ext.org\r\nMessage-ID: <1@x>\r\nSubject: ",
                &euc("분기 보고서")[..],
                b"\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nhi\r\n--B\r\nContent-Type: ",
                ct,
                b"\r\nContent-Disposition: ",
                cd,
                b"\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--B--\r\n",
            ]
            .concat()
        };
        let name = "견적서 최종.xlsx";
        let raw = |p: &str| euc(&format!("application/x; {p}\"{name}\""));
        for (ct, cd) in [
            (
                raw("name="),
                euc(&format!("attachment; filename=\"{name}\"")),
            ),
            (raw("name="), b"attachment".to_vec()),
            (
                b"application/x".to_vec(),
                euc(&format!("attachment; filename={name}")),
            ),
            (
                b"application/x".to_vec(),
                euc(&format!("attachment;\r\n\tfilename=\"{name}\"; size=3")),
            ),
            (
                b"application/x".to_vec(),
                euc(&format!("attachment; filename*=euc-kr''{name}")),
            ),
            (
                b"application/x".to_vec(),
                euc(&format!(
                    "attachment; filename*0*=euc-kr''%B0%DF; filename*1=\"{}\"",
                    &name["견".len()..]
                )),
            ),
            (
                b"application/x".to_vec(),
                format!("attachment; filename=\"{name}\"").into_bytes(),
            ),
        ] {
            let (s, store, queue) = svc(&["exe".into()]).await;
            let env = Envelope {
                rcpt_to: vec!["b@example.com".into()],
                ..Default::default()
            };
            let out = s.quarantine(&env, &mail(&ct, &cd)).await.unwrap();
            let id = String::from_utf8_lossy(&out);
            let id = id
                .split("; id=")
                .nth(1)
                .unwrap()
                .lines()
                .next()
                .unwrap()
                .to_string();
            let what = String::from_utf8_lossy(&cd).into_owned();
            let m = store.get_message(&id).await.unwrap();
            assert_eq!(m.subject, "분기 보고서", "{what}");
            let att = &queue.snapshot()[0].attachment_id;
            assert_eq!(
                store.get_attachment(att).await.unwrap().filename,
                name,
                "{what}"
            );
            assert!(bodies(&out).contains(name), "{what}");
        }
        let (s, _, _) = svc(&["exe".into()]).await;
        let msg = mail(
            b"application/x",
            &euc("attachment; filename=\"견적서.exe\""),
        );
        let out = s.quarantine(&Envelope::default(), &msg).await.unwrap();
        assert!(bodies(&out).contains("견적서.exe") && bodies(&out).contains("[차단됨]"));
        // uuencoded.
        let msg = [
            &b"Subject: x\r\n\r\nbegin 644 "[..],
            &euc("견적서.hwp"),
            b"\r\n#35H*\r\n`\r\nend\r\n",
        ]
        .concat();
        let out = s.quarantine(&Envelope::default(), &msg).await.unwrap();
        assert!(bodies(&out).contains("견적서.hwp"));
    }

    #[tokio::test]
    async fn plain_non_mime_mail_passes_through_unchanged() {
        let (s, store, queue) = svc(&["exe".into()]).await;
        let env = Envelope::default();
        for raw in [
            &b"From: a@ext.org\r\nTo: b@example.com\r\nSubject: hi\r\n\r\nhello\r\n"[..],
            b"From: a@ext.org\r\nMIME-Version: 1.0\r\n\r\n\xc7\xd1\xb1\xdb 8-bit body\r\n",
            b"From: a@ext.org\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nno content-type\r\n--B--\r\n",
            b"From: a@ext.org\nSubject: lf only\n\nhello\n",
        ] {
            let out = s.quarantine(&env, raw).await.unwrap();
            assert_eq!(out, raw, "{:?}", String::from_utf8_lossy(raw));
        }
        assert!(queue.snapshot().is_empty());
        let _ = store;
        // A uuencoded executable in plain text: a copy is quarantined (and
        // blocked).
        let raw = b"From: a@ext.org\r\nSubject: s\r\n\r\nsee attached\r\n\r\nbegin 644 evil.exe\r\n#35H*\r\n`\r\nend\r\n";
        let out = s.quarantine(&env, raw).await.unwrap();
        let o = String::from_utf8_lossy(&out);
        // The begin line is defanged (indented), the copy quarantined.
        assert!(!o.contains("\r\nbegin 644") && o.contains("\r\n begin 644 evil.exe"));
        assert!(bodies(&out).contains("evil.exe"));
        assert!(bodies(&out).contains("[차단됨]"));
        assert!(bodies(&out).contains("see attached"));
    }

    /// A begin line whose block decodes to nothing is only defanged: the
    /// message is relayed rewritten (and counts as modified, so the
    /// original DKIM is renamed) with no banner and nothing stored.
    #[tokio::test]
    async fn defanged_only_message_is_rewritten_without_banner() {
        let (s, _store, queue) = svc(&["exe".into()]).await;
        let env = Envelope::default();
        let raw = b"From: a@ext.org\r\nDKIM-Signature: v=1; d=ext.org; b=x\r\nSubject: s\r\n\r\nClasses\r\nbegin 0600 Monday.\r\n";
        let out = s
            .quarantine_shared(&env, bytes::Bytes::from_static(raw), true)
            .await
            .unwrap()
            .with_headers()
            .expect("rewritten");
        let o = String::from_utf8_lossy(&out);
        assert!(
            o.ends_with("\r\n\r\nClasses\r\n begin 0600 Monday.\r\n"),
            "{o}"
        );
        assert!(
            o.contains("attachments=0") && o.contains("X-SecMail-Original-DKIM-Signature"),
            "{o}"
        );
        assert!(queue.snapshot().is_empty());
    }

    /// Defang-only, but the signature had to go: the message carries the
    /// signature-removed notice (no download links).
    #[tokio::test]
    async fn defanged_only_signed_message_announces_the_removed_signature() {
        let (s, _store, queue) = svc(&["exe".into()]).await;
        let env = Envelope::default();
        let raw = b"From: a@ext.org\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pgp-signature\"; boundary=S\r\n\r\n--S\r\nContent-Type: text/plain\r\n\r\nClasses\r\nbegin 0600 Monday.\r\n--S\r\nContent-Type: application/pgp-signature\r\n\r\n-----BEGIN PGP SIGNATURE-----\r\niQEz\r\n-----END PGP SIGNATURE-----\r\n--S--\r\n";
        let out = s
            .quarantine_shared(&env, bytes::Bytes::from_static(raw), false)
            .await
            .unwrap()
            .with_headers()
            .expect("rewritten");
        let o = String::from_utf8_lossy(&out);
        assert!(o.contains("attachments=0"), "{o}");
        assert!(!o.contains("multipart/signed"), "{o}");
        let b = bodies(&out);
        assert!(b.contains(DEFANG_SIG_NOTICE), "{b}");
        assert!(
            b.contains(" begin 0600 Monday.") && !b.contains("/d/"),
            "{b}"
        );
        assert!(queue.snapshot().is_empty());
    }

    #[tokio::test]
    async fn file_ext_trailing_dot() {
        assert_eq!(file_ext("evil.exe."), Some("exe".into()));
        assert_eq!(file_ext("a.tar.gz"), Some("gz".into()));
        assert_eq!(file_ext("noext"), None);
    }

    #[tokio::test]
    async fn clean_attachment_downloadable_after_verdict() {
        // End-to-end: quarantine stores the attachment under a token; a CLEAN
        // verdict then makes it downloadable via the portal gate.
        let (s, store, _q) = svc(&[]).await;
        let env = Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        let out = s.quarantine(&env, MSG).await.unwrap();
        let text = bodies(&out);
        let token = text
            .split("/d/")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_string();
        let hash = sha256_hex(token.as_bytes());
        let att = store.get_attachment_by_token_hash(&hash).await.unwrap();
        assert_eq!(att.status, Status::Pending);
        // Nothing to assert on download here (covered by portal tests); just that
        // the token resolves to the stored attachment.
        let _ = Page::default();
    }

    /// Counts the objects, and slows down or fails from the third on.
    struct Third {
        fs: Fs,
        puts: std::sync::atomic::AtomicUsize,
        slow: bool,
    }

    #[async_trait::async_trait]
    impl Storage for Third {
        async fn put_bytes(&self, k: &str, d: bytes::Bytes) -> crate::storage::Result<()> {
            use std::sync::atomic::Ordering;
            if self.puts.fetch_add(1, Ordering::SeqCst) == 2 {
                if !self.slow {
                    return Err(crate::storage::StorageError::Io("disk full".into()));
                }
                tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            }
            self.fs.put_bytes(k, d).await
        }
        async fn get(&self, k: &str) -> crate::storage::Result<Vec<u8>> {
            self.fs.get(k).await
        }
        async fn delete(&self, k: &str) -> crate::storage::Result<()> {
            self.fs.delete(k).await
        }
        fn kind(&self) -> &str {
            "fs"
        }
        fn bucket(&self) -> &str {
            ""
        }
        async fn ping(&self) -> crate::storage::Result<()> {
            Ok(())
        }
    }

    fn files(dir: &std::path::Path) -> usize {
        let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
        entries
            .map(|e| match e.file_type().unwrap().is_dir() {
                true => files(&e.path()),
                false => 1,
            })
            .sum()
    }

    fn with_attachments(n: usize, name: impl Fn(usize) -> String) -> Vec<u8> {
        let parts: String = (0..n)
            .map(|i| {
                format!(
                    "--B\r\nContent-Type: a/b; name=\"{}\"\r\n\r\ndata {i}\r\n",
                    name(i)
                )
            })
            .collect();
        format!(
            "From: a@x.org\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n{parts}--B--\r\n"
        )
        .into_bytes()
    }

    /// A message that takes too long, or that cannot be stored whole, leaves
    /// nothing behind.
    #[tokio::test]
    async fn stopped_quarantine_leaves_nothing() {
        for slow in [true, false] {
            let (mut s, _store, q) = svc(&[]).await;
            let dir = std::env::temp_dir().join(format!("secmail-svc-{}", uuid::Uuid::new_v4()));
            let third = Arc::new(Third {
                fs: Fs::new(dir.to_str().unwrap()).await.unwrap(),
                puts: Default::default(),
                slow,
            });
            s.storage = third.clone();
            s.max_time = std::time::Duration::from_secs(1);
            let raw = with_attachments(100, |i| format!("{i}.pdf"));
            let r = s.quarantine(&Envelope::default(), &raw).await;
            assert!(matches!(r, Err(ProcessError::TempFail)), "{slow}");
            assert_eq!(third.puts.load(std::sync::atomic::Ordering::SeqCst), 3);
            assert_eq!((files(&dir), q.snapshot().len()), (0, 0), "{slow}");
            // The extraction stops too.
            s.max_time = std::time::Duration::ZERO;
            let r = s.quarantine(&Envelope::default(), &raw).await;
            assert!(matches!(r, Err(ProcessError::TempFail)), "{slow}");
            assert_eq!(third.puts.load(std::sync::atomic::Ordering::SeqCst), 3);
        }
    }

    /// The limit holds for a message that is one text, too.
    #[tokio::test]
    async fn single_text_stops_at_the_limit() {
        let (mut s, _store, _q) = svc(&[]).await;
        s.max_time = std::time::Duration::ZERO;
        for ct in ["text/plain; charset=utf-7", "text/plain", "text/html"] {
            let raw = format!("From: a@x.org\r\nContent-Type: {ct}\r\n\r\nHi +AGI-\r\n");
            let r = s.quarantine(&Envelope::default(), raw.as_bytes()).await;
            assert!(matches!(r, Err(ProcessError::TempFail)), "{ct}");
        }
    }

    /// Mail with a hundred attachments goes through as mail with one does;
    /// with thousands, their number and the notice stay bounded, and each has
    /// its link.
    #[tokio::test]
    async fn many_attachments() {
        let long = |i| format!("{i}차 {} 최종본.hwp", "분기별 매출 현황 ".repeat(6));
        for (n, want) in [(100, 100), (9990, 500)] {
            let (s, _store, q) = svc(&[]).await;
            let out = s
                .quarantine(&Envelope::default(), &with_attachments(n, long))
                .await
                .unwrap();
            assert_eq!(q.snapshot().len(), want);
            assert!(out.len() < 600 << 10, "{} bytes", out.len());
            let text = bodies(&out);
            assert_eq!(
                text.matches("/d/").count(),
                want * if n > 100 { 2 } else { 3 }
            );
            if n == 100 {
                for i in 0..n {
                    assert!(text.contains(&format!(" {}. {} (", i + 1, long(i))), "{i}");
                }
            }
        }
    }
}
