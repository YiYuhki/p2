//! Outbound DLP notifications. Port of the Go `internal/outbound/notices.go`
//! and `internal/digest`.
//!
//! * DLP admins get a mail for every notify/hold/block decision; for a hold it
//!   carries the `/dlp/{token}` review link (the only place the plaintext
//!   review token ever exists outside the store's hash).
//! * With `notify_sender`, a sender in one of our own domains is told that the
//!   message was flagged/held/blocked, and later whether a held message was
//!   released, rejected or expired.
//! * [`Digest`] mails a periodic summary of the review backlog.
//!
//! Notices are always sent off the SMTP transaction ([`Notifier::spawn_detection`]
//! and friends spawn a task): a slow or failing notification relay never
//! delays or fails mail flow.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::config::{ACTION_BLOCK, ACTION_HOLD, ACTION_NOTIFY};
use crate::dlp::Report;
use crate::janitor::SmtpMailer;
use crate::model::{Hold, HoldStatus};
use crate::portal::HoldReviewer;
use crate::smtpclient::Options as SmtpOptions;
use crate::store::{Page, Store, StoreError};

/// Display name on notification mails.
pub const FROM_NAME: &str = "보안 메일 게이트웨이";

/// Notices queued or in flight above this are dropped (and logged) so a dead
/// relay cannot pile up unbounded tasks.
const MAX_PENDING: usize = 1024;

/// How long a reviewer's reject waits for the sender notice before answering
/// (the notice keeps going in the background after that).
const DECISION_WAIT: Duration = Duration::from_secs(10);

/// Delivers one finished notice.
#[async_trait]
pub trait NoticeSender: Send + Sync {
    async fn send(&self, to: &[String], subject: &str, body: &str) -> Result<(), String>;
}

#[async_trait]
impl NoticeSender for SmtpMailer {
    async fn send(&self, to: &[String], subject: &str, body: &str) -> Result<(), String> {
        self.send_to(to, subject, body).await
    }
}

/// One recorded notice (see [`RecordingSender`]).
#[derive(Clone, Debug)]
pub struct SentNotice {
    pub to: Vec<String>,
    pub subject: String,
    pub body: String,
}

/// A [`NoticeSender`] that records instead of sending (tests, dry setups).
#[derive(Default)]
pub struct RecordingSender {
    pub sent: Mutex<Vec<SentNotice>>,
}

impl RecordingSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sent(&self) -> Vec<SentNotice> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl NoticeSender for RecordingSender {
    async fn send(&self, to: &[String], subject: &str, body: &str) -> Result<(), String> {
        self.sent.lock().unwrap().push(SentNotice {
            to: to.to_vec(),
            subject: subject.to_string(),
            body: body.to_string(),
        });
        Ok(())
    }
}

/// What the notifier needs from the configuration.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// `dlp.admins`: receive every detection notice and the review links.
    pub admins: Vec<String>,
    /// `dlp.notify_from`: envelope/header sender of notices. Empty disables
    /// all notices.
    pub from: String,
    /// `dlp.notify_sender`.
    pub notify_sender: bool,
    /// Domains whose senders may get notices (the outbound sender domains).
    /// A sender outside them never gets one (no backscatter).
    pub own_domains: Vec<String>,
    /// `portal.public_base_url` (no trailing slash needed).
    pub public_base_url: String,
    /// Display time zone of times in notices.
    pub tz: crate::config::DisplayZone,
}

/// A flagged outbound message (notify / hold / block).
#[derive(Debug)]
pub struct Detection {
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    pub subject: String,
    pub report: Report,
    pub action: String,
    /// `/dlp/{token}` link for a hold (empty otherwise).
    pub review_url: String,
    pub hold_expires: Option<DateTime<Utc>>,
}

/// Which notices a [`Notifier::notify_detection`] call delivered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Delivered {
    pub admins: bool,
    pub sender: bool,
}

/// Renders and sends DLP notices.
pub struct Notifier {
    sender: Arc<dyn NoticeSender>,
    opts: Options,
    pending: AtomicUsize,
}

fn domain_of(addr: &str) -> String {
    addr.rsplit_once('@')
        .map(|(_, d)| d)
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Whether `addr`'s domain is one of `domains` (".example.com" matches
/// subdomains).
pub fn domain_match(addr: &str, domains: &[String]) -> bool {
    let d = domain_of(addr);
    !d.is_empty()
        && domains.iter().any(|x| {
            let x = x.to_ascii_lowercase();
            d == x || (x.starts_with('.') && d.ends_with(&x))
        })
}

/// Findings as an indented list (masked samples only).
pub fn findings_text(rep: &Report) -> String {
    let mut b = String::new();
    for f in &rep.findings {
        b.push_str(&format!(
            "  - {} {}건 · 위치: {}",
            f.name, f.count, f.location
        ));
        if !f.samples.is_empty() {
            b.push_str(&format!(" · 예: {}", f.samples.join(", ")));
        }
        b.push('\n');
    }
    for e in &rep.encrypted {
        b.push_str(&format!("  - 암호 잠김(내용 확인 불가): {e}\n"));
    }
    for u in &rep.uninspectable {
        b.push_str(&format!("  - 검사 불가: {u}\n"));
    }
    b
}

/// The findings blob stored on a hold (masked samples only).
#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct StoredFinding {
    name: String,
    severity: String,
    location: String,
    count: i64,
    samples: Vec<String>,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct StoredReport {
    findings: Vec<StoredFinding>,
    uninspectable: Vec<String>,
    encrypted: Vec<String>,
}

fn stored_report(v: &Option<serde_json::Value>) -> StoredReport {
    v.as_ref()
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

fn stored_findings_text(rep: &StoredReport) -> String {
    let mut b = String::new();
    for f in &rep.findings {
        b.push_str(&format!(
            "  - {} {}건 · 위치: {}",
            f.name, f.count, f.location
        ));
        if !f.samples.is_empty() {
            b.push_str(&format!(" · 예: {}", f.samples.join(", ")));
        }
        b.push('\n');
    }
    for e in &rep.encrypted {
        b.push_str(&format!("  - 암호 잠김(내용 확인 불가): {e}\n"));
    }
    for u in &rep.uninspectable {
        b.push_str(&format!("  - 검사 불가: {u}\n"));
    }
    b
}

fn top_severity(rep: &StoredReport) -> &'static str {
    let rank = |s: &str| match s {
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    };
    match rep
        .findings
        .iter()
        .map(|f| rank(&f.severity))
        .max()
        .unwrap_or(0)
    {
        3 => "high",
        2 => "medium",
        1 => "low",
        _ => "-",
    }
}

/// The envelope sender as shown to people: "<>" for the null sender.
fn shown_sender(mail_from: &str) -> &str {
    if mail_from.is_empty() {
        "<>"
    } else {
        mail_from
    }
}

fn has_secrets(rep: &Report) -> bool {
    rep.findings.iter().any(|f| f.category == "secret")
}

impl Notifier {
    pub fn new(sender: Arc<dyn NoticeSender>, opts: Options) -> Self {
        Notifier {
            sender,
            opts,
            pending: AtomicUsize::new(0),
        }
    }

    /// A notifier that sends through the internal relay (`upstream`).
    /// `None` when nothing could ever be sent (no `from`, or neither admins
    /// nor sender notices).
    pub fn smtp(upstream: SmtpOptions, opts: Options) -> Option<Self> {
        if opts.from.is_empty() || (opts.admins.is_empty() && !opts.notify_sender) {
            return None;
        }
        let mailer = SmtpMailer::new(upstream, &opts.from, FROM_NAME);
        Some(Self::new(Arc::new(mailer), opts))
    }

    pub fn options(&self) -> &Options {
        &self.opts
    }

    /// The review link for a hold token.
    pub fn review_url(&self, token: &str) -> String {
        format!(
            "{}/dlp/{token}",
            self.opts.public_base_url.trim_end_matches('/')
        )
    }

    /// Whether a sender notice would be sent to `mail_from`.
    pub fn notifies_sender(&self, mail_from: &str) -> bool {
        self.opts.notify_sender
            && !self.opts.from.is_empty()
            && !mail_from.is_empty()
            && domain_match(mail_from, &self.opts.own_domains)
    }

    fn fmt_time(&self, t: DateTime<Utc>) -> String {
        self.opts.tz.format(t)
    }

    async fn send(&self, to: &[String], subject: &str, body: &str) -> bool {
        if self.opts.from.is_empty() || to.is_empty() {
            return false;
        }
        match self.sender.send(to, subject, body).await {
            Ok(()) => true,
            Err(e) => {
                eprintln!("notify: send notice to {to:?} failed: {e}");
                false
            }
        }
    }

    /// Sends the admin notice (with the review link for a hold) and, when
    /// enabled, the sender notice for a flagged message.
    pub async fn notify_detection(&self, n: &Detection) -> Delivered {
        let expires = n.hold_expires.map(|t| self.fmt_time(t)).unwrap_or_default();
        let status = match n.action.as_str() {
            ACTION_NOTIFY => "메일은 정상적으로 발송되었습니다.".to_string(),
            ACTION_HOLD => format!(
                "메일 발송이 보류되었습니다. 보안 담당자가 승인하면 자동으로 발송되며, {expires}까지 승인되지 않으면 발송되지 않습니다."
            ),
            ACTION_BLOCK => {
                "보안 정책에 따라 메일 발송이 차단되었습니다. 수신자에게 전달되지 않았습니다."
                    .to_string()
            }
            other => other.to_string(),
        };
        let header = format!(
            "제목: {}\n발신: {}\n수신: {}\n시각: {}\n",
            n.subject,
            shown_sender(&n.mail_from),
            n.rcpt_to.join(", "),
            self.fmt_time(Utc::now())
        );
        let findings = findings_text(&n.report);
        let mut out = Delivered::default();

        if self.notifies_sender(&n.mail_from) {
            let mut advice = String::from(
                "개인정보는 꼭 필요한 경우에만 마스킹·암호화하여 승인된 방법으로 전달하세요.\n",
            );
            if n.report.has_encrypted() {
                advice.push_str("암호가 걸린 첨부파일은 내용을 검사할 수 없습니다. 파일 대신 회사가 승인한 보안 전송 수단(사내 파일공유 등)을 이용하세요.\n");
            }
            if has_secrets(&n.report) {
                if n.action == ACTION_NOTIFY {
                    advice.push_str("API 키·비밀번호·개인키 등 인증정보가 외부로 전달되었습니다. 즉시 폐기(재발급)하세요.\n");
                } else {
                    advice.push_str("API 키·비밀번호·개인키 등 인증정보는 메일로 보내지 마세요. 승인된 비밀정보 공유 수단을 이용하세요.\n");
                }
            }
            let opening = if n.report.findings.is_empty() && n.report.has_encrypted() {
                "보낸 메일에 내용을 검사할 수 없는 암호 파일이 있습니다."
            } else {
                "보낸 메일에서 민감정보가 발견되었습니다."
            };
            let body = format!(
                "{opening}\n\n{header}\n조치: {status}\n\n발견 내역:\n{findings}\n{advice}\n오탐이라고 판단되면 보안 담당자에게 문의하세요.\n"
            );
            out.sender = self
                .send(
                    std::slice::from_ref(&n.mail_from),
                    &format!("[보안 알림] 발송 메일 민감정보 탐지: {}", n.subject),
                    &body,
                )
                .await;
        }
        if !self.opts.admins.is_empty() {
            let mut body = format!(
                "외부 발송 메일에서 민감정보가 탐지되었습니다.\n\n{header}조치: {}\n\n발견 내역:\n{findings}",
                n.action
            );
            if !n.review_url.is_empty() {
                body.push_str(&format!(
                    "\n검토(승인/반려): {}\n기한: {expires} (기한이 지나면 발송되지 않습니다)\n",
                    n.review_url
                ));
            }
            out.admins = self
                .send(
                    &self.opts.admins,
                    &format!(
                        "[DLP {}] {} → {}",
                        n.action.to_uppercase(),
                        shown_sender(&n.mail_from),
                        n.subject
                    ),
                    &body,
                )
                .await;
        }
        out
    }

    /// Tells the sender how a held message was decided. Returns whether a
    /// notice was delivered.
    pub async fn notify_decision(&self, h: &Hold, status: HoldStatus, reason: &str) -> bool {
        if !self.notifies_sender(&h.mail_from) {
            return false;
        }
        let what = match status {
            HoldStatus::Released
                if reason.starts_with(crate::janitor::RELEASED_WITH_FAILURES) =>
            {
                "보안 담당자가 승인하여 메일이 발송되었으나, 일부 수신자에게는 전달되지 않았습니다(수신 서버 거부)."
            }
            HoldStatus::Released => "보안 담당자가 승인하여 메일이 발송되었습니다.",
            HoldStatus::Rejected => {
                "보안 담당자가 발송을 반려했습니다. 메일은 전달되지 않았습니다."
            }
            HoldStatus::Expired => "검토 기한 내에 승인되지 않아 메일이 발송되지 않았습니다. 필요하면 민감정보를 제거한 뒤 다시 보내세요.",
            HoldStatus::Held => return false,
        };
        let mut body = format!(
            "보류되었던 메일의 처리 결과를 알려드립니다.\n\n제목: {}\n수신: {}\n결과: {what}\n",
            h.subject,
            h.rcpt_to.join(", ")
        );
        if !reason.is_empty() && status != HoldStatus::Expired {
            body.push_str(&format!("사유: {reason}\n"));
        }
        let rep = stored_report(&h.findings);
        if !rep.findings.is_empty() || !rep.uninspectable.is_empty() || !rep.encrypted.is_empty() {
            body.push_str(&format!("\n발견 내역:\n{}", stored_findings_text(&rep)));
        }
        self.send(
            std::slice::from_ref(&h.mail_from),
            &format!("[보안 알림] 보류 메일 처리 결과: {}", h.subject),
            &body,
        )
        .await
    }

    /// Runs `fut` in its own task unless too many notices are pending.
    fn spawn_bounded<F, T>(self: &Arc<Self>, fut: F) -> Option<tokio::task::JoinHandle<T>>
    where
        F: std::future::Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        if self.pending.fetch_add(1, Ordering::AcqRel) >= MAX_PENDING {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            eprintln!("notify: too many pending notices; dropping one");
            return None;
        }
        let me = self.clone();
        let inflight = crate::shutdown::notices().enter();
        Some(tokio::spawn(async move {
            let _inflight = inflight;
            let out = fut.await;
            me.pending.fetch_sub(1, Ordering::AcqRel);
            out
        }))
    }

    /// [`Self::notify_detection`] in the background (never blocks the caller).
    pub fn spawn_detection(self: &Arc<Self>, n: Detection) {
        let me = self.clone();
        let _ = self.spawn_bounded(async move { me.notify_detection(&n).await });
    }

    /// [`Self::notify_decision`] in the background. The handle resolves to
    /// whether the notice was delivered; `None` when nothing was started.
    pub fn spawn_decision(
        self: &Arc<Self>,
        h: Hold,
        status: HoldStatus,
        reason: String,
    ) -> Option<tokio::task::JoinHandle<bool>> {
        if !self.notifies_sender(&h.mail_from) {
            return None;
        }
        let me = self.clone();
        self.spawn_bounded(async move { me.notify_decision(&h, status, &reason).await })
    }

    /// For the janitor: a hold just moved to EXPIRED.
    pub fn hold_expired(self: &Arc<Self>, h: &Hold) {
        let _ = self.spawn_decision(h.clone(), HoldStatus::Expired, String::new());
    }
}

/// Wraps a [`HoldReviewer`] (e.g. `janitor::RelayHoldReviewer`) so that every
/// successful release/reject also notifies the sender.
pub struct NotifyingHoldReviewer {
    inner: Arc<dyn HoldReviewer>,
    store: Arc<dyn Store>,
    notifier: Arc<Notifier>,
}

impl NotifyingHoldReviewer {
    pub fn new(
        inner: Arc<dyn HoldReviewer>,
        store: Arc<dyn Store>,
        notifier: Arc<Notifier>,
    ) -> Self {
        NotifyingHoldReviewer {
            inner,
            store,
            notifier,
        }
    }

    async fn after(
        &self,
        id: &str,
        status: HoldStatus,
        reason: &str,
    ) -> Option<tokio::task::JoinHandle<bool>> {
        let h = self.store.get_hold(id).await.ok()?;
        let mut reason = reason.to_string();
        if status == HoldStatus::Released
            && h.reason.starts_with(crate::janitor::RELEASED_WITH_FAILURES)
        {
            reason = h.reason.clone(); // who did not get it
        }
        self.notifier.spawn_decision(h, status, reason)
    }
}

#[async_trait]
impl HoldReviewer for NotifyingHoldReviewer {
    async fn release(&self, id: &str, by: &str) -> Result<(), StoreError> {
        // Detached, so a dropped request cannot skip the sender notice of a
        // release that went through.
        let this = NotifyingHoldReviewer {
            inner: self.inner.clone(),
            store: self.store.clone(),
            notifier: self.notifier.clone(),
        };
        let (id, by) = (id.to_string(), by.to_string());
        tokio::spawn(async move {
            this.inner.release(&id, &by).await?;
            let _ = this.after(&id, HoldStatus::Released, "").await;
            Ok(())
        })
        .await
        .map_err(|e| StoreError::Other(format!("release task: {e}")))?
    }

    async fn reject(&self, id: &str, by: &str, reason: &str) -> Result<(), StoreError> {
        self.inner.reject(id, by, reason).await?;
        let _ = self.after(id, HoldStatus::Rejected, reason).await;
        Ok(())
    }

    async fn reject_and_notify(
        &self,
        id: &str,
        by: &str,
        reason: &str,
    ) -> Result<bool, StoreError> {
        self.inner.reject(id, by, reason).await?;
        let Some(handle) = self.after(id, HoldStatus::Rejected, reason).await else {
            return Ok(false);
        };
        // Wait a bounded time so the page can truthfully say whether the
        // sender was told; a slow relay finishes in the background.
        Ok(matches!(
            tokio::time::timeout(DECISION_WAIT, handle).await,
            Ok(Ok(true))
        ))
    }

    fn notifies_sender(&self, mail_from: &str) -> bool {
        self.notifier.notifies_sender(mail_from)
    }
}

/// Periodic summary of mail held for review (port of Go `internal/digest`).
pub struct Digest {
    store: Arc<dyn Store>,
    sender: Arc<dyn NoticeSender>,
    to: Vec<String>,
    tz: crate::config::DisplayZone,
}

const MAX_DIGEST_ROWS: usize = 200;

impl Digest {
    /// `None` when it cannot run (no recipients).
    pub fn new(
        store: Arc<dyn Store>,
        sender: Arc<dyn NoticeSender>,
        to: Vec<String>,
        tz: crate::config::DisplayZone,
    ) -> Option<Self> {
        if to.is_empty() {
            return None;
        }
        Some(Digest {
            store,
            sender,
            to,
            tz,
        })
    }

    /// Builds the digest from `cfg.dlp.digest` (recipients default to the
    /// admins). `None` when disabled or nothing could be sent.
    pub fn smtp(
        store: Arc<dyn Store>,
        upstream: SmtpOptions,
        from: &str,
        recipients: &[String],
        admins: &[String],
        tz: crate::config::DisplayZone,
    ) -> Option<Self> {
        if from.is_empty() {
            return None;
        }
        let to = if recipients.is_empty() {
            admins.to_vec()
        } else {
            recipients.to_vec()
        };
        Self::new(
            store,
            Arc::new(SmtpMailer::new(upstream, from, FROM_NAME)),
            to,
            tz,
        )
    }

    /// Lists held mail and, when there is any, mails a summary. Returns
    /// whether a digest was sent.
    pub async fn send_once(&self) -> Result<bool, String> {
        let mut held: Vec<Hold> = Vec::new();
        let mut page = Page::default();
        while held.len() < MAX_DIGEST_ROWS {
            let batch = self
                .store
                .list_holds(Some(HoldStatus::Held), 100, page.clone())
                .await
                .map_err(|e| e.to_string())?;
            let n = batch.len();
            if let Some(last) = batch.last() {
                page = Page {
                    before: Some(last.created_at),
                    before_id: last.id.clone(),
                };
            }
            held.extend(batch);
            if n < 100 {
                break;
            }
        }
        held.truncate(MAX_DIGEST_ROWS);
        if held.is_empty() {
            return Ok(false);
        }
        let (subject, body) = self.render(&held);
        self.sender.send(&self.to, &subject, &body).await?;
        Ok(true)
    }

    fn render(&self, held: &[Hold]) -> (String, String) {
        let fmt = |t: DateTime<Utc>| self.tz.format(t);
        let n = held.len();
        let subject = format!("[보안메일] 발송 보류 메일 {n}건 검토 대기");
        let mut b = format!(
            "발송이 보류된 메일이 {n}건 있습니다. 검토 링크 또는 포털 관리자 대시보드에서 승인 또는 반려해 주세요.\n\n"
        );
        for h in held {
            let rep = stored_report(&h.findings);
            let sev = top_severity(&rep);
            b.push_str(&format!(
                "- {}\n  발신: {}\n  수신: {}\n  제목: {}\n  접수: {}  만료: {}  탐지: {sev} ({}건)\n\n",
                &h.id[..h.id.len().min(8)],
                shown_sender(&h.mail_from),
                h.rcpt_to.join(", "),
                h.subject,
                fmt(h.created_at),
                fmt(h.expires_at),
                rep.findings.len()
            ));
        }
        if n >= MAX_DIGEST_ROWS {
            b.push_str("...이 외에도 더 있을 수 있습니다. 대시보드에서 전체 목록을 확인하세요.\n");
        }
        (subject, b)
    }

    /// Sends a digest every `interval` (first one after one interval, so a
    /// restart does not mail every boot) until `shutdown` turns true.
    pub async fn run(self, interval: Duration, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let interval = if interval.is_zero() {
            Duration::from_secs(24 * 3600)
        } else {
            interval
        };
        let mut t = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        loop {
            tokio::select! {
                _ = t.tick() => {
                    if let Err(e) = self.send_once().await {
                        eprintln!("notify: held-mail digest failed: {e}");
                    }
                }
                r = shutdown.changed() => {
                    if r.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Memory;

    fn opts() -> Options {
        Options {
            admins: vec!["sec@corp.com".into()],
            from: "dlp@corp.com".into(),
            notify_sender: true,
            own_domains: vec!["corp.com".into()],
            public_base_url: "https://mail.corp.com/".into(),
            ..Default::default()
        }
    }

    fn hold(from: &str) -> Hold {
        let now = Utc::now();
        Hold {
            id: uuid::Uuid::new_v4().to_string(),
            token_hash: "x".into(),
            mail_from: from.into(),
            rcpt_to: vec!["ext@partner.com".into()],
            subject: "명단".into(),
            storage_key: "k".into(),
            size: 1,
            findings: None,
            status: HoldStatus::Held,
            created_at: now,
            expires_at: now + chrono::Duration::hours(1),
            decided_at: None,
            decided_by: String::new(),
            reason: String::new(),
        }
    }

    #[test]
    fn review_url_and_sender_scope() {
        let n = Notifier::new(Arc::new(RecordingSender::new()), opts());
        assert_eq!(n.review_url("abc"), "https://mail.corp.com/dlp/abc");
        assert!(n.notifies_sender("Staff@Corp.com"));
        assert!(!n.notifies_sender("x@evil.org"), "no backscatter");
        let mut o = opts();
        o.notify_sender = false;
        assert!(!Notifier::new(Arc::new(RecordingSender::new()), o).notifies_sender("a@corp.com"));
        let mut o = opts();
        o.from.clear();
        let up = SmtpOptions {
            addr: "127.0.0.1:1".into(),
            helo_name: "t".into(),
            timeout: Duration::from_secs(1),
            starttls: false,
            require_tls: false,
            insecure_skip_verify: false,
        };
        assert!(Notifier::smtp(up, o).is_none());
    }

    #[tokio::test]
    async fn decision_notice_includes_reason_except_expired() {
        let rec = Arc::new(RecordingSender::new());
        let n = Notifier::new(rec.clone(), opts());
        assert!(
            n.notify_decision(&hold("a@corp.com"), HoldStatus::Rejected, "마스킹")
                .await
        );
        assert!(
            n.notify_decision(&hold("a@corp.com"), HoldStatus::Expired, "x")
                .await
        );
        assert!(
            !n.notify_decision(&hold("a@other.org"), HoldStatus::Rejected, "x")
                .await
        );
        let s = rec.sent();
        assert_eq!(s.len(), 2);
        assert!(s[0].body.contains("사유: 마스킹"));
        assert!(s[0].body.contains("반려"));
        assert!(!s[1].body.contains("사유:"));
        assert_eq!(s[0].to, vec!["a@corp.com".to_string()]);
    }

    #[tokio::test]
    async fn digest_lists_held_mail() {
        let store = Arc::new(Memory::new());
        let rec = Arc::new(RecordingSender::new());
        let d = Digest::new(
            store.clone(),
            rec.clone(),
            vec!["sec@corp.com".into()],
            Default::default(),
        )
        .unwrap();
        assert!(!d.send_once().await.unwrap(), "nothing held: no mail");
        store.create_hold(&hold("a@corp.com")).await.unwrap();
        assert!(d.send_once().await.unwrap());
        let s = rec.sent();
        assert_eq!(s.len(), 1);
        assert!(s[0].subject.contains("1건"));
        assert!(s[0].body.contains("a@corp.com"));
        assert!(Digest::new(store, rec, vec![], Default::default()).is_none());
    }

    /// Each digest timestamp carries its zone label, DST-correct per
    /// timestamp (a January and a July instant in New York).
    #[test]
    fn digest_timestamps_carry_zone_label() {
        use chrono::TimeZone;
        let tz = crate::config::parse_timezone("America/New_York").unwrap();
        let d = Digest::new(
            Arc::new(Memory::new()),
            Arc::new(RecordingSender::new()),
            vec!["sec@corp.com".into()],
            tz,
        )
        .unwrap();
        let mut h = hold("a@corp.com");
        h.created_at = Utc.with_ymd_and_hms(2026, 1, 15, 17, 0, 0).unwrap();
        h.expires_at = Utc.with_ymd_and_hms(2026, 7, 15, 16, 0, 0).unwrap();
        let (_, body) = d.render(&[h]);
        assert!(body.contains("접수: 2026-01-15 12:00 EST"), "{body}");
        assert!(body.contains("만료: 2026-07-15 12:00 EDT"), "{body}");
    }
}
