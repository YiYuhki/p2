//! Outbound Data Loss Prevention: scan an outgoing message, map findings to an
//! action (allow/notify/hold/block) and apply it as the SMTP proxy's
//! MessageProcessor — relaying, holding for review, or blocking. Admin review
//! links and sender notices go through an optional [`Notifier`], always off the
//! SMTP transaction.

use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;

use crate::config::{ACTION_ALLOW, ACTION_BLOCK, ACTION_HOLD, ACTION_NOTIFY};
use crate::dlp::{Report, Scanner, Severity};
use crate::gateway::{Envelope, MessageProcessor, ProcessError, SmtpError};
use crate::mimeproc;
use crate::model::{DlpEvent, Hold, HoldStatus};
use crate::notify::{Detection, Notifier};
use crate::storage::Storage;
use crate::store::Store;

/// Per-severity dispositions and exemptions (the tunable DLP policy).
#[derive(Clone)]
pub struct Policy {
    pub high: String,
    pub medium: String,
    pub low: String,
    pub uninspectable: String,
    pub encrypted: String,
    pub exempt_senders: Vec<String>,
    pub exempt_recipient_domains: Vec<String>,
    pub dry_run: bool,
    /// Scan mail whose recipients are all in our own domains.
    pub scan_internal: bool,
}

impl Policy {
    /// The policy of a configuration.
    pub fn from_config(d: &crate::config::Dlp) -> Self {
        Policy {
            high: d.actions.high.clone(),
            medium: d.actions.medium.clone(),
            low: d.actions.low.clone(),
            uninspectable: d.actions.uninspectable.clone(),
            encrypted: d.actions.encrypted.clone(),
            exempt_senders: d.exempt_senders.clone(),
            exempt_recipient_domains: d.exempt_recipient_domains.clone(),
            dry_run: d.dry_run,
            scan_internal: d.scan_internal,
        }
    }

    fn is_exempt_sender(&self, addr: &str) -> bool {
        !addr.is_empty()
            && self
                .exempt_senders
                .iter()
                .any(|s| s.eq_ignore_ascii_case(addr))
    }

    /// Mail of an exempt sender. The envelope sender is unauthenticated: the
    /// visible From must be the same address.
    fn sent_by_exempt(&self, env: &Envelope, hdr: &Headers) -> bool {
        self.is_exempt_sender(&env.mail_from)
            && hdr
                .from_addr
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(&env.mail_from))
    }

    /// *Every* recipient is in an exempt domain.
    fn all_to_exempt(&self, env: &Envelope) -> bool {
        !self.exempt_recipient_domains.is_empty()
            && !env.rcpt_to.is_empty()
            && env.rcpt_to.iter().all(|r| {
                let dom = r.rsplit('@').next().unwrap_or("").to_lowercase();
                self.exempt_recipient_domains.iter().any(|d| {
                    let d = d.to_lowercase();
                    dom == d || (d.starts_with('.') && dom.ends_with(&d))
                })
            })
    }
}

fn action_rank(a: &str) -> u8 {
    match a {
        ACTION_NOTIFY => 1,
        ACTION_HOLD => 2,
        ACTION_BLOCK => 3,
        _ => 0, // allow / unknown
    }
}

fn stricter<'a>(a: &'a str, b: &'a str) -> &'a str {
    if action_rank(b) > action_rank(a) {
        b
    } else {
        a
    }
}

/// Maps a scan report to an action under `policy`.
pub fn decide(report: &Report, policy: &Policy) -> String {
    let mut act = ACTION_ALLOW;
    for f in &report.findings {
        match f.sev() {
            Severity::High => act = stricter(act, &policy.high),
            Severity::Medium => act = stricter(act, &policy.medium),
            Severity::Low => act = stricter(act, &policy.low),
            Severity::None => {}
        }
    }
    if !report.uninspectable.is_empty() {
        act = stricter(act, &policy.uninspectable);
    }
    if report.has_encrypted() {
        let enc = if policy.encrypted.is_empty() {
            &policy.uninspectable
        } else {
            &policy.encrypted
        };
        act = stricter(act, enc);
    }
    if !report.incomplete.is_empty() {
        // Part of the message was deliberately left unscanned (ambiguous
        // parts beyond the interpretation budget): whatever it hides gets
        // the strictest action this policy uses for anything.
        for a in [
            &policy.high,
            &policy.medium,
            &policy.low,
            &policy.uninspectable,
            &policy.encrypted,
        ] {
            act = stricter(act, a);
        }
    }
    act.to_string()
}

/// The outbound DLP service, used as the outbound SMTP proxy's processor.
pub struct Service {
    scanner: Arc<Scanner>,
    store: Arc<dyn Store>,
    storage: Arc<dyn Storage>,
    /// Swapped as a whole by [`Service::reload_policy`]; a message is
    /// decided under the one in effect when it arrived.
    policy: RwLock<Arc<Policy>>,
    hold_ttl: chrono::Duration,
    notifier: Option<Arc<Notifier>>,
    webhook: Option<Arc<crate::webhook::Notifier>>,
    /// Our own domains: mail addressed only to them is scanned with
    /// [`Policy::scan_internal`]. Empty: everything is scanned.
    own_domains: Vec<String>,
    metrics: Option<Arc<crate::metrics::Metrics>>,
}

/// Longest subject kept on holds/events and in notices (bytes).
const MAX_SUBJECT_BYTES: usize = 500;
/// Only this much of a message is searched for its header block.
const MAX_HEADER_BYTES: usize = 256 << 10;

impl Service {
    pub fn new(
        scanner: Arc<Scanner>,
        store: Arc<dyn Store>,
        storage: Arc<dyn Storage>,
        policy: Policy,
        hold_ttl: std::time::Duration,
    ) -> Self {
        Service {
            scanner,
            store,
            storage,
            policy: RwLock::new(Arc::new(policy)),
            hold_ttl: chrono::Duration::from_std(hold_ttl)
                .unwrap_or_else(|_| chrono::Duration::hours(72)),
            notifier: None,
            webhook: None,
            own_domains: Vec::new(),
            metrics: None,
        }
    }

    /// Counts created holds (`secmail_holds_total`).
    pub fn with_metrics(mut self, m: Arc<crate::metrics::Metrics>) -> Self {
        self.metrics = Some(m);
        self
    }

    /// Posts a security event for every non-allow decision to `w`.
    pub fn with_webhook(mut self, w: Option<Arc<crate::webhook::Notifier>>) -> Self {
        self.webhook = w;
        self
    }

    /// Without [`Policy::scan_internal`], mail whose recipients are all in
    /// `own_domains` (".sub" suffix entries allowed) is relayed unscanned.
    pub fn with_internal_domains(mut self, own_domains: &[String]) -> Self {
        self.own_domains = own_domains.iter().map(|d| d.to_lowercase()).collect();
        self
    }

    /// Swaps the tunable policy (SIGHUP) for the messages that arrive next.
    pub fn reload_policy(&self, policy: Policy) {
        *self.policy.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(policy);
    }

    /// The policy in effect.
    pub fn policy(&self) -> Arc<Policy> {
        self.policy
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn all_internal(&self, policy: &Policy, env: &Envelope) -> bool {
        !policy.scan_internal
            && !self.own_domains.is_empty()
            && !env.rcpt_to.is_empty()
            && env.rcpt_to.iter().all(|r| {
                let dom = r.rsplit('@').next().unwrap_or("").to_lowercase();
                self.own_domains
                    .iter()
                    .any(|d| dom == *d || (d.starts_with('.') && dom.ends_with(d.as_str())))
            })
    }

    /// Sends admin review links and sender notices through `n`. Without a
    /// notifier holds are only reachable from the admin dashboard / API.
    pub fn with_notifier(mut self, n: Arc<Notifier>) -> Self {
        self.notifier = Some(n);
        self
    }

    /// Same as [`Self::with_notifier`] for an optional notifier.
    pub fn with_notifier_opt(self, n: Option<Arc<Notifier>>) -> Self {
        match n {
            Some(n) => self.with_notifier(n),
            None => self,
        }
    }

    /// Where a decision is recorded and announced (cheap to clone into a
    /// detached task).
    fn effects(&self) -> Effects {
        Effects {
            store: self.store.clone(),
            notifier: self.notifier.clone(),
            webhook: self.webhook.clone(),
        }
    }

    fn count(&self, action: &str) {
        if let Some(m) = &self.metrics {
            m.outbound_messages.with_label_values(&[action]).inc();
        }
    }
}

/// The refusal of a blocked message, with what was found.
fn blocked_reply(report: &Report) -> SmtpError {
    let mut ids: Vec<&str> = Vec::new();
    for f in &report.findings {
        if !ids.contains(&f.detector.as_str()) {
            ids.push(&f.detector);
        }
    }
    for (what, is) in [
        ("uninspectable", !report.uninspectable.is_empty()),
        ("incomplete", !report.incomplete.is_empty()),
        ("encrypted", report.has_encrypted()),
    ] {
        if is {
            ids.push(what);
        }
    }
    SmtpError::new(
        550,
        &format!(
            "5.7.1 Message blocked by data loss prevention policy ({})",
            ids.join(", ")
        ),
    )
}

/// The event store, webhook and notifier a decision is reported to.
#[derive(Clone)]
struct Effects {
    store: Arc<dyn Store>,
    notifier: Option<Arc<Notifier>>,
    webhook: Option<Arc<crate::webhook::Notifier>>,
}

impl Effects {
    fn post_webhook(
        &self,
        env: &Envelope,
        subject: &str,
        action: &str,
        report: &Report,
        hold_id: &str,
        dry_run: bool,
    ) {
        let Some(w) = &self.webhook else {
            return;
        };
        if action == ACTION_ALLOW {
            return;
        }
        w.send(crate::webhook::Event {
            kind: "dlp_outbound".into(),
            at: Some(Utc::now()),
            action: action.to_string(),
            severity: report.max_severity().as_str().to_string(),
            mail_from: env.mail_from.clone(),
            rcpt_to: env.rcpt_to.clone(),
            subject: subject.to_string(),
            hold_id: hold_id.to_string(),
            summary: report.summary(),
            dry_run,
            ..Default::default()
        });
    }

    async fn record_event(
        &self,
        env: &Envelope,
        subject: &str,
        action: &str,
        report: &Report,
        hold_id: &str,
    ) {
        let ev = event(env, subject, action, report, hold_id);
        if let Err(err) = self.store.record_dlp_event(&ev).await {
            // Audit only; the decision itself does not depend on it.
            tracing::error!(from = env.mail_from, action, %err, "record dlp event");
        }
    }

    /// Queues the notices for a flagged message (never blocks the SMTP reply).
    fn notify(
        &self,
        env: &Envelope,
        subject: &str,
        report: Report,
        action: &str,
        hold: Option<(&Hold, &str)>,
    ) {
        let Some(n) = &self.notifier else {
            return;
        };
        n.spawn_detection(Detection {
            mail_from: env.mail_from.clone(),
            rcpt_to: env.rcpt_to.clone(),
            subject: subject.to_string(),
            report,
            action: action.to_string(),
            review_url: hold.map(|(_, t)| n.review_url(t)).unwrap_or_default(),
            hold_expires: hold.map(|(h, _)| h.expires_at),
        });
    }
}

/// The audit record of a decision.
fn event(env: &Envelope, subject: &str, action: &str, report: &Report, hold_id: &str) -> DlpEvent {
    DlpEvent {
        id: uuid::Uuid::new_v4().to_string(),
        mail_from: env.mail_from.clone(),
        rcpt_to: env.rcpt_to.clone(),
        subject: subject.to_string(),
        action: action.to_string(),
        severity: report.max_severity().as_str().to_string(),
        findings: serde_json::to_value(report).ok(),
        hold_id: hold_id.to_string(),
        at: Utc::now(),
    }
}

/// The few top-level headers the service needs.
#[derive(Default)]
struct Headers {
    subject: String,
    /// The single RFC 5322 From mailbox (None when absent, repeated, a list
    /// or unparsable).
    from_addr: Option<String>,
}

/// Parses the top-level header block (unfolded) without parsing the body.
/// Fields are read like the inbound processor reads them (span scanner, no
/// field limit, CRLF / bare LF / bare CR line breaks, colon possibly on a
/// continuation line), without allocating per field. Only the first
/// [`MAX_HEADER_BYTES`] are read: when the header block does not end within
/// them a later From could be hidden, so no From is trusted (the
/// exempt-sender rule fails closed).
fn top_headers(raw: &[u8]) -> Headers {
    let head = &raw[..raw.len().min(MAX_HEADER_BYTES)];
    let mut spans = crate::mimetree::FieldSpans::new(head);
    let mut reader = crate::mimetree::FieldReader::default();
    let mut out = Headers::default();
    let (mut subject, mut from, mut froms) = (None, None, 0usize);
    for span in spans.by_ref() {
        let (name, value) = reader.read(head, span);
        if name == "subject" && subject.is_none() {
            let value = reader.value_text();
            subject = Some(mimeproc::head_str(&value, mimeproc::MAX_RAW_SUBJECT).to_string());
        } else if name == "from" {
            froms += 1;
            if froms == 1 {
                from = Some(value.to_string());
            }
        }
    }
    let complete = spans.terminated || head.len() == raw.len();
    if let Some(s) = subject {
        out.subject = clean_subject(&mimeproc::decode_header(&s));
    }
    if froms == 1 && complete {
        out.from_addr = from.as_deref().and_then(single_mailbox);
    }
    out
}

/// Control characters removed, whitespace collapsed, truncated.
fn clean_subject(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    crate::portal::truncate(&s, MAX_SUBJECT_BYTES)
}

/// The addr-spec of a From value holding exactly one mailbox.
fn single_mailbox(v: &str) -> Option<String> {
    // Drop quoted strings and comments, which may contain '<', ',' or '@'.
    let mut bare = String::with_capacity(v.len());
    let (mut quoted, mut depth, mut esc) = (false, 0usize, false);
    for c in v.chars() {
        if esc {
            esc = false;
            continue;
        }
        match c {
            '\\' if quoted || depth > 0 => esc = true,
            '"' if depth == 0 => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            _ if quoted || depth > 0 => {}
            _ => bare.push(c),
        }
    }
    if quoted || depth > 0 || bare.contains([',', ';']) {
        return None;
    }
    let addr = match (bare.find('<'), bare.rfind('>')) {
        (Some(a), Some(b)) if a < b && bare.matches('<').count() == 1 => &bare[a + 1..b],
        (None, None) => bare.as_str(),
        _ => return None,
    };
    let addr = addr.trim();
    if addr.matches('@').count() != 1 || addr.contains(char::is_whitespace) {
        return None;
    }
    Some(addr.to_string())
}

fn random_token() -> String {
    use base64::Engine;
    let mut b = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Idempotency key of a hold: SHA-256 over the raw message, the envelope
/// sender and the sorted, lowercased recipients (length-prefixed so field
/// boundaries cannot shift).
pub fn idempotency_key(env: &Envelope, raw: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut rcpt: Vec<String> = env.rcpt_to.iter().map(|r| r.to_lowercase()).collect();
    rcpt.sort();
    rcpt.dedup();
    let mut h = Sha256::new();
    h.update(Sha256::digest(raw));
    let mut field = |b: &[u8]| {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    };
    field(env.mail_from.to_lowercase().as_bytes());
    for r in &rcpt {
        field(r.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn hold_failed(env: &Envelope, err: &dyn std::fmt::Display) {
    tracing::error!(
        from = env.mail_from,
        rcpt = ?env.rcpt_to,
        action = ACTION_HOLD,
        %err,
        "create hold failed"
    );
}

/// Stores the message and the hold; returns the hold and a review token for
/// it (plaintext, only its hash is stored) and whether it is new. When a live
/// hold with the same idempotency key exists (a client retry of a message
/// already held), that is returned and nothing is stored: the token is only
/// valid once [`Store::announce_hold`] accepts it. Takes owned arguments: it
/// runs in its own task ([`POST_SCAN_TIMEOUT`]).
#[allow(clippy::too_many_arguments)]
async fn create_hold(
    store: Arc<dyn Store>,
    storage: Arc<dyn Storage>,
    hold_ttl: chrono::Duration,
    env: Envelope,
    subject: String,
    findings: Option<serde_json::Value>,
    raw: Bytes,
    key: String,
) -> Result<(Hold, String, bool), ProcessError> {
    let id = uuid::Uuid::new_v4().to_string();
    let key_path = format!("holds/{id}");
    storage
        .put_bytes(&key_path, raw.clone())
        .await
        .map_err(|e| {
            hold_failed(&env, &e);
            ProcessError::TempFail
        })?;
    let token = random_token();
    let now = Utc::now();
    let hold = Hold {
        id,
        token_hash: sha256_hex(token.as_bytes()),
        mail_from: env.mail_from.clone(),
        rcpt_to: env.rcpt_to.clone(),
        subject,
        storage_key: key_path,
        size: raw.len() as i64,
        findings,
        status: HoldStatus::Held,
        created_at: now,
        expires_at: now + hold_ttl,
        decided_at: None,
        decided_by: String::new(),
        reason: String::new(),
    };
    match store.create_hold_once(&hold, &key).await {
        Ok(None) => Ok((hold, token, true)),
        Ok(Some(existing)) => {
            // Lost a race with a concurrent delivery of the same message.
            let _ = storage.delete(&hold.storage_key).await;
            tracing::info!(hold = existing.id, "duplicate delivery of held message");
            Ok((existing, token, false))
        }
        Err(crate::store::StoreError::Unknown(e)) => {
            // The hold may be in the database (and the retry of this
            // delivery find it): it must not lose its message.
            tracing::error!(
                hold = hold.id,
                err = %e,
                "hold may not have been recorded; stored copy kept"
            );
            Err(ProcessError::TempFail)
        }
        Err(e) => {
            hold_failed(&env, &e);
            let _ = storage.delete(&hold.storage_key).await;
            Err(ProcessError::TempFail)
        }
    }
}

/// Added to [`Scanner::scan_timeout`] before the scan is given up on from
/// outside (the scanner stops itself at its deadline; this covers a stage
/// that does not check it).
const SCAN_GRACE: std::time::Duration = std::time::Duration::from_secs(15);
/// Longest wait for one scan, whatever the configured timeout: the gateway
/// waits 5 minutes for processing, and the decision must still be applied.
const MAX_SCAN_WAIT: std::time::Duration = std::time::Duration::from_secs(180);
/// Bound on applying a hold after the scan. The hold, its event, webhook
/// and notices are applied in their own task: past this the client gets a
/// temporary failure while the task finishes, and the retry finds the hold
/// (idempotency key).
const POST_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The report of a scan given up on after `wait`: incomplete, so the
/// policy escalates.
fn timed_out_report(wait: std::time::Duration) -> Report {
    let why = format!(
        "DLP 검사 시간 한도 초과 ({}초): 검사 미완료",
        wait.as_secs()
    );
    Report {
        uninspectable: vec![why.clone()],
        incomplete: vec![why],
        ..Default::default()
    }
}

#[async_trait]
impl MessageProcessor for Service {
    async fn process(&self, env: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
        self.process_shared(env, Bytes::copy_from_slice(raw))
            .await
            .map(Vec::from)
    }

    /// The DATA buffer is shared with the scanner (MIME parse + extracted
    /// text are its only copies) and relayed as is: no per-message copy.
    async fn process_shared(&self, env: &Envelope, raw: Bytes) -> Result<Bytes, ProcessError> {
        let policy = self.policy();
        let fx = self.effects();
        let hdr = top_headers(&raw);
        if policy.sent_by_exempt(env, &hdr) {
            return Ok(raw);
        }
        if self.all_internal(&policy, env) {
            return Ok(raw);
        }
        // A retry of a message already held (the client timed out waiting
        // for our reply) gets the same answer, without a second hold, event
        // or notice. One without an event was recorded without our knowing
        // (the store's answer was lost): this delivery announces it.
        let key = idempotency_key(env, &raw);
        let held = self
            .store
            .find_hold_by_idempotency_key(&key, Utc::now())
            .await
            .ok();
        if let Some(h) = &held {
            let done = h.status != HoldStatus::Held
                || self
                    .store
                    .hold_announced(&h.id)
                    .await
                    .map_err(|_| ProcessError::TempFail)?;
            tracing::info!(hold = h.id, "repeat delivery of held message");
            if done {
                return Err(ProcessError::Held);
            }
        }
        // MIME parsing + regex scanning of up to max_message_bytes is
        // CPU-bound: run it on the blocking pool.
        // The scanner stops at its own deadline; the wait here is a
        // backstop (the blocking thread cannot be cancelled), after which
        // the message is treated as incomplete.
        let scanner = self.scanner.clone();
        let shared = raw.clone();
        let wait = match self.scanner.scan_timeout() {
            t if t.is_zero() => MAX_SCAN_WAIT,
            t => (t + SCAN_GRACE).min(MAX_SCAN_WAIT),
        };
        let started = std::time::Instant::now();
        let sender = crate::gateway::sender_key(&env.mail_from);
        let scan = tokio::task::spawn_blocking(move || scanner.scan_message_of(&sender, &shared));
        let report = match tokio::time::timeout(wait, scan).await {
            Ok(r) => r.map_err(|_| ProcessError::TempFail)?,
            Err(_) => {
                tracing::warn!(
                    ?wait,
                    "dlp scan took too long; treating the message as incomplete"
                );
                timed_out_report(wait)
            }
        };
        if let Some(m) = &self.metrics {
            m.dlp_scan_seconds.observe(started.elapsed().as_secs_f64());
        }
        if held.is_none()
            && report.findings.is_empty()
            && report.uninspectable.is_empty()
            && report.incomplete.is_empty()
            && !report.has_encrypted()
        {
            // Nothing to record of clean mail.
            self.count(ACTION_ALLOW);
            return Ok(raw);
        }
        if let Some(m) = &self.metrics {
            for f in &report.findings {
                // (A derived escalation is no newly matched value.)
                if f.detector != "pii_combination" {
                    m.dlp_findings
                        .with_label_values(&[f.sev().as_str()])
                        .inc_by(u64::try_from(f.count).unwrap_or(0));
                }
            }
        }
        // (A message already held stays so, whatever the policy is now.)
        let exempt = held.is_none() && policy.all_to_exempt(env);
        let action = match &held {
            Some(_) => ACTION_HOLD.to_string(),
            None if exempt => ACTION_ALLOW.to_string(),
            None => decide(&report, &policy),
        };
        let subject = hdr.subject;
        // Dry-run records the decision and relays anyway, so that a policy can
        // be tuned before it blocks or holds real mail.
        let dry_run = policy.dry_run && held.is_none() && action != ACTION_ALLOW;
        self.count(match () {
            _ if exempt => "exempt",
            _ if dry_run => "dryrun",
            _ => &action,
        });
        tracing::info!(
            component = "dlp",
            from = env.mail_from,
            rcpt = ?env.rcpt_to,
            action,
            findings = report.summary(),
            severity = report.max_severity().as_str(),
            exempt_recipients = exempt,
            dry_run,
            "outbound message inspected"
        );
        if dry_run {
            // Would have acted, but dry-run relays regardless (no notices,
            // no hold).
            fx.record_event(env, &subject, &action, &report, "").await;
            fx.post_webhook(env, &subject, &action, &report, "", true);
            tracing::warn!(
                from = env.mail_from,
                rcpt = ?env.rcpt_to,
                would = action,
                "dlp dry-run: decision not enforced"
            );
            return Ok(raw);
        }
        match action.as_str() {
            ACTION_BLOCK => {
                fx.record_event(env, &subject, &action, &report, "").await;
                fx.post_webhook(env, &subject, &action, &report, "", false);
                let reply = blocked_reply(&report);
                fx.notify(env, &subject, report, &action, None);
                Err(ProcessError::Reject(reply))
            }
            ACTION_HOLD => {
                // The whole post-decision sequence (store the message and
                // the hold, record the event, post the webhook, queue the
                // notices) runs in its own task, so once started it always
                // completes: past POST_SCAN_TIMEOUT the client gets a
                // temporary failure while it finishes, and the retry finds
                // the hold (idempotency key) with its event and notices
                // already sent.
                let (store, storage, ttl) =
                    (self.store.clone(), self.storage.clone(), self.hold_ttl);
                let metrics = self.metrics.clone();
                let (env, findings) = (env.clone(), serde_json::to_value(&report).ok());
                let task = tokio::spawn(async move {
                    let (hold, token, new) = match held {
                        Some(h) => (h, random_token(), false),
                        None => {
                            create_hold(
                                store.clone(),
                                storage,
                                ttl,
                                env.clone(),
                                subject.clone(),
                                findings,
                                raw,
                                key,
                            )
                            .await?
                        }
                    };
                    let ev = event(&env, &subject, &action, &report, &hold.id);
                    let th = sha256_hex(token.as_bytes());
                    let first = match store.announce_hold(&hold.id, &th, &ev).await {
                        Ok(first) => first,
                        // Its token is valid and its message safe: only the
                        // audit record is missing.
                        Err(e) if new => {
                            tracing::error!(hold = hold.id, err = %e, "record dlp event");
                            true
                        }
                        Err(_) => return Err(ProcessError::TempFail),
                    };
                    if first {
                        if let Some(m) = metrics {
                            m.holds.with_label_values(&["created"]).inc();
                        }
                        fx.post_webhook(&env, &subject, &action, &report, &hold.id, false);
                        fx.notify(&env, &subject, report, &action, Some((&hold, &token)));
                    }
                    Ok::<(), ProcessError>(())
                });
                match tokio::time::timeout(POST_SCAN_TIMEOUT, task).await {
                    Ok(r) => r.map_err(|_| ProcessError::TempFail)??,
                    Err(_) => {
                        tracing::error!(waited = ?POST_SCAN_TIMEOUT, "applying the hold took too long");
                        return Err(ProcessError::TempFail);
                    }
                }
                Err(ProcessError::Held)
            }
            ACTION_NOTIFY => {
                fx.record_event(env, &subject, &action, &report, "").await;
                fx.post_webhook(env, &subject, &action, &report, "", false);
                fx.notify(env, &subject, report, &action, None);
                Ok(raw)
            }
            _ => {
                fx.record_event(env, &subject, &action, &report, "").await;
                Ok(raw)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn raw_korean_subject() {
        let (s, _, _) = encoding_rs::EUC_KR.encode("분기  보고서");
        let raw = [
            b"Subject\r\n : ",
            &s[..],
            b"\r\nFrom: \xb1\xe8 <a@corp.test>\r\n\r\n",
        ]
        .concat();
        let h = super::top_headers(&raw);
        assert_eq!(h.subject, "분기 보고서");
        assert_eq!(h.from_addr.as_deref(), Some("a@corp.test"));
    }

    use super::*;
    use crate::dlp::Options as DlpOptions;
    use crate::storage::Fs;
    use crate::store::{Memory, Page, StoreError};

    fn policy(high: &str) -> Policy {
        Policy {
            high: high.into(),
            medium: ACTION_NOTIFY.into(),
            low: ACTION_ALLOW.into(),
            uninspectable: ACTION_NOTIFY.into(),
            encrypted: ACTION_HOLD.into(),
            exempt_senders: vec![],
            exempt_recipient_domains: vec![],
            dry_run: false,
            scan_internal: true,
        }
    }

    async fn service(high: &str) -> (Arc<Service>, Arc<Memory>) {
        let scanner = Arc::new(
            Scanner::new(DlpOptions {
                combine_pii: true,
                ..Default::default()
            })
            .unwrap(),
        );
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-out-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let svc = Arc::new(Service::new(
            scanner,
            store.clone() as Arc<dyn Store>,
            storage,
            policy(high),
            std::time::Duration::from_secs(72 * 3600),
        ));
        (svc, store)
    }

    fn env() -> Envelope {
        Envelope {
            mail_from: "staff@corp.com".into(),
            rcpt_to: vec!["ext@partner.com".into()],
            ..Default::default()
        }
    }

    const RRN_MSG: &[u8] =
        b"Subject: x\r\nContent-Type: text/plain\r\n\r\n\xEC\xA3\xBC\xEB\xAF\xBC 900101-1234567\r\n";

    /// A hold that may be in the database keeps its message.
    #[tokio::test]
    async fn hold_of_unknown_outcome_keeps_its_message() {
        let (svc, store) = service(ACTION_HOLD).await;
        for (e, kept) in [
            (StoreError::Unknown("timeout".into()), true),
            (StoreError::Other("refused".into()), false),
        ] {
            *store.lost_hold.lock().unwrap() = Some(e);
            let key = uuid::Uuid::new_v4().to_string();
            let r = create_hold(
                store.clone(),
                svc.storage.clone(),
                chrono::Duration::hours(1),
                env(),
                "s".into(),
                None,
                Bytes::from_static(b"raw"),
                key.clone(),
            )
            .await;
            assert!(matches!(r, Err(ProcessError::TempFail)));
            let h = store
                .find_hold_by_idempotency_key(&key, Utc::now())
                .await
                .unwrap();
            assert_eq!(svc.storage.get(&h.storage_key).await.is_ok(), kept);
        }
    }

    /// A hold recorded though the store's answer was lost is announced by the
    /// sender's retry, once, with a review token that works.
    #[tokio::test]
    async fn retry_announces_a_hold_of_unknown_outcome_once() {
        let rec = Arc::new(RecordingSender::new());
        let (svc, store, storage) =
            notifying_service(policy(ACTION_HOLD), notifier(&rec, false)).await;
        *store.lost_hold.lock().unwrap() = Some(StoreError::Unknown("timeout".into()));
        let r = svc.process(&env(), RRN_MSG).await;
        assert!(matches!(r, Err(ProcessError::TempFail)), "{r:?}");
        assert!(wait_sent(&rec, 0).await.is_empty());
        // Two at once, then another one.
        let (e, e2) = (env(), env());
        let (a, b) = tokio::join!(svc.process(&e, RRN_MSG), svc.process(&e2, RRN_MSG));
        for r in [a, b, svc.process(&env(), RRN_MSG).await] {
            assert!(matches!(r, Err(ProcessError::Held)), "{r:?}");
        }
        let sent = wait_sent(&rec, 1).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        let (_, token) = sent[0].body.split_once("http://portal.test/dlp/").unwrap();
        let token = token.split_whitespace().next().unwrap();
        let hold = store
            .get_hold_by_token_hash(&sha256_hex(token.as_bytes()))
            .await
            .unwrap();
        assert!(storage.get(&hold.storage_key).await.is_ok());
        let evs = store
            .list_dlp_events(Default::default(), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!((&evs[0].hold_id, &evs[0].action[..]), (&hold.id, "hold"));
        // One decided meanwhile is not announced.
        let msg = [b"X-N: 2\r\n", RRN_MSG].concat();
        *store.lost_hold.lock().unwrap() = Some(StoreError::Unknown("timeout".into()));
        assert!(svc.process(&env(), &msg).await.is_err());
        let key = idempotency_key(&env(), &msg);
        let h = store
            .find_hold_by_idempotency_key(&key, Utc::now())
            .await
            .unwrap();
        store
            .decide_hold(&h.id, HoldStatus::Rejected, "admin", "", Utc::now())
            .await
            .unwrap();
        let r = svc.process(&env(), &msg).await;
        assert!(matches!(r, Err(ProcessError::Held)), "{r:?}");
        assert_eq!(wait_sent(&rec, 2).await.len(), 1);
    }

    #[tokio::test]
    async fn scan_past_its_deadline_is_held_as_incomplete() {
        // Findings would only notify; the scan running out of time makes the
        // message incomplete, so the strictest configured action (hold) is
        // applied, and the hold is still created.
        let scanner = Arc::new(
            Scanner::new(DlpOptions {
                scan_timeout: std::time::Duration::from_nanos(1),
                ..Default::default()
            })
            .unwrap(),
        );
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-out-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let svc = Service::new(
            scanner,
            store.clone() as Arc<dyn Store>,
            storage,
            policy(ACTION_NOTIFY),
            std::time::Duration::from_secs(3600),
        );
        let r = svc.process(&env(), RRN_MSG).await;
        assert!(matches!(r, Err(ProcessError::Held)), "{r:?}");
        let holds = store
            .list_holds(Some(HoldStatus::Held), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(holds.len(), 1);
        let f = holds[0].findings.as_ref().unwrap().to_string();
        assert!(f.contains("검사 시간 한도"), "{f}");
        let _ = std::fs::remove_dir_all(dir);
        // A report given up on from outside is incomplete too.
        let rep = timed_out_report(std::time::Duration::from_secs(75));
        assert_eq!(decide(&rep, &policy(ACTION_NOTIFY)), ACTION_HOLD);
    }

    #[tokio::test]
    async fn high_finding_holds() {
        crate::logging::capture::start();
        let (svc, store) = service(ACTION_HOLD).await;
        let e = Envelope {
            mail_from: "logged-hold@corp.com".into(),
            ..env()
        };
        assert!(matches!(
            svc.process(
                &e,
                b"Subject: a\r\n\r\n\xEC\xA3\xBC\xEB\xAF\xBC 900101-1234567\r\n"
            )
            .await,
            Err(ProcessError::Held)
        ));
        let l = crate::logging::capture::matching("logged-hold@corp.com");
        assert_eq!(l.len(), 1, "{l:?}");
        assert_eq!(l[0]["msg"], "outbound message inspected");
        assert_eq!(l[0]["rcpt"], serde_json::json!(["ext@partner.com"]));
        assert_eq!(
            (&l[0]["action"], &l[0]["severity"]),
            (&"hold".into(), &"high".into())
        );
        assert!(!l[0].to_string().contains("1234567"), "no value in the log");
        let (svc, store) = {
            drop((svc, store));
            service(ACTION_HOLD).await
        };
        let r = svc.process(&env(), RRN_MSG).await;
        assert!(matches!(r, Err(ProcessError::Held)));
        let holds = store
            .list_holds(Some(HoldStatus::Held), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(holds.len(), 1);
        assert_eq!(holds[0].mail_from, "staff@corp.com");
    }

    #[tokio::test]
    async fn created_hold_is_counted() {
        let (svc, _store) = service(ACTION_HOLD).await;
        let m = Arc::new(crate::metrics::Metrics::new());
        let svc = Arc::into_inner(svc).unwrap().with_metrics(m.clone());
        // The second one is a retry of the message already held.
        for _ in 0..2 {
            let r = svc.process(&env(), RRN_MSG).await;
            assert!(matches!(r, Err(ProcessError::Held)));
            assert_eq!(m.holds.with_label_values(&["created"]).get(), 1);
        }
    }

    #[tokio::test]
    async fn block_action_rejects() {
        let (svc, _store) = service(ACTION_BLOCK).await;
        let r = svc.process(&env(), RRN_MSG).await;
        match r {
            Err(ProcessError::Reject(e)) => assert_eq!(e.code, 550),
            other => panic!("want reject, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn clean_message_relays() {
        crate::logging::capture::start();
        let (svc, store) = service(ACTION_HOLD).await;
        let m = Arc::new(crate::metrics::Metrics::new());
        let svc = Arc::into_inner(svc).unwrap().with_metrics(m.clone());
        let out = svc
            .process(
                &env(),
                b"Subject: hi\r\nContent-Type: text/plain\r\n\r\nhello team\r\n",
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            b"Subject: hi\r\nContent-Type: text/plain\r\n\r\nhello team\r\n"
        );
        let logged = crate::logging::capture::matching("\"log-test@corp.com\"");
        assert!(logged.is_empty(), "clean mail: only the gateway's line");
        // Nothing is recorded of it.
        let evs = store
            .list_dlp_events(Default::default(), 10, Page::default())
            .await
            .unwrap();
        assert!(evs.is_empty());
        let m = m.render();
        assert!(m.contains(r#"secmail_outbound_messages_total{action="allow"} 1"#));
        assert!(m.contains("secmail_dlp_scan_seconds_count 1"));
    }

    /// TestExemptions, and what is counted and recorded of each decision.
    #[tokio::test]
    async fn exemptions_and_decisions_are_recorded_and_counted() {
        let bot = |to: &str| Envelope {
            mail_from: "hr-bot@corp.com".into(),
            rcpt_to: vec![to.into()],
            ..Default::default()
        };
        let to = |r: &[&str]| Envelope {
            rcpt_to: r.iter().map(|r| r.to_string()).collect(),
            ..env()
        };
        let from_bot = [b"From: HR Bot <hr-bot@corp.com>\r\n", RRN_MSG].concat();
        let run = |change: fn(&mut Policy), e: Envelope, msg: Vec<u8>| async move {
            let (svc, store) = service(ACTION_BLOCK).await;
            let m = Arc::new(crate::metrics::Metrics::new());
            let svc = Arc::into_inner(svc).unwrap().with_metrics(m.clone());
            let mut p = (*svc.policy()).clone();
            p.exempt_senders = vec!["hr-bot@corp.com".into()];
            p.exempt_recipient_domains = vec!["payroll-partner.com".into()];
            change(&mut p);
            svc.reload_policy(p);
            let r = svc.process(&e, &msg).await;
            let evs = store
                .list_dlp_events(Default::default(), 10, Page::default())
                .await
                .unwrap();
            let action = evs.first().map(|e| e.action.clone()).unwrap_or_default();
            let found = evs.first().is_some_and(|e| {
                e.severity == "high" && e.findings.as_ref().unwrap().to_string().contains("rrn")
            });
            assert!(evs.len() <= 1);
            assert_eq!(found, !evs.is_empty(), "findings recorded");
            let m = m.render();
            let counted: Vec<String> = m
                .lines()
                .filter_map(|l| l.strip_prefix("secmail_outbound_messages_total{action=\""))
                .map(str::to_string)
                .collect();
            let high = m.contains(r#"secmail_dlp_findings_total{severity="high"} 1"#);
            assert_eq!(high, !evs.is_empty(), "findings counted");
            (r, action, counted.join(","))
        };
        let nop = |_: &mut Policy| {};
        // To an exempt domain: scanned, recorded, relayed.
        let partner = to(&["a@payroll-partner.com"]);
        let (r, ev, n) = run(nop, partner, RRN_MSG.to_vec()).await;
        assert!(r.is_ok());
        assert_eq!((&ev[..], &n[..]), ("allow", "exempt\"} 1"));
        // One recipient elsewhere: the policy applies.
        let mixed = to(&["a@payroll-partner.com", "b@ext.org"]);
        let (r, ev, n) = run(nop, mixed, RRN_MSG.to_vec()).await;
        match r {
            Err(ProcessError::Reject(e)) => {
                assert_eq!(e.code, 550);
                let want = "5.7.1 Message blocked by data loss prevention policy (";
                assert!(e.message.starts_with(want) && e.message.contains("rrn"));
            }
            r => panic!("{r:?}"),
        }
        assert_eq!((&ev[..], &n[..]), ("block", "block\"} 1"));
        // Dry run.
        let (r, ev, n) = run(|p| p.dry_run = true, env(), RRN_MSG.to_vec()).await;
        assert!(r.is_ok());
        assert_eq!((&ev[..], &n[..]), ("block", "dryrun\"} 1"));
        // An exempt sender is not scanned.
        let (r, ev, n) = run(nop, bot("x@ext.org"), from_bot).await;
        assert!(r.is_ok());
        assert_eq!((&ev[..], &n[..]), ("", ""));
    }

    #[tokio::test]
    async fn exempt_sender_relays() {
        let (svc_arc, _store) = service(ACTION_HOLD).await;
        // Rebuild with an exempt sender.
        let scanner = Arc::new(Scanner::new(DlpOptions::default()).unwrap());
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-out-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let mut p = policy(ACTION_HOLD);
        p.exempt_senders = vec!["staff@corp.com".into()];
        let svc = Service::new(
            scanner,
            store as Arc<dyn Store>,
            storage,
            p,
            std::time::Duration::from_secs(1),
        );
        let msg = |from: &str| {
            let mut m = format!("From: {from}\r\n").into_bytes();
            m.extend_from_slice(RRN_MSG);
            m
        };
        let r = svc
            .process(&env(), &msg("\"Staff\" <Staff@corp.com>"))
            .await;
        assert!(r.is_ok(), "exempt sender should relay despite RRN");
        // The envelope alone is spoofable: a different (or missing) From
        // header is not exempt.
        let r = svc.process(&env(), &msg("boss@corp.com")).await;
        assert!(matches!(r, Err(ProcessError::Held)), "{r:?}");
        let r = svc.process(&env(), RRN_MSG).await;
        assert!(matches!(r, Err(ProcessError::Held)), "{r:?}");
        let r = svc
            .process(&env(), &msg("staff@corp.com, boss@corp.com"))
            .await;
        assert!(matches!(r, Err(ProcessError::Held)), "mailbox list: {r:?}");
        let _ = svc_arc;
    }

    #[test]
    fn header_parsing() {
        let h = top_headers(
            b"Subject: =?UTF-8?B?7Jew67SJ?=\r\n \tfolded\r\nFrom: \"a, <b>\" (c@d) <X@Corp.com>\r\n\r\nFrom: body@x.org\r\n",
        );
        assert_eq!(h.subject, "연봉 folded");
        assert_eq!(h.from_addr.as_deref(), Some("X@Corp.com"));
        assert_eq!(single_mailbox("a@b.c").as_deref(), Some("a@b.c"));
        assert_eq!(single_mailbox("<a@b.c> <d@e.f>"), None);
        assert_eq!(single_mailbox("a@b.c, d@e.f"), None);
        assert_eq!(single_mailbox("undisclosed"), None);
        let h = top_headers(b"From: a@b.c\r\nFrom: d@e.f\r\n\r\n");
        assert_eq!(h.from_addr, None, "repeated From");
        let long = format!("Subject: {}\r\n\r\n", "가".repeat(400));
        assert!(top_headers(long.as_bytes()).subject.len() <= MAX_SUBJECT_BYTES);
        // A second From behind a bare CR or a colon on a continuation line
        // is still a second From.
        let h = top_headers(b"From: a@b.c\rFrom: d@e.f\r\n\r\n");
        assert_eq!(h.from_addr, None, "bare CR");
        let h = top_headers(b"From: a@b.c\r\nFrom\r\n : d@e.f\r\n\r\n");
        assert_eq!(h.from_addr, None, "colon on continuation");
        // A header block not ending within the read limit trusts no From.
        let mut big = b"From: a@b.c\r\n".to_vec();
        while big.len() <= MAX_HEADER_BYTES {
            big.extend_from_slice(b"X-Junk: aaaaaaaaaaaaaaaaaaaa\r\n");
        }
        big.extend_from_slice(b"From: d@e.f\r\n\r\nbody\r\n");
        assert_eq!(top_headers(&big).from_addr, None, "truncated header block");
        let mut ok = b"From: a@b.c\r\n".to_vec();
        for _ in 0..2000 {
            ok.extend_from_slice(b"X-Junk: a\r\n");
        }
        ok.extend_from_slice(b"\r\nbody\r\n");
        assert_eq!(top_headers(&ok).from_addr.as_deref(), Some("a@b.c"));
    }

    // ---- notifications ----

    use crate::notify::{NotifyingHoldReviewer, Options as NotifyOptions, RecordingSender};
    use crate::portal::{HoldReviewer, StoreHoldReviewer};

    fn notifier(rec: &Arc<RecordingSender>, notify_sender: bool) -> Arc<Notifier> {
        Arc::new(Notifier::new(
            rec.clone(),
            NotifyOptions {
                admins: vec!["sec@corp.com".into()],
                from: "dlp@corp.com".into(),
                notify_sender,
                own_domains: vec!["corp.com".into()],
                public_base_url: "http://portal.test".into(),
                ..Default::default()
            },
        ))
    }

    async fn notifying_service(
        p: Policy,
        n: Arc<Notifier>,
    ) -> (Arc<Service>, Arc<Memory>, Arc<dyn Storage>) {
        let scanner = Arc::new(
            Scanner::new(DlpOptions {
                combine_pii: true,
                ..Default::default()
            })
            .unwrap(),
        );
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-out-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let svc = Service::new(
            scanner,
            store.clone() as Arc<dyn Store>,
            storage.clone(),
            p,
            std::time::Duration::from_secs(3600),
        )
        .with_notifier(n);
        (Arc::new(svc), store, storage)
    }

    /// Waits for the spawned notices to land.
    async fn wait_sent(rec: &RecordingSender, n: usize) -> Vec<crate::notify::SentNotice> {
        for _ in 0..200 {
            if rec.sent().len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // Give a stray extra notice a chance to show up too.
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        rec.sent()
    }

    async fn http(addr: &str, method: &str, path: &str, form: &str) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        if method == "POST" {
            req.push_str(&format!(
                "Sec-Fetch-Site: same-origin\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                form.len()
            ));
        }
        req.push_str("\r\n");
        req.push_str(form);
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let code = text
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, text)
    }

    #[tokio::test]
    async fn hold_mails_working_review_link_and_reject_notifies_sender() {
        let rec = Arc::new(RecordingSender::new());
        let n = notifier(&rec, true);
        let (svc, store, storage) = notifying_service(policy(ACTION_HOLD), n.clone()).await;
        let msg = b"Subject: =?UTF-8?B?6rOg6rCdIOuqheuLqA==?=\r\nContent-Type: text/plain\r\n\r\n\xEC\xA3\xBC\xEB\xAF\xBC 900101-1234567\r\n";
        let r = svc.process(&env(), msg).await;
        assert!(matches!(r, Err(ProcessError::Held)));

        // The hold carries the decoded subject; the event links the hold.
        let holds = store
            .list_holds(Some(HoldStatus::Held), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(holds.len(), 1);
        assert_eq!(holds[0].subject, "고객 명단");
        let evs = store
            .list_dlp_events(Default::default(), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(evs[0].hold_id, holds[0].id);
        assert_eq!(evs[0].subject, "고객 명단");

        // One admin review mail (with the link) + one sender "held" notice.
        let sent = wait_sent(&rec, 2).await;
        assert_eq!(sent.len(), 2, "{sent:?}");
        let admin = sent
            .iter()
            .find(|m| m.to == vec!["sec@corp.com".to_string()])
            .expect("admin mail");
        assert!(admin.subject.contains("[DLP HOLD]"), "{}", admin.subject);
        assert!(admin.subject.contains("고객 명단"));
        let sender = sent
            .iter()
            .find(|m| m.to == vec!["staff@corp.com".to_string()])
            .expect("sender mail");
        assert!(sender.body.contains("보류"));
        assert!(!sender.body.contains("/dlp/"), "sender never gets the link");
        let link = admin
            .body
            .split_whitespace()
            .find(|w| w.starts_with("http://portal.test/dlp/"))
            .expect("review link in admin mail");
        let path = link.strip_prefix("http://portal.test").unwrap().to_string();

        // The link opens the review page through the real portal router
        // (auth mode none: the unguessable link is the credential).
        let reviewer: Arc<dyn HoldReviewer> = Arc::new(NotifyingHoldReviewer::new(
            Arc::new(StoreHoldReviewer::new(store.clone())),
            store.clone(),
            n.clone(),
        ));
        let portal = crate::portal::PortalState::new(
            store.clone(),
            storage,
            Arc::new(crate::metrics::Metrics::new()),
        )
        .with_options(crate::portal::PortalOptions {
            dlp_admins: vec!["sec@corp.com".into()],
            rate_limit_rps: 1000.0,
            rate_limit_burst: 1000,
            ..Default::default()
        })
        .with_holds(reviewer);
        let app = crate::portal::router(portal);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let _ = axum::serve(
                l,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let (code, body) = http(&addr, "GET", &path, "").await;
        assert_eq!(code, 200, "{body}");
        assert!(body.contains("검토 대기"));
        assert!(body.contains("발신자에게 전달됨"), "reason label");

        // Reject: the sender is told, and the page says so.
        let (code, body) = http(&addr, "POST", &format!("{path}/reject"), "reason=mask").await;
        assert_eq!(code, 200, "{body}");
        assert!(
            body.contains("발신자에게 안내 메일을 발송했습니다"),
            "{body}"
        );
        let sent = wait_sent(&rec, 3).await;
        assert_eq!(sent.len(), 3, "{sent:?}");
        let notice = &sent[2];
        assert_eq!(notice.to, vec!["staff@corp.com".to_string()]);
        assert!(notice.subject.contains("처리 결과"));
        assert!(notice.body.contains("반려"));
        assert!(notice.body.contains("사유: mask"));
        assert_eq!(
            store.get_hold(&holds[0].id).await.unwrap().status,
            HoldStatus::Rejected
        );
    }

    /// Out-of-office replies, read receipts and NDRs have the null sender:
    /// held once, decided and relayed like any mail, and no notice goes to an
    /// empty address.
    #[tokio::test]
    async fn null_sender_hold_is_decided_without_a_sender_notice() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        // A next hop that records its commands.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let next = l.local_addr().unwrap().to_string();
        let cmds = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = cmds.clone();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut lines = BufReader::new(r).lines();
            w.write_all(b"220 next\r\n").await.unwrap();
            let mut data = false;
            while let Ok(Some(line)) = lines.next_line().await {
                let reply: &[u8] = match line.as_str() {
                    "." if data => {
                        data = false;
                        b"250 ok\r\n"
                    }
                    _ if data => continue,
                    "DATA" => {
                        data = true;
                        b"354 go\r\n"
                    }
                    _ => b"250 ok\r\n",
                };
                log.lock().unwrap().push(line);
                w.write_all(reply).await.unwrap();
            }
        });

        let rec = Arc::new(RecordingSender::new());
        let n = notifier(&rec, true);
        let (svc, store, storage) = notifying_service(policy(ACTION_HOLD), n.clone()).await;
        let null = Envelope {
            mail_from: String::new(),
            ..env()
        };
        let clean = b"Subject: out of office\r\n\r\nback on monday\r\n";
        assert!(svc.process(&null, clean).await.is_ok());
        let msg = |s: &str| format!("Subject: {s}\r\n\r\nrrn 900101-1234567\r\n").into_bytes();
        // Each is delivered twice: the retry finds the hold.
        for s in ["a", "b", "c", "a", "b", "c"] {
            let r = svc.process(&null, &msg(s)).await;
            assert!(matches!(r, Err(ProcessError::Held)), "{s}");
        }
        let holds = store
            .list_holds(Some(HoldStatus::Held), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(holds.len(), 3);
        assert_eq!(holds[0].mail_from, "");
        // The same message from a real sender is another one.
        assert_ne!(
            idempotency_key(&null, &msg("a")),
            idempotency_key(&env(), &msg("a"))
        );

        let rv = NotifyingHoldReviewer::new(
            Arc::new(crate::janitor::RelayHoldReviewer::new(
                store.clone(),
                storage.clone(),
                crate::smtpclient::Options {
                    addr: next,
                    helo_name: "gw".into(),
                    timeout: std::time::Duration::from_secs(5),
                    ..Default::default()
                },
            )),
            store.clone(),
            n.clone(),
        );
        rv.release(&holds[0].id, "sec").await.unwrap();
        assert!(cmds.lock().unwrap().iter().any(|c| c == "MAIL FROM:<>"));
        assert!(!rv.notifies_sender(""));
        assert!(!rv
            .reject_and_notify(&holds[1].id, "sec", "x")
            .await
            .unwrap());
        let janitor = crate::janitor::Janitor {
            store: store.clone(),
            storage,
            queue: Arc::new(crate::queue::Memory::new()),
            analysis_timeout: std::time::Duration::from_secs(60),
            max_attempts: 3,
            audit_retention: None,
            advertise_url: String::new(),
            hold_notifier: Some(n),
            metrics: None,
        };
        let later = Utc::now() + chrono::Duration::hours(2);
        assert_eq!(janitor.sweep_once(later).await.holds_expired, 1);
        for (h, want) in holds.iter().zip([
            HoldStatus::Released,
            HoldStatus::Rejected,
            HoldStatus::Expired,
        ]) {
            assert_eq!(store.get_hold(&h.id).await.unwrap().status, want);
        }
        let sent = wait_sent(&rec, 3).await;
        assert_eq!(sent.len(), 3, "{sent:?}");
        for m in &sent {
            assert_eq!(m.to, ["sec@corp.com"]);
            assert!(m.body.contains("발신: <>"), "{}", m.body);
        }
    }

    #[tokio::test]
    async fn reject_without_sender_notice_does_not_claim_one() {
        let rec = Arc::new(RecordingSender::new());
        let n = notifier(&rec, false);
        let store: Arc<Memory> = Arc::new(Memory::new());
        let now = Utc::now();
        let h = Hold {
            id: uuid::Uuid::new_v4().to_string(),
            token_hash: "t".into(),
            mail_from: "staff@corp.com".into(),
            rcpt_to: vec!["x@y.org".into()],
            subject: "s".into(),
            storage_key: "k".into(),
            size: 1,
            findings: None,
            status: HoldStatus::Held,
            created_at: now,
            expires_at: now + chrono::Duration::hours(1),
            decided_at: None,
            decided_by: String::new(),
            reason: String::new(),
        };
        store.create_hold(&h).await.unwrap();
        let rv = NotifyingHoldReviewer::new(
            Arc::new(StoreHoldReviewer::new(store.clone())),
            store.clone(),
            n,
        );
        assert!(!rv.notifies_sender("staff@corp.com"));
        assert!(!rv.reject_and_notify(&h.id, "sec", "x").await.unwrap());
        assert!(wait_sent(&rec, 1).await.is_empty());
    }

    #[tokio::test]
    async fn notify_action_sends_exactly_one_admin_mail() {
        let rec = Arc::new(RecordingSender::new());
        // Sender notices off: only the admin notice.
        let (svc, _store, _) =
            notifying_service(policy(ACTION_NOTIFY), notifier(&rec, false)).await;
        let r = svc.process(&env(), RRN_MSG).await;
        assert!(r.is_ok(), "notify relays");
        let sent = wait_sent(&rec, 1).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].to, vec!["sec@corp.com".to_string()]);
        assert!(sent[0].subject.starts_with("[DLP NOTIFY]"));
        assert!(!sent[0].body.contains("/dlp/"), "no review link for notify");

        // An uninspectable part mapped to notify also tells the admins.
        let rec = Arc::new(RecordingSender::new());
        let mut p = policy(ACTION_HOLD);
        p.uninspectable = ACTION_NOTIFY.into();
        let (svc, _store, _) = notifying_service(p, notifier(&rec, false)).await;
        let enc = b"Subject: x\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/octet-stream\r\n\r\n\xff\xff\x00\x01\xff\xff\x02\x03\r\n--B--\r\n";
        let r = svc.process(&env(), enc).await;
        assert!(r.is_ok(), "{r:?}");
        let sent = wait_sent(&rec, 1).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert!(sent[0].subject.starts_with("[DLP NOTIFY]"));
    }

    #[tokio::test]
    async fn dry_run_and_exempt_send_nothing() {
        let rec = Arc::new(RecordingSender::new());
        let mut p = policy(ACTION_HOLD);
        p.dry_run = true;
        let (svc, _store, _) = notifying_service(p, notifier(&rec, true)).await;
        assert!(svc.process(&env(), RRN_MSG).await.is_ok());
        assert!(wait_sent(&rec, 1).await.is_empty());
    }

    #[tokio::test]
    async fn dry_run_relays_but_records() {
        let scanner = Arc::new(
            Scanner::new(DlpOptions {
                combine_pii: true,
                ..Default::default()
            })
            .unwrap(),
        );
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-out-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let mut p = policy(ACTION_HOLD);
        p.dry_run = true;
        let svc = Service::new(
            scanner,
            store.clone() as Arc<dyn Store>,
            storage,
            p,
            std::time::Duration::from_secs(1),
        );
        let r = svc.process(&env(), RRN_MSG).await;
        assert!(r.is_ok(), "dry-run relays");
        // No hold created, but the (would-be hold) event is recorded.
        assert!(store
            .list_holds(None, 10, Page::default())
            .await
            .unwrap()
            .is_empty());
        let evs = store
            .list_dlp_events(Default::default(), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(evs[0].action, "hold");
    }

    #[tokio::test]
    async fn retried_delivery_reuses_the_hold_without_a_second_notice() {
        let rec = Arc::new(RecordingSender::new());
        let (svc, store, _) = notifying_service(policy(ACTION_HOLD), notifier(&rec, true)).await;
        let e = Envelope {
            rcpt_to: vec!["b@partner.com".into(), "A@Partner.com".into()],
            ..env()
        };
        assert!(matches!(
            svc.process(&e, RRN_MSG).await,
            Err(ProcessError::Held)
        ));
        assert_eq!(wait_sent(&rec, 2).await.len(), 2, "admin + sender notice");
        // The client timed out and retries: same message, same envelope
        // (recipients in another order / case).
        let retry = Envelope {
            rcpt_to: vec!["a@partner.com".into(), "b@partner.com".into()],
            ..env()
        };
        assert!(matches!(
            svc.process(&retry, RRN_MSG).await,
            Err(ProcessError::Held)
        ));
        let holds = store.list_holds(None, 10, Page::default()).await.unwrap();
        assert_eq!(holds.len(), 1, "no second hold");
        let evs = store
            .list_dlp_events(Default::default(), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(evs.len(), 1, "no second event");
        assert_eq!(wait_sent(&rec, 3).await.len(), 2, "no second notice");

        // A different recipient set or body is a different message.
        let other = Envelope {
            rcpt_to: vec!["c@partner.com".into()],
            ..env()
        };
        assert!(matches!(
            svc.process(&other, RRN_MSG).await,
            Err(ProcessError::Held)
        ));
        let mut body = RRN_MSG.to_vec();
        body.extend_from_slice(b"more\r\n");
        assert!(matches!(
            svc.process(&e, &body).await,
            Err(ProcessError::Held)
        ));
        assert_eq!(
            store
                .list_holds(None, 10, Page::default())
                .await
                .unwrap()
                .len(),
            3
        );
    }

    /// Storage whose writes take longer than [`POST_SCAN_TIMEOUT`].
    struct SlowStorage(Arc<dyn Storage>);

    #[async_trait]
    impl Storage for SlowStorage {
        async fn put_bytes(&self, k: &str, d: Bytes) -> crate::storage::Result<()> {
            tokio::time::sleep(POST_SCAN_TIMEOUT + std::time::Duration::from_secs(1)).await;
            self.0.put_bytes(k, d).await
        }
        async fn get(&self, k: &str) -> crate::storage::Result<Vec<u8>> {
            self.0.get(k).await
        }
        async fn delete(&self, k: &str) -> crate::storage::Result<()> {
            self.0.delete(k).await
        }
        fn kind(&self) -> &str {
            "slow"
        }
        fn bucket(&self) -> &str {
            ""
        }
        async fn ping(&self) -> crate::storage::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn hold_applied_past_the_timeout_still_records_and_notifies() {
        let rec = Arc::new(RecordingSender::new());
        let scanner = Arc::new(
            Scanner::new(DlpOptions {
                combine_pii: true,
                ..Default::default()
            })
            .unwrap(),
        );
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-out-{}", uuid::Uuid::new_v4()));
        let fs: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let svc = Service::new(
            scanner,
            store.clone() as Arc<dyn Store>,
            Arc::new(SlowStorage(fs.clone())),
            policy(ACTION_HOLD),
            std::time::Duration::from_secs(3600),
        )
        .with_notifier(notifier(&rec, true));
        // Storing outlasts the bound: a temporary failure, while the
        // detached task finishes the whole sequence.
        let r = svc.process(&env(), RRN_MSG).await;
        assert!(matches!(r, Err(ProcessError::TempFail)), "{r:?}");
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        // The retry finds the hold.
        let r = svc.process(&env(), RRN_MSG).await;
        assert!(matches!(r, Err(ProcessError::Held)), "{r:?}");
        let holds = store.list_holds(None, 10, Page::default()).await.unwrap();
        assert_eq!(holds.len(), 1);
        let evs = store
            .list_dlp_events(Default::default(), 10, Page::default())
            .await
            .unwrap();
        assert_eq!(evs.len(), 1, "{evs:?}");
        assert_eq!(evs[0].hold_id, holds[0].id);
        let sent = wait_sent(&rec, 2).await;
        assert_eq!(sent.len(), 2, "admin review link + sender notice, once");
        assert!(wait_sent(&rec, 3).await.len() == 2, "no second notice");
        // The admin notice carries a working review link.
        assert!(
            sent.iter().any(|n| n.body.contains("http://portal.test/")),
            "{sent:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn concurrent_duplicate_deliveries_create_one_hold() {
        let (svc, store) = service(ACTION_HOLD).await;
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let svc = svc.clone();
                tokio::spawn(async move { svc.process(&env(), RRN_MSG).await })
            })
            .collect();
        for t in tasks {
            assert!(matches!(t.await.unwrap(), Err(ProcessError::Held)));
        }
        assert_eq!(
            store
                .list_holds(None, 10, Page::default())
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn expired_hold_does_not_swallow_a_resend() {
        let scanner = Arc::new(Scanner::new(DlpOptions::default()).unwrap());
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-out-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn Storage> = Arc::new(Fs::new(dir.to_str().unwrap()).await.unwrap());
        let svc = Service::new(
            scanner,
            store.clone() as Arc<dyn Store>,
            storage,
            policy(ACTION_HOLD),
            std::time::Duration::from_millis(50),
        );
        assert!(matches!(
            svc.process(&env(), RRN_MSG).await,
            Err(ProcessError::Held)
        ));
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert!(matches!(
            svc.process(&env(), RRN_MSG).await,
            Err(ProcessError::Held)
        ));
        assert_eq!(
            store
                .list_holds(None, 10, Page::default())
                .await
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn idempotency_key_covers_message_and_envelope() {
        let e = env();
        let k = idempotency_key(&e, b"m");
        assert_eq!(k.len(), 64);
        assert_eq!(k, idempotency_key(&e, b"m"));
        assert_ne!(k, idempotency_key(&e, b"m2"));
        let other_from = Envelope {
            mail_from: "boss@corp.com".into(),
            ..env()
        };
        assert_ne!(k, idempotency_key(&other_from, b"m"));
        // Field boundaries cannot be shifted between sender and recipients.
        let a = Envelope {
            mail_from: "ab".into(),
            rcpt_to: vec!["c".into()],
            ..Default::default()
        };
        let b = Envelope {
            mail_from: "a".into(),
            rcpt_to: vec!["bc".into()],
            ..Default::default()
        };
        assert_ne!(idempotency_key(&a, b"m"), idempotency_key(&b, b"m"));
    }

    #[tokio::test]
    async fn allowed_mail_is_relayed_without_a_copy() {
        let (svc, _store) = service(ACTION_HOLD).await;
        let raw = Bytes::from_static(b"Subject: hi\r\nContent-Type: text/plain\r\n\r\nhello\r\n");
        let out = svc.process_shared(&env(), raw.clone()).await.unwrap();
        assert_eq!(out.as_ptr(), raw.as_ptr(), "same buffer");
    }

    #[tokio::test]
    async fn internal_mail_is_not_scanned_unless_scan_internal() {
        let mk = |scan: bool| async move {
            let (svc, store) = service(ACTION_HOLD).await;
            let svc = Arc::try_unwrap(svc)
                .ok()
                .unwrap()
                .with_internal_domains(&["corp.com".into(), ".corp.net".into()]);
            svc.reload_policy(Policy {
                scan_internal: scan,
                ..policy(ACTION_HOLD)
            });
            (svc, store)
        };
        let internal = Envelope {
            rcpt_to: vec!["boss@corp.com".into(), "x@eu.corp.net".into()],
            ..env()
        };
        let (svc, store) = mk(false).await;
        assert!(
            svc.process(&internal, RRN_MSG).await.is_ok(),
            "internal relayed"
        );
        assert!(store
            .list_holds(None, 10, Page::default())
            .await
            .unwrap()
            .is_empty());
        // One external recipient: scanned.
        let mixed = Envelope {
            rcpt_to: vec!["boss@corp.com".into(), "ext@partner.com".into()],
            ..env()
        };
        assert!(matches!(
            svc.process(&mixed, RRN_MSG).await,
            Err(ProcessError::Held)
        ));
        // scan_internal: internal mail is scanned too.
        let (svc, _) = mk(true).await;
        assert!(matches!(
            svc.process(&internal, RRN_MSG).await,
            Err(ProcessError::Held)
        ));
    }

    #[derive(Default)]
    struct CapturePosts(std::sync::Mutex<Vec<serde_json::Value>>);
    impl crate::webhook::Transport for Arc<CapturePosts> {
        fn post(
            &self,
            _url: &str,
            body: &[u8],
            _sig: Option<&crate::webhook::Signature>,
        ) -> crate::webhook::PostOutcome {
            self.0
                .lock()
                .unwrap()
                .push(serde_json::from_slice(body).unwrap());
            crate::webhook::PostOutcome::Ok
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn webhook_receives_non_allow_decisions() {
        let cap = Arc::new(CapturePosts::default());
        let wh = Arc::new(
            crate::webhook::Notifier::new(
                "http://siem.test/hook",
                "",
                Box::new(cap.clone()),
                Default::default(),
            )
            .unwrap(),
        );
        let (svc, store) = service(ACTION_HOLD).await;
        let svc = Arc::try_unwrap(svc).ok().unwrap().with_webhook(Some(wh));
        assert!(svc
            .process(&env(), b"Subject: hi\r\n\r\nhello\r\n")
            .await
            .is_ok());
        assert!(matches!(
            svc.process(&env(), RRN_MSG).await,
            Err(ProcessError::Held)
        ));
        // A retry of the held message posts nothing new.
        assert!(matches!(
            svc.process(&env(), RRN_MSG).await,
            Err(ProcessError::Held)
        ));
        for _ in 0..100 {
            if !cap.0.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let posts = cap.0.lock().unwrap().clone();
        assert_eq!(posts.len(), 1, "{posts:?}");
        let hold = &store.list_holds(None, 1, Page::default()).await.unwrap()[0];
        assert_eq!(posts[0]["type"], "dlp_outbound");
        assert_eq!(posts[0]["action"], "hold");
        assert_eq!(posts[0]["severity"], "high");
        assert_eq!(posts[0]["hold_id"], hold.id.as_str());
        assert_eq!(posts[0]["mail_from"], "staff@corp.com");
    }

    #[test]
    fn decide_stricter() {
        let s = Scanner::new(DlpOptions {
            combine_pii: true,
            ..Default::default()
        })
        .unwrap();
        // A high-severity RRN under a "hold" policy -> hold.
        let rep = s.scan_text_report("본문", "주민등록번호 900101-1234567");
        assert_eq!(decide(&rep, &policy(ACTION_HOLD)), "hold");
        // No findings -> allow.
        assert_eq!(decide(&Report::default(), &policy(ACTION_HOLD)), "allow");
    }

    #[test]
    fn incomplete_scan_gets_the_strictest_configured_action() {
        let rep = Report {
            uninspectable: vec!["x".into()],
            incomplete: vec!["x".into()],
            ..Default::default()
        };
        let mut p = policy(ACTION_HOLD);
        p.uninspectable = ACTION_NOTIFY.into();
        p.encrypted = ACTION_NOTIFY.into();
        assert_eq!(decide(&rep, &p), "hold");
        p.medium = ACTION_BLOCK.into();
        assert_eq!(decide(&rep, &p), "block");
        // Without the incomplete mark only the uninspectable action applies.
        let rep = Report {
            uninspectable: vec!["x".into()],
            ..Default::default()
        };
        assert_eq!(decide(&rep, &p), "notify");
    }

    /// Default scanner options and actions (`high: hold`).
    fn default_scan(body: &str) -> (Report, String) {
        let cfg = crate::config::Dlp::default();
        let s = Scanner::new(cfg.scanner_options()).unwrap();
        let raw = format!(
            "From: a@corp.example\r\nTo: b@partner.example\r\nSubject: hi\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n"
        );
        let rep = s.scan_message(raw.as_bytes());
        let p = Policy {
            high: cfg.actions.high.clone(),
            medium: cfg.actions.medium.clone(),
            low: cfg.actions.low.clone(),
            uninspectable: cfg.actions.uninspectable.clone(),
            encrypted: cfg.actions.encrypted.clone(),
            exempt_senders: vec![],
            exempt_recipient_domains: vec![],
            dry_run: false,
            scan_internal: true,
        };
        let act = decide(&rep, &p);
        (rep, act)
    }

    fn has(rep: &Report, id: &str) -> bool {
        rep.findings.iter().any(|f| f.detector == id)
    }

    #[test]
    fn business_mail_is_not_a_pii_combination() {
        let quoted: String = (1..=20)
            .map(|n| format!("> From: 직원{n} <user{n}@partner.co.kr>\r\n"))
            .collect();
        for body in [
            "우리 회사 사업자등록번호는 214-86-18758 입니다. 세금계산서 발행 부탁드립니다.",
            "김철수 과장 | 한빛기업(주) | M. 010-2345-6789 | 사업자등록번호 214-86-18758",
            "(주)한빛소프트 | 사업자등록번호 214-86-18758 | 법인등록번호 110111-0012346",
            quoted.as_str(),
        ] {
            let (rep, act) = default_scan(body);
            assert!(!has(&rep, "pii_combination"), "{body}: {:?}", rep.findings);
            assert_ne!(rep.max_severity(), Severity::High, "{body}");
            assert_ne!(act, ACTION_HOLD, "{body}: {:?}", rep.findings);
        }
        for body in [
            "하나 더 문의드립니다. 연락처 010-2345-6789",
            "Please call our account manager at 010-2345-6789.",
            "우리은행 고객센터 02-1234-5678 로 연락 주세요.",
            "입금 확인 후 사업자등록번호 214-86-18758 로 세금계산서 발행",
        ] {
            let (rep, _) = default_scan(body);
            assert!(!has(&rep, "bank_account"), "{body}: {:?}", rep.findings);
        }
    }

    #[test]
    fn real_pii_combinations_still_hold() {
        let mobiles = "010-1111-2222, 010-3333-4444, 010-5555-6666, 010-7777-8888, 010-9999-0000";
        for body in [
            format!("주민등록번호 900101-1234567 연락처 {mobiles}"),
            "명단: 홍길동 주민등록번호 900101-1234567 카드 4111 1111 1111 1111".to_string(),
            "카드번호 4111-1111-1111-1111 결제 계좌 국민은행 123456-01-234567".to_string(),
        ] {
            let (rep, act) = default_scan(&body);
            assert!(has(&rep, "pii_combination"), "{body}: {:?}", rep.findings);
            assert_eq!(act, ACTION_HOLD, "{body}");
        }
        // A card alone matched by the account pattern too is one value, not two.
        let (rep, _) = default_scan("결제 계좌 대신 카드 4111-1111-1111-1111 사용");
        assert!(!has(&rep, "pii_combination"), "{:?}", rep.findings);
        // Account + business numbers only: nothing personal.
        let (rep, _) = default_scan(
            "입금 계좌: 123456-01-234567 (예금주 (주)한빛소프트, 사업자등록번호 214-86-18758)",
        );
        assert!(has(&rep, "bank_account"), "{:?}", rep.findings);
        assert!(!has(&rep, "pii_combination"), "{:?}", rep.findings);
        // A bulk list of mobiles is still bulk.
        let list: String = (0..25)
            .map(|i| format!("010-2{i:03}-{:04}\r\n", 1000 + i))
            .collect();
        let (rep, _) = default_scan(&list);
        assert!(has(&rep, "pii_combination"), "{:?}", rep.findings);
    }

    #[test]
    fn real_bank_accounts_are_detected() {
        for body in [
            "입금 계좌: 123456-01-234567",
            "계좌번호 110-123-456789 로 송금 바랍니다",
            "기업은행 012-345678-01-012 입금 부탁드립니다",
            "KB 123456-78-901234",
            "Bank account number: 1002-345-678901",
        ] {
            let (rep, _) = default_scan(body);
            assert!(has(&rep, "bank_account"), "{body}: {:?}", rep.findings);
        }
    }

    /// One row of testdata/detection/cases.json (see the README there).
    #[derive(serde::Deserialize)]
    struct DetectionCase {
        name: String,
        kind: String,
        #[serde(default)]
        head: String,
        #[serde(default)]
        row: String,
        #[serde(default)]
        n: usize,
        #[serde(default)]
        tail: String,
        action: String,
        #[serde(default)]
        counts: std::collections::BTreeMap<String, usize>,
        #[serde(default)]
        none: Vec<String>,
    }

    const DETECTION_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/detection/");

    /// What Rust reads better than Go. A line "---" starts another table (a
    /// worksheet in xlsx).
    const OWN_CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/detection/own.json");

    fn esc(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    fn case_cells(line: &str) -> Vec<&str> {
        line.split(if line.contains('\t') { '\t' } else { ',' })
            .collect()
    }

    const CASE_TYPES: &str =
        r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>"#;

    impl DetectionCase {
        fn text(&self) -> String {
            let token = regex::Regex::new(r"\{([^{}]*)\}").unwrap();
            let count = regex::Regex::new(r"^(\d+)\+(\d*)i$").unwrap();
            let mut out = self.head.clone();
            for i in 0..self.n {
                out += &token.replace_all(&self.row, |c: &regex::Captures| {
                    if let Some(m) = count.captures(&c[1]) {
                        let base: usize = m[1].parse().unwrap();
                        let step: usize = m[2].parse().unwrap_or(1);
                        return format!("{:0w$}", base + step * i, w = m[1].len());
                    }
                    let alts: Vec<&str> = c[1].split('|').collect();
                    alts[i % alts.len()].to_string()
                });
            }
            out + &self.tail
        }

        /// The lines as Excel writes them: strings stored once in
        /// sharedStrings.xml (after the sheet), numbers in place, no cell
        /// elements for empty cells; "=F=>V" is formula F with value V.
        fn xlsx(lines: &[&str]) -> Vec<u8> {
            let (mut sheet_texts, mut sst) = (String::new(), String::new());
            let mut index = std::collections::HashMap::new();
            for (r, line) in lines.iter().enumerate() {
                if *line == "---" {
                    sheet_texts.push('\u{C}');
                    continue;
                }
                sheet_texts += &format!("<row r=\"{}\">", r + 1);
                for (i, v) in case_cells(line).into_iter().enumerate() {
                    let at = format!("{}{}", (b'A' + i as u8) as char, r + 1);
                    if v.is_empty() {
                    } else if let Some((f, val)) = v.split_once("=>") {
                        sheet_texts += &format!(
                            "<c r=\"{at}\" t=\"str\"><f>{}</f><v>{}</v></c>",
                            esc(&f[1..]),
                            esc(val)
                        );
                    } else if !v.starts_with('0') && v.bytes().all(|c| c.is_ascii_digit()) {
                        sheet_texts += &format!("<c r=\"{at}\"><v>{v}</v></c>");
                    } else {
                        let next = index.len();
                        let k = *index.entry(v).or_insert(next);
                        if k == next {
                            sst += &format!("<si><t>{}</t></si>", esc(v));
                        }
                        sheet_texts += &format!("<c r=\"{at}\" t=\"s\"><v>{k}</v></c>");
                    }
                }
                sheet_texts += "</row>";
            }
            let sheet = |s| format!("<worksheet><sheetData>{s}</sheetData></worksheet>");
            let sheet = |(i, s)| (format!("xl/worksheets/sheet{}.xml", i + 1), sheet(s));
            let sheets: Vec<_> = sheet_texts.split('\u{C}').enumerate().map(sheet).collect();
            let sst = format!("<sst>{sst}</sst>");
            let mut parts = vec![("[Content_Types].xml", CASE_TYPES.as_bytes())];
            parts.extend(sheets.iter().map(|(n, s)| (n.as_str(), s.as_bytes())));
            parts.push(("xl/sharedStrings.xml", sst.as_bytes()));
            crate::dlp::extract::tests::build_zip(&parts)
        }

        fn docx(lines: &[&str]) -> Vec<u8> {
            let para = |s: &str| {
                let s = esc(s).replace('\u{2011}', "</w:t><w:noBreakHyphen/><w:t>");
                format!("<w:p><w:r><w:t>{s}</w:t></w:r></w:p>")
            };
            let mut b = String::new();
            let mut table = false;
            for line in lines {
                if *line == "---" {
                    if table {
                        b += "</w:tbl>";
                    }
                    table = false;
                    continue;
                }
                let row = line.contains('\t');
                if row != table {
                    b += if row { "<w:tbl>" } else { "</w:tbl>" };
                    table = row;
                }
                if !row {
                    b += &para(line);
                    continue;
                }
                b += "<w:tr>";
                for v in line.split('\t') {
                    b += &format!("<w:tc>{}</w:tc>", para(v));
                }
                b += "</w:tr>";
            }
            if table {
                b += "</w:tbl>";
            }
            let doc = format!("<w:document><w:body>{b}</w:body></w:document>");
            crate::dlp::extract::tests::build_zip(&[
                ("[Content_Types].xml", CASE_TYPES.as_bytes()),
                ("word/document.xml", doc.as_bytes()),
            ])
        }

        fn message(&self) -> String {
            let mut text = self.text();
            if !matches!(self.kind.as_str(), "xlsx" | "docx" | "html") {
                text = text.replace("---\n", "");
            }
            let lines: Vec<&str> = text
                .strip_suffix('\n')
                .unwrap_or(&text)
                .split('\n')
                .collect();
            let mail = |ct: &str, body: &str| {
                format!(
                    "From: kim@example.com\nTo: partner@ext.org\nSubject: t\nMIME-Version: 1.0\n\
                     Content-Type: {ct}; charset=utf-8\n\n{body}\n"
                )
            };
            let attach = |name: &str, data: &[u8]| {
                use base64::Engine;
                format!(
                    "From: kim@example.com\nTo: partner@ext.org\nSubject: files\nMIME-Version: 1.0\n\
                     Content-Type: multipart/mixed; boundary=X\n\n--X\nContent-Type: text/plain\n\n\
                     see attached\n--X\nContent-Type: application/octet-stream; name={name}\n\
                     Content-Disposition: attachment; filename={name}\n\
                     Content-Transfer-Encoding: base64\n\n{}\n--X--\n",
                    base64::engine::general_purpose::STANDARD.encode(data)
                )
            };
            let msg = match self.kind.as_str() {
                "body" => mail("text/plain", &text),
                "html" => {
                    let mut b = String::from("<html><body>\n<table>\n");
                    for line in &lines {
                        if *line == "---" {
                            b += "</table>\n<table>\n";
                            continue;
                        }
                        b += " <tr>\n";
                        for v in line.split('\t') {
                            b += &format!("  <td width=\"64\">\n   <p>{}</p>\n  </td>\n", esc(v));
                        }
                        b += " </tr>\n";
                    }
                    mail("text/html", &(b + "</table></body></html>"))
                }
                "p" => {
                    let b = esc(&lines.join("\n")).replace('\n', "</p>\n<p>");
                    mail(
                        "text/html",
                        &format!("<html><body>\n<p>{b}</p>\n</body></html>"),
                    )
                }
                "source" => mail("text/html", &text),
                "txt" => attach("t.txt", text.as_bytes()),
                "csv" => attach("t.csv", text.replace('\t', ",").as_bytes()),
                "tsv" => attach("t.tsv", text.as_bytes()),
                "xlsx" => attach("t.xlsx", &Self::xlsx(&lines)),
                "docx" => attach("t.docx", &Self::docx(&lines)),
                "file" => attach(
                    &self.name,
                    &std::fs::read(format!("{DETECTION_DIR}{}", self.name)).unwrap(),
                ),
                k => panic!("unknown kind {k}"),
            };
            msg.replace('\n', "\r\n")
        }
    }

    /// The shared table with the default thresholds and actions.
    #[test]
    fn detection_table() {
        let read = |f: &str| -> Vec<DetectionCase> {
            serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap()
        };
        let mut cases = read(&format!("{DETECTION_DIR}cases.json"));
        cases.extend(read(OWN_CASES));
        let cfg = crate::config::Dlp::default();
        let s = Scanner::new(cfg.scanner_options()).unwrap();
        let p = policy(ACTION_HOLD);
        let mut failed = Vec::new();
        for c in &cases {
            let rep = s.scan_message(c.message().as_bytes());
            let mut got = std::collections::BTreeMap::new();
            for f in &rep.findings {
                let n = got.entry(f.detector.as_str()).or_insert(0);
                *n = if f.detector == "pii_combination" {
                    1
                } else {
                    f.count.max(*n)
                };
            }
            let act = decide(&rep, &p);
            let count = |id: &String| got.get(id.as_str()).copied().unwrap_or(0);
            let ok = act == c.action
                && rep.uninspectable.is_empty()
                && c.counts.iter().all(|(id, n)| count(id) == *n)
                && c.none.iter().all(|id| count(id) == 0);
            if !ok {
                failed.push(format!(
                    "{}/{}: {act}, want {} {:?}, none of {:?}; got {got:?} {:?}",
                    c.kind, c.name, c.action, c.counts, c.none, rep.uninspectable
                ));
            }
        }
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    /// A line that ends in a reference word, written before personal data as
    /// a heading or a sentence, hides none of it (every case that finds
    /// something, as plain text, with commas and as the cells of a table).
    #[test]
    fn reference_words_hide_nothing() {
        use crate::dlp::{heads_bare_values, reference_lines, CELL};
        let read = |name| std::fs::read(format!("{DETECTION_DIR}{name}")).unwrap();
        let cases: Vec<DetectionCase> = serde_json::from_slice(&read("cases.json")).unwrap();
        let mut lines: Vec<String> = serde_json::from_slice(&read("triggers.json")).unwrap();
        lines.extend(reference_lines());
        let mut texts = std::collections::BTreeSet::new();
        for mut c in cases {
            if c.kind != "file" && !c.counts.is_empty() {
                c.n = c.n.min(12); // enough for every threshold but the bulk ones
                let text = c.text();
                texts.insert(text.replace('\t', ","));
                texts.insert(
                    text.replace('\t', &CELL.to_string())
                        .replace('\n', &format!("{CELL}\n")),
                );
                texts.insert(text);
            }
        }
        let texts: Vec<String> = texts.into_iter().collect();
        let s = Scanner::new(Default::default()).unwrap();
        let counts = |text: &str| -> std::collections::HashMap<String, usize> {
            let found = s.scan_text("t", text);
            found.into_iter().map(|f| (f.detector, f.count)).collect()
        };
        let check = |text: &String| -> Vec<String> {
            let end = if text.contains(CELL) {
                format!("{CELL}\n")
            } else {
                "\n".into()
            };
            let want = counts(text);
            let mut failed = Vec::new();
            // "고객번호" right above bare numbers is their header.
            for line in lines.iter().filter(|l| !heads_bare_values(l, text)) {
                let got = counts(&format!("{line}{end}{text}"));
                for (id, n) in &want {
                    let found = got.get(id).copied().unwrap_or(0);
                    if found < *n {
                        failed.push(format!("{line:?} before {text:?}: {id} {found}, want {n}"));
                    }
                }
            }
            failed
        };
        // Debug builds are slow: a few threads.
        let failed: Vec<String> = std::thread::scope(|sc| {
            let parts: Vec<_> = texts
                .chunks(texts.len().div_ceil(4))
                .map(|part| sc.spawn(|| part.iter().flat_map(check).collect::<Vec<_>>()))
                .collect();
            parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
        });
        let shown = failed[..failed.len().min(40)].join("\n");
        assert!(failed.is_empty(), "{} in all\n{shown}", failed.len());
    }

    /// No table hides personal data in the table after it, however their
    /// columns match and whatever tells them apart.
    #[test]
    fn tables_hide_nothing_in_the_next() {
        use crate::dlp::{CELL, TABLE};
        let mut cases: Vec<DetectionCase> = Vec::new();
        for f in [&format!("{DETECTION_DIR}cases.json"), OWN_CASES] {
            let read = std::fs::read(f).unwrap();
            cases.extend(serde_json::from_slice::<Vec<_>>(&read).unwrap());
        }
        let mut texts = std::collections::BTreeSet::new();
        for mut c in cases {
            if c.kind != "file" && c.head.contains('\t') && !c.counts.is_empty() {
                c.n = c.n.min(12);
                let text = c.text();
                texts.insert(text.rsplit("---\n").next().unwrap_or("").to_string());
            }
        }
        let texts: Vec<String> = texts.into_iter().collect();
        // Every header that excludes or finds something, in each of the first
        // columns.
        let mut before = Vec::new();
        for (head, value) in [
            ("주문번호", 2605123250000u64),
            ("계약서", 2605123250000),
            ("ID", 1000000),
            ("order_id", 4512345678901230),
            ("송장", 600012345678),
            ("금액", 12345678),
            ("계좌번호", 110234567801),
            ("전화", 1023456701),
            ("주민등록번호", 2605123250000),
            ("비고", 12345678),
        ] {
            for col in 0..3 {
                let row = |v: &str, word: &str| {
                    let cells = (0..3).map(|i| if i == col { v } else { word });
                    cells.collect::<Vec<_>>().join("\t") + "\n"
                };
                let rows = (0..3).map(|i| row(&(value + i).to_string(), "가"));
                before.push(row(head, "이름") + &rows.collect::<String>());
            }
        }
        const NAMED: &[&str] = &[
            "카드", "card", "주민", "계좌", "휴대", "전화", "연락", "면허",
        ];
        let s = Scanner::new(Default::default()).unwrap();
        let counts = |text: &str| -> std::collections::HashMap<String, usize> {
            let found = s.scan_text("t", text);
            found.into_iter().map(|f| (f.detector, f.count)).collect()
        };
        let check = |text: &String| -> Vec<String> {
            let mut failed = Vec::new();
            for (delim, gap) in [
                (CELL, TABLE.to_string()),
                ('\t', String::new()),
                ('\t', "\n".into()),
                (',', "\n".into()),
            ] {
                // With nothing in between, only a header of other columns or of
                // personal data starts another table.
                let head = text.lines().next().unwrap_or("");
                if gap.is_empty()
                    && head.split('\t').count() == 3
                    && !NAMED.iter().any(|w| head.contains(w))
                {
                    continue;
                }
                let text = text.replace('\t', &delim.to_string());
                let want = counts(&text);
                for b in &before {
                    let got = counts(&(b.replace('\t', &delim.to_string()) + &gap + &text));
                    for (id, n) in &want {
                        let found = got.get(id).copied().unwrap_or(0);
                        if found < *n {
                            failed.push(format!(
                                "{b:?}, {gap:?}, before {text:?}: {id} {found}, want {n}"
                            ));
                        }
                    }
                }
            }
            failed
        };
        let failed: Vec<String> = std::thread::scope(|sc| {
            let parts: Vec<_> = texts
                .chunks(texts.len().div_ceil(4))
                .map(|part| sc.spawn(|| part.iter().flat_map(check).collect::<Vec<_>>()))
                .collect();
            parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
        });
        let shown = failed[..failed.len().min(25)].join("\n");
        assert!(failed.is_empty(), "{} in all\n{shown}", failed.len());
    }
}
