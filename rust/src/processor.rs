//! The inbound message processor wired into the SMTP proxy:
//!
//! 1. SPF / DKIM / DMARC run against the *original* bytes; an unambiguous DMARC
//!    fail under `p=reject` is rejected when enforcement is on.
//! 2. Gateway marker headers and Authentication-Results claiming this gateway's
//!    authserv-id are stripped (RFC 8601 §5) so senders cannot forge them.
//! 3. Attachments are quarantined and replaced by download links.
//! 4. Authentication-Results and Received are added, the message is ARC-sealed
//!    with the real results (set i=n+1, asserting the validated chain status
//!    of any existing ARC sets). With `dkim.sign` the gateway re-signs only
//!    rewritten mail whose original DMARC passed (never unmodified mail, and
//!    never mail failing DMARC, such as a spoofed own-domain From).
//!
//! Everything proportional to the message size (hashing, MIME parsing,
//! extraction, banner insertion) runs on the blocking pool.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;

use crate::arc::{ChainStatus, Sealer};
use crate::dns::Resolver;
use crate::gateway::{Envelope, MessageProcessor, ProcessError, SmtpError};
use crate::metrics::Metrics;
use crate::mimetree::{scan_header_fields, FieldReader, FieldSpans, HeaderField};
use crate::service::Service;

/// Inbound authentication settings.
#[derive(Clone, Default)]
pub struct AuthOptions {
    pub spf: Option<Arc<dyn crate::spf::Check>>,
    /// DKIM verification resolver (None disables DKIM verification).
    pub dkim: Option<Arc<dyn Resolver>>,
    /// Resolver for validating existing ARC chains before sealing (falls back
    /// to `dkim`). Without either, existing chains are sealed cv=fail.
    pub arc: Option<Arc<dyn Resolver>>,
    pub dmarc: Option<Arc<crate::dmarc::Evaluator<Arc<dyn Resolver>>>>,
    /// Reject `p=reject` DMARC failures.
    pub enforce_dmarc: bool,
}

/// Inbound processor options.
#[derive(Clone, Default)]
pub struct Options {
    /// authserv-id for Authentication-Results and the Received "by" host.
    pub hostname: String,
    pub auth: AuthOptions,
    /// Rename the original DKIM-Signature headers once the message changed.
    pub strip_original_dkim: bool,
    pub signer: Option<Arc<crate::dkim::Signer>>,
    pub metrics: Option<Arc<Metrics>>,
}

/// Inbound processor.
pub struct InboundProcessor {
    service: Option<Arc<Service>>,
    arc: Option<Arc<Sealer>>,
    opts: Options,
}

struct AuthOutcome {
    results: String,
    dmarc_rejects: bool,
    /// Our own DMARC evaluation passed for every header From domain (and
    /// there was at least one). Gates inbound DKIM re-signing.
    dmarc_pass: bool,
    /// Status of the message's existing ARC chain (when sealing).
    arc: ChainStatus,
}

impl InboundProcessor {
    pub fn new(service: Option<Arc<Service>>, arc: Option<Arc<Sealer>>) -> Self {
        Self::with_options(service, arc, Options::default())
    }

    pub fn with_options(
        service: Option<Arc<Service>>,
        arc: Option<Arc<Sealer>>,
        mut opts: Options,
    ) -> Self {
        if opts.hostname.is_empty() {
            opts.hostname = "localhost".into();
        }
        InboundProcessor { service, arc, opts }
    }

    async fn authenticate(&self, env: &Envelope, raw: &Bytes) -> AuthOutcome {
        let a = &self.opts.auth;
        let mut methods: Vec<String> = Vec::new();
        let mut spf: Option<crate::spf::Result> = None;
        let mut dkim: Vec<crate::dkim::Result> = Vec::new();

        if let Some(checker) = &a.spf {
            let r = match host_ip(&env.remote_addr) {
                Some(ip) => checker.check(ip, &env.helo, &env.mail_from).await,
                None => crate::spf::Result {
                    value: "none".into(),
                    ident: String::new(),
                    domain: String::new(),
                },
            };
            methods.push(r.auth_results());
            spf = Some(r);
        }
        if let Some(res) = &a.dkim {
            // Canonicalizing and hashing a (up to 50 MB) body is CPU-bound:
            // keep it off the async workers; only the key lookups are async.
            let owned = raw.clone();
            let prepared = tokio::task::spawn_blocking(move || crate::dkim::prepare(&owned))
                .await
                .unwrap_or_else(|_| crate::dkim::prepare(raw));
            dkim = crate::dkim::verify_prepared(&prepared, res.as_ref()).await;
            methods.push(crate::dkim::auth_results(&dkim));
        }
        // ARC chain validation (only needed when sealing): hashing on the
        // blocking pool, key lookups with the DKIM resolver. Without a
        // resolver an existing chain cannot pass.
        let mut arc = ChainStatus::NONE;
        if self.arc.is_some() {
            let owned = raw.clone();
            let prepared =
                tokio::task::spawn_blocking(move || crate::arc::validate::prepare(&owned))
                    .await
                    .unwrap_or_else(|_| crate::arc::validate::prepare(raw));
            arc = match a.arc.as_ref().or(a.dkim.as_ref()) {
                Some(res) => crate::arc::validate::verify(&prepared, res.as_ref()).await,
                None => prepared.unverified(),
            };
        }
        let mut rejects = false;
        let mut dmarc_pass = false;
        if let Some(ev) = &a.dmarc {
            if spf.is_some() || a.dkim.is_some() {
                let sigs: Vec<crate::dmarc::Signature> = dkim
                    .iter()
                    .map(|r| crate::dmarc::Signature {
                        result: r.value.clone(),
                        domain: r.domain.clone(),
                    })
                    .collect();
                let (sv, sd) = spf
                    .as_ref()
                    .map(|s| (s.value.as_str(), s.domain.as_str()))
                    .unwrap_or(("", ""));
                // Every distinct From domain is evaluated (RFC 7489 §6.6.1): a
                // From listing several domains must not dodge the policy of
                // any of them.
                //
                // A header block the scanner does not read to its end (more
                // fields than the MIME tree's field limit or more than
                // MAX_HEADER_BYTES: other readers might stop elsewhere and
                // see a different author), a From listing absurdly many
                // domains and an absurdly long From all count as a DMARC
                // failure: rejected under enforcement and never re-signed.
                // The scan is CPU-bound (up to the message size): it runs on
                // the blocking pool, only the policy lookups are async.
                let owned = raw.clone();
                let domains = tokio::task::spawn_blocking(move || dmarc_from_domains(&owned))
                    .await
                    .unwrap_or(Err("internal error"));
                match domains {
                    Err(why) => {
                        methods.push(format!("dmarc=permerror ({why})"));
                        rejects = a.enforce_dmarc;
                    }
                    Ok(domains) => {
                        dmarc_pass = !domains.is_empty();
                        let targets = if domains.is_empty() {
                            vec![String::new()]
                        } else {
                            domains
                        };
                        for from in targets {
                            let res = ev.evaluate(&from, sv, sd, &sigs).await;
                            methods.push(res.auth_results.clone());
                            // Only an unambiguous fail under p=reject is enforced, so
                            // a temperror or quarantine policy never bounces
                            // legitimate mail.
                            rejects |=
                                a.enforce_dmarc && res.verdict == "fail" && res.policy == "reject";
                            dmarc_pass &= res.verdict == "pass";
                        }
                    }
                }
            }
        }
        if self.arc.is_some() {
            methods.push(format!("arc={}", arc.cv.as_str()));
        }
        let results = methods.join("; ");
        if let Some(m) = &self.opts.metrics {
            record_auth_metrics(m, &results);
        }
        AuthOutcome {
            results,
            dmarc_rejects: rejects,
            dmarc_pass,
            arc,
        }
    }

    fn received(&self, env: &Envelope) -> String {
        let ip = host_ip(&env.remote_addr)
            .map(|i| i.to_string())
            .unwrap_or_default();
        let helo = received_name(if env.helo.is_empty() {
            "unknown"
        } else {
            &env.helo
        });
        let proto = if env.tls { "ESMTPS" } else { "ESMTP" };
        format!(
            "from {helo} ([{ip}]) by {} (secmail) with {proto} id {}; {}",
            self.opts.hostname,
            env.queue_id,
            chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S +0000")
        )
    }
}

#[async_trait]
impl MessageProcessor for InboundProcessor {
    async fn process(&self, env: &Envelope, raw: &[u8]) -> Result<Vec<u8>, ProcessError> {
        self.process_shared(env, Bytes::copy_from_slice(raw))
            .await
            .map(Vec::from)
    }

    /// Copies a message goes through (n = DATA size): the shared DATA buffer
    /// (n, also handed to DKIM/ARC verification and the header strip without
    /// copying), the canonical body is hashed as a stream (no copy), the
    /// MIME tree and its rewritten output only when attachments are
    /// quarantined (DKIM renaming happens on that same tree), the output
    /// with trace headers (n) and the sealed / signed outputs (n each, the
    /// previous one dropped as soon as the next exists).
    async fn process_shared(&self, env: &Envelope, raw: Bytes) -> Result<Bytes, ProcessError> {
        // Some mail software (Dovecot) drops a NUL in a header ("From\0:" is a
        // From field to it), so none of the checks below could be relied on.
        // (One in the header of a MIME part gets that part quarantined.)
        if nul_in_header(&raw) {
            tracing::info!(
                queue_id = env.queue_id,
                from = env.mail_from,
                rcpt = ?env.rcpt_to,
                "rejected: NUL in the message header"
            );
            return Err(ProcessError::Reject(SmtpError::new(
                550,
                "5.6.0 Malformed message",
            )));
        }
        let auth = self.authenticate(env, &raw).await;
        if auth.dmarc_rejects {
            tracing::info!(
                queue_id = env.queue_id,
                from = env.mail_from,
                rcpt = ?env.rcpt_to,
                "rejected by DMARC policy"
            );
            return Err(ProcessError::Reject(SmtpError::new(
                550,
                "5.7.1 Message rejected by DMARC policy (p=reject)",
            )));
        }

        // Strip forged gateway markers / Authentication-Results claiming our
        // authserv-id before anything else reads the headers.
        let id = self.opts.hostname.to_ascii_lowercase();
        let shared = raw.clone();
        let stripped = tokio::task::spawn_blocking(move || {
            strip_header_fields_opt(&shared, |name, value| {
                name.starts_with("x-secmail-")
                    || (name == "authentication-results" && claims_authserv_id(value, &id))
            })
        })
        .await
        .map_err(|_| ProcessError::TempFail)?;
        // Whether we changed the message (forged headers stripped or
        // attachments quarantined), i.e. may have broken its original DKIM.
        let mut modified = stripped.is_some();
        let cleaned = match stripped {
            Some(v) => Bytes::from(v),
            None => raw,
        };

        // Quarantine (None = the message is relayed unchanged). Original
        // DKIM signatures of a rewritten message are renamed on the same
        // MIME tree, before it is serialized.
        let mut marks = String::new();
        let body = match &self.service {
            Some(s) => {
                let rename = self.opts.strip_original_dkim;
                let q = s.quarantine_shared(env, cleaned.clone(), rename).await?;
                marks = q.headers;
                match q.message {
                    Some(m) => {
                        drop(cleaned);
                        modified = true;
                        Bytes::from(m)
                    }
                    None => cleaned,
                }
            }
            None => cleaned,
        };

        // Prepend trace headers as raw bytes (no re-parse of the message).
        let mut head = String::new();
        head.push_str(&fold_header("Received", &self.received(env)));
        if !auth.results.is_empty() {
            head.push_str(&fold_header(
                "Authentication-Results",
                &format!("{}; {}", self.opts.hostname, auth.results),
            ));
        }
        head.push_str(&marks);
        let mut out = Vec::with_capacity(head.len() + body.len());
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(&body);
        drop(body);

        // ARC-seal before DKIM signing so the seal covers our results. ARC is
        // advisory: a sealing error leaves the message unsealed. Both hash the
        // whole message (CPU-bound), so they run on the blocking pool.
        if let Some(sealer) = &self.arc {
            let ar = if auth.results.is_empty() {
                "none".to_string()
            } else {
                auth.results.clone()
            };
            let sealer = sealer.clone();
            let status = auth.arc;
            let queue_id = env.queue_id.clone();
            out = tokio::task::spawn_blocking(move || match sealer.seal_with(&out, &ar, &status) {
                Ok(sealed) => sealed,
                Err(err) => {
                    tracing::warn!(queue_id, %err, "arc seal failed");
                    out
                }
            })
            .await
            .map_err(|_| ProcessError::TempFail)?;
        }
        // Inbound mail is internet mail: our domain key must never vouch for
        // it on its own. Re-sign only a message we rewrote (its original
        // signature may no longer verify) whose original authentication was
        // trustworthy, i.e. our DMARC evaluation passed for every From
        // domain. Unmodified mail keeps its own signatures (ARC carries our
        // results); a spoofed From is never signed.
        let resign = modified && auth.dmarc_pass;
        if let (Some(signer), true) = (&self.opts.signer, resign) {
            let signer = signer.clone();
            out = tokio::task::spawn_blocking(move || signer.sign(&out))
                .await
                .map_err(|_| ProcessError::TempFail)?
                .map_err(|err| {
                    tracing::error!(queue_id = env.queue_id, %err, "dkim sign failed");
                    ProcessError::TempFail
                })?;
        }
        Ok(Bytes::from(out))
    }
}

/// A NUL in the header block of a message (up to the first empty line).
fn nul_in_header(raw: &[u8]) -> bool {
    let Some(nul) = raw.iter().position(|&b| b == 0) else {
        return false;
    };
    // The field spans cover the whole header block.
    FieldSpans::new(raw)
        .take_while(|span| span.0 <= nul)
        .any(|span| nul < span.1)
}

/// "Name: value\r\n", folded at whitespace only when a line nears the
/// RFC 5322 998-octet limit.
fn fold_header(name: &str, value: &str) -> String {
    let mut out = format!("{name}:");
    let mut col = out.len();
    for word in value.split(' ').filter(|w| !w.is_empty()) {
        // A single token can't be folded; cap it so the line stays under the
        // RFC 5322 998-octet limit (HELO names and domains are attacker input).
        let word = if word.len() > 255 {
            let mut i = 255;
            while !word.is_char_boundary(i) {
                i -= 1;
            }
            &word[..i]
        } else {
            word
        };
        if col + 1 + word.len() > 900 && col > name.len() + 1 {
            out.push_str("\r\n\t");
            col = 1;
        } else {
            out.push(' ');
            col += 1;
        }
        out.push_str(word);
        col += word.len();
    }
    out.push_str("\r\n");
    out
}

/// Increments inbound_auth{method,result} for each "method=result" entry.
fn record_auth_metrics(m: &Metrics, results: &str) {
    for part in results.split(';') {
        let tok = part.split_whitespace().next().unwrap_or("");
        if let Some((method, result)) = tok.split_once('=') {
            if matches!(method, "spf" | "dkim" | "dmarc") {
                m.inbound_auth.with_label_values(&[method, result]).inc();
            }
        }
    }
}

fn host_ip(remote: &str) -> Option<IpAddr> {
    let r = remote.trim();
    if let Ok(sa) = r.parse::<std::net::SocketAddr>() {
        return Some(sa.ip());
    }
    r.trim_matches(|c| c == '[' || c == ']').parse().ok()
}

/// The authserv-id of an Authentication-Results value, lowercased. RFC 8601:
/// `[CFWS] authserv-id [CFWS [version]] ";" ...`, where authserv-id is a token
/// or a quoted-string and comments may nest.
fn auth_results_id(v: &str) -> String {
    let b = v.as_bytes();
    let mut i = skip_cfws(b, 0);
    if i < b.len() && b[i] == b'"' {
        let mut out = Vec::new();
        i += 1;
        while i < b.len() && b[i] != b'"' {
            if b[i] == b'\\' && i + 1 < b.len() {
                i += 1;
            }
            out.push(b[i]);
            i += 1;
        }
        return String::from_utf8_lossy(&out).trim().to_ascii_lowercase();
    }
    let j = b[i..]
        .iter()
        .position(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b';'))
        .map_or(b.len(), |p| i + p);
    String::from_utf8_lossy(&b[i..j]).to_ascii_lowercase()
}

/// Skips folding white space and (nested) comments from `i`.
fn skip_cfws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'(' => {
                let mut depth = 0usize;
                while i < b.len() {
                    match b[i] {
                        b'\\' if i + 1 < b.len() => i += 1,
                        b'(' => depth += 1,
                        b')' => {
                            depth -= 1;
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
            }
            _ => return i,
        }
    }
    i
}

/// Whether an Authentication-Results value claims to come from `id`: its
/// parsed authserv-id is `id`, or (defensively, for downstream parsers that
/// read comments or quotes differently) `id` appears anywhere before the
/// first ';'.
fn claims_authserv_id(v: &str, id: &str) -> bool {
    auth_results_id(v) == id
        || v.split(';')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains(id)
}

/// The name a client gave itself, for the Received field: what has a meaning
/// there (comments, quotes, the ";" before the date, white space) becomes "?",
/// as in Postfix. An address literal stays as it is.
fn received_name(s: &str) -> String {
    let literal = crate::authres::literal_ip(s).is_some();
    s.chars()
        .map(|c| match c {
            '(' | ')' | '<' | '>' | '"' | '\\' | ';' | '@' => '?',
            ':' if !literal => '?',
            c if c.is_control() || c.is_whitespace() => '?',
            c => c,
        })
        .collect()
}

/// Removes the header fields for which `drop(lowercase_name, unfolded_value)`
/// is true. Only the header block is touched and every kept byte is the
/// input's own (no line-break normalization: downstream DKIM/ARC verifiers
/// see the message as sent); when nothing is dropped the input is returned
/// unchanged. Lines are split the way the MIME parser splits them (CRLF, bare
/// LF or bare CR), so a forged field cannot hide behind a bare CR. Unlike the
/// MIME tree this has no field limit, so a forged field cannot hide behind
/// thousands of others either.
#[cfg(test)]
fn strip_header_fields(raw: &[u8], drop: impl Fn(&str, &str) -> bool) -> Vec<u8> {
    strip_header_fields_opt(raw, drop).unwrap_or_else(|| raw.to_vec())
}

/// [`strip_header_fields`]: None when nothing is dropped (no copy). The
/// whole header block is walked with the allocation-free span scanner (the
/// buffers reading each field are reused), so memory stays bounded by the
/// largest field and time is linear even for a message that is all header.
fn strip_header_fields_opt(raw: &[u8], drop: impl Fn(&str, &str) -> bool) -> Option<Vec<u8>> {
    let mut reader = FieldReader::default();
    let mut out: Option<Vec<u8>> = None;
    let mut at = 0;
    for span in FieldSpans::new(raw) {
        let (name, value) = reader.read(raw, span);
        if name.is_empty() || !drop(name, value) {
            continue;
        }
        let o = out.get_or_insert_with(|| Vec::with_capacity(raw.len()));
        o.extend_from_slice(&raw[at..span.0]);
        at = span.1;
    }
    let mut o = out?;
    o.extend_from_slice(&raw[at..]);
    Some(o)
}

/// Most distinct From domains evaluated; more is treated as a DMARC failure.
const MAX_FROM_DOMAINS: usize = 5;

/// Longest From value (unfolded) parsed; longer is treated as a DMARC
/// failure. Bounds the address parsing done per field.
const MAX_FROM_VALUE: usize = 16 << 10;

/// The distinct From domains DMARC evaluates ([`from_field_domains`] over
/// [`scan_header_fields`]), or why the header block fails DMARC closed.
fn dmarc_from_domains(raw: &[u8]) -> Result<Vec<String>, &'static str> {
    let scan = scan_header_fields(raw);
    if scan.truncated {
        return Err("too many header fields");
    }
    from_field_domains(&scan.fields)
}

#[cfg(test)]
fn from_header_domains(raw: &[u8]) -> Vec<String> {
    dmarc_from_domains(raw).expect("From domains")
}

/// Distinct domains (lowercased, in order) of every address in every From
/// header (DMARC then evaluates all of them; the worst verdict wins). Each
/// raw value is parsed structurally *before* any RFC 2047 decoding, so
/// encoded words cannot inject quotes or brackets that hide an address, and
/// only real addr-spec domains count: an address-like string inside a
/// display name ("bob@yahoo.com via Contact Form" <noreply@site.net>) is
/// not the author. Only when a value does not parse into clean addr-specs
/// is what follows every "@" in its raw (and decoded) text taken instead
/// ([`lenient_domains`]), so malformed headers fail closed. An empty vector
/// when there is no address (system mail). Err when something that cannot be a
/// domain is in the place of one, and as soon as more than [`MAX_FROM_DOMAINS`] distinct domains
/// are seen or a value is longer than [`MAX_FROM_VALUE`], so the work is
/// linear in the header block whatever it holds.
fn from_field_domains(fields: &[HeaderField]) -> Result<Vec<String>, &'static str> {
    const TOO_MANY: &str = "too many From domains";
    const UNREADABLE: &str = "unreadable From address";
    let mut out: Vec<String> = Vec::new();
    // Adds a domain; false once there are too many.
    let mut push = |d: String| {
        if !d.is_empty() && !out.contains(&d) {
            out.push(d);
        }
        out.len() <= MAX_FROM_DOMAINS
    };
    for value in fields.iter().filter(|f| f.name == "from").map(|f| &f.value) {
        if value.len() > MAX_FROM_VALUE {
            return Err("From field too long");
        }
        if let Some(ds) = structured_from_domains(value) {
            for d in ds {
                if !push(d) {
                    return Err(TOO_MANY);
                }
            }
            continue;
        }
        let decoded = crate::mimeproc::decode_header(value);
        // Comments removed first (a fold or comment may stand around every
        // "." and "@"); then as it is, as an address may be in what only some
        // software takes for a comment.
        let texts = [
            (crate::paramread::strip_comments(value), true),
            (crate::paramread::strip_comments(&decoded), true),
            (value.as_str().into(), false),
            (decoded.as_str().into(), false),
        ];
        let (mut found, mut unreadable) = (Vec::<String>::new(), false);
        for (text, stripped) in &texts {
            for r in lenient_domains(text) {
                let d = match r {
                    Read::Domain(d) => d,
                    Read::Nothing => {
                        unreadable |= stripped;
                        continue;
                    }
                    Read::Invalid if *stripped => return Err(UNREADABLE),
                    Read::Invalid => continue,
                };
                // Not again the start of one read in full ("victim" of
                // "victim(x).com").
                let start = |o: &String| o.strip_prefix(&d).is_some_and(|r| r.starts_with('.'));
                if !found.iter().any(start) {
                    found.push(d.clone());
                    if !push(d) {
                        return Err(TOO_MANY);
                    }
                }
            }
        }
        if found.is_empty() && unreadable {
            return Err(UNREADABLE);
        }
    }
    Ok(out)
}

/// What follows an "@" ([`lenient_domains`]).
enum Read {
    Domain(String),
    /// No domain, but something else than the end of the address.
    Nothing,
    /// What cannot be a domain, though a client shows it as one.
    Invalid,
}

/// What follows each "@" in a From value that does not parse, read as
/// leniently as mail software does: white space around the dots, quotes,
/// backslashes, invisible characters and the brackets of a literal left out,
/// and the ideographic full stops read as dots. In a quoted string (mostly a
/// display name) nothing is held against the value. Linear.
fn lenient_domains(text: &str) -> Vec<Read> {
    let quotes: Vec<usize> = {
        let (mut out, mut esc) = (Vec::new(), false);
        for (i, b) in text.bytes().enumerate() {
            match b {
                _ if esc => esc = false,
                b'\\' => esc = true,
                b'"' => out.push(i),
                _ => {}
            }
        }
        out
    };
    let quoted = |at: usize| {
        let before = quotes.partition_point(|&q| q < at);
        before % 2 == 1 && before < quotes.len()
    };
    let mut out = Vec::new();
    for (at, _) in text.match_indices('@') {
        let mut d = String::new();
        let mut rest = text[at + 1..].chars().peekable();
        let mut end = None;
        while let Some(c) = rest.next() {
            match c {
                '.' | '\u{3002}' | '\u{ff0e}' | '\u{ff61}' => d.push('.'),
                _ if c.is_alphanumeric() || matches!(c, '-' | '_') => d.push(c),
                '"' | '\\' => {}
                '[' | ']' | ':' if d.is_empty() || text[at + 1..].trim_start().starts_with('[') => {
                    if c == ':' {
                        d.push(c);
                    }
                }
                _ if c.is_whitespace() => {
                    while rest.next_if(|c| c.is_whitespace()).is_some() {}
                    let dot = |c: &char| matches!(c, '.' | '\u{3002}' | '\u{ff0e}' | '\u{ff61}');
                    if !d.is_empty() && !d.ends_with('.') && !rest.peek().is_some_and(dot) {
                        break;
                    }
                }
                _ if crate::mimeproc::is_format_char(c) => {}
                _ => {
                    end = Some(c);
                    break;
                }
            }
            if d.len() > 255 {
                break;
            }
        }
        // As it stands, when more was read than that ("x@y.com\" Name").
        let plain: String = text[at + 1..]
            .trim_start()
            .chars()
            .take_while(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        let d = d.trim_matches('.').to_lowercase();
        let plain = plain.trim_matches('.').to_lowercase();
        if !d.is_empty() {
            if can_be_domain(&d) {
                out.push(Read::Domain(d.clone()));
            } else if !quoted(at) {
                out.push(Read::Invalid);
            }
        } else if !quoted(at) && end.is_some_and(|c| !matches!(c, ',' | ';' | '<' | '>' | '@')) {
            out.push(Read::Nothing);
        }
        if plain.contains('.') && plain != d && can_be_domain(&plain) {
            out.push(Read::Domain(plain));
        }
    }
    out
}

/// Whether `d` is a domain name, or an IP address (which some devices write as
/// one): anything else has no DMARC policy to look up.
fn can_be_domain(d: &str) -> bool {
    let number = |d: &str| d.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    crate::dns::to_ascii(d).is_some_and(|d| crate::dns::is_domain_name(&d) || number(&d))
        || d.strip_prefix("ipv6:")
            .unwrap_or(d)
            .parse::<IpAddr>()
            .is_ok()
}

/// The domains of a raw From value that parses into one or more clean
/// addr-specs (exactly one '@', no whitespace or control characters, a
/// plausible domain); None when it does not.
fn structured_from_domains(value: &str) -> Option<Vec<String>> {
    let list = mailparse::addrparse(value).ok()?;
    let mut addrs: Vec<&str> = Vec::new();
    for a in list.iter() {
        match a {
            mailparse::MailAddr::Single(s) => addrs.push(&s.addr),
            mailparse::MailAddr::Group(g) => addrs.extend(g.addrs.iter().map(|s| s.addr.as_str())),
        }
    }
    let mut out = Vec::new();
    for a in addrs {
        let (local, domain) = a.rsplit_once('@')?;
        if local.is_empty() || (local.contains('@') && !local.starts_with('"')) {
            return None;
        }
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let name = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_');
        let clean = crate::authres::literal_ip(&domain).is_some()
            || domain.chars().all(name) && can_be_domain(domain.trim_start_matches('.'));
        if !clean || a.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return None;
        }
        out.push(domain.trim_start_matches('.').to_string());
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {

    #[test]
    fn spoofed_authserv_id_behind_cfws_is_ours() {
        for (v, want) in [
            ("gw.corp.test; dkim=pass", "gw.corp.test"),
            ("(c) gw.corp.test; dkim=pass", "gw.corp.test"),
            ("\"gw.corp.test\"; dkim=pass", "gw.corp.test"),
            ("gw.corp.test(c); dkim=pass", "gw.corp.test"),
            ("(a (nested)) GW.corp.test 1 ; x", "gw.corp.test"),
            ("other.host; dkim=fail", "other.host"),
        ] {
            assert_eq!(super::auth_results_id(v), want, "{v:?}");
        }
        assert!(super::claims_authserv_id(
            "foo (gw.corp.test); dkim=pass",
            "gw.corp.test"
        ));
        assert!(!super::claims_authserv_id(
            "mx.other.example; dkim=pass header.d=gw.corp.test",
            "gw.corp.test"
        ));
    }
    use super::*;
    use crate::dns::Static;
    use std::time::Duration;

    const MSG: &[u8] = b"From: Alice <alice@example.com>\r\nTo: bob@corp.test\r\nSubject: hi\r\nAuthentication-Results: gw.corp.test; spf=pass (forged)\r\nAuthentication-Results: other.example; dkim=pass\r\nX-SecMail-Processed: forged\r\n\r\nhello\r\n";

    fn env() -> Envelope {
        Envelope {
            mail_from: "alice@example.com".into(),
            rcpt_to: vec!["bob@corp.test".into()],
            remote_addr: "192.0.2.10:52000".into(),
            helo: "mx.example.com".into(),
            tls: true,
            queue_id: "Q1".into(),
        }
    }

    fn auth(resolver: Static, enforce: bool) -> AuthOptions {
        let r: Arc<dyn Resolver> = Arc::new(resolver);
        AuthOptions {
            spf: Some(Arc::new(crate::spf::Checker::new(
                r.clone(),
                Duration::from_secs(2),
            ))),
            dkim: Some(r.clone()),
            arc: None,
            dmarc: Some(Arc::new(crate::dmarc::Evaluator::new(
                r,
                Duration::from_secs(2),
            ))),
            enforce_dmarc: enforce,
        }
    }

    #[tokio::test]
    async fn adds_headers_and_strips_forgeries() {
        let r = Static::default()
            .with_txt("example.com", &["v=spf1 ip4:192.0.2.0/24 -all"])
            .with_txt("_dmarc.example.com", &["v=DMARC1; p=reject"]);
        let m = Arc::new(Metrics::new());
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r, true),
                metrics: Some(m.clone()),
                ..Default::default()
            },
        );
        let out = String::from_utf8(p.process(&env(), MSG).await.unwrap()).unwrap();
        assert!(out.starts_with(
            "Received: from mx.example.com ([192.0.2.10]) by gw.corp.test (secmail) with ESMTPS id Q1; "
        ));
        assert!(out.contains(
            "Authentication-Results: gw.corp.test; spf=pass smtp.mailfrom=example.com; dkim=none; dmarc=pass header.from=example.com\r\n"
        ));
        assert!(!out.contains("(forged)"));
        assert!(!out.contains("X-SecMail-Processed: forged"));
        assert!(out.contains("Authentication-Results: other.example; dkim=pass"));
        assert!(out.ends_with("\r\n\r\nhello\r\n"));
        assert_eq!(
            m.inbound_auth.with_label_values(&["dmarc", "pass"]).get(),
            1
        );
    }

    #[tokio::test]
    async fn dmarc_reject_enforced() {
        let r = Static::default()
            .with_txt("example.com", &["v=spf1 -all"])
            .with_txt("_dmarc.example.com", &["v=DMARC1; p=reject"]);
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r.clone(), true),
                ..Default::default()
            },
        );
        match p.process(&env(), MSG).await {
            Err(ProcessError::Reject(e)) => assert_eq!(e.code, 550),
            other => panic!("expected reject, got {:?}", other.map(|_| ())),
        }
        // Not enforced → delivered with dmarc=fail recorded.
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r, false),
                ..Default::default()
            },
        );
        let out = String::from_utf8(p.process(&env(), MSG).await.unwrap()).unwrap();
        assert!(out.contains(
            "spf=fail smtp.mailfrom=example.com; dkim=none; dmarc=fail header.from=example.com"
        ));
    }

    /// pct=0 puts no failing message in the p=reject sample (it gets
    /// quarantine, which is not enforced); pct=100 and no pct reject.
    #[tokio::test]
    async fn dmarc_pct_sampling_enforced() {
        for (rec, rejected) in [
            ("v=DMARC1; p=reject; pct=0", false),
            ("v=DMARC1; p=reject; pct=100", true),
            ("v=DMARC1; p=reject", true),
        ] {
            let r = Static::default()
                .with_txt("example.com", &["v=spf1 -all"])
                .with_txt("_dmarc.example.com", &[rec]);
            let p = InboundProcessor::with_options(
                None,
                None,
                Options {
                    hostname: "gw.corp.test".into(),
                    auth: auth(r, true),
                    ..Default::default()
                },
            );
            for _ in 0..10 {
                match p.process(&env(), MSG).await {
                    Err(ProcessError::Reject(e)) => {
                        assert!(rejected, "{rec}");
                        assert_eq!(e.code, 550);
                    }
                    Ok(out) => {
                        assert!(!rejected, "{rec}");
                        assert!(String::from_utf8_lossy(&out).contains("dmarc=fail"));
                    }
                    Err(e) => panic!("{rec}: {e:?}"),
                }
            }
        }
    }

    /// A gateway signing key and its published DKIM TXT record.
    fn gw_key() -> (rsa::PrivateKey, String) {
        use base64::Engine;
        use rsa::pkcs8::EncodePublicKey;
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let txt = format!(
            "v=DKIM1; k=rsa; p={}",
            base64::engine::general_purpose::STANDARD
                .encode(key.to_public_key().to_public_key_der().unwrap().as_bytes())
        );
        (key, txt)
    }

    /// Internet view: example.com authenticates via SPF, corp.test (our
    /// domain) publishes -all and p=reject, plus the gateway key.
    fn signing_world(txt: &str) -> Static {
        Static::default()
            .with_txt("example.com", &["v=spf1 ip4:192.0.2.0/24 -all"])
            .with_txt("_dmarc.example.com", &["v=DMARC1; p=reject"])
            .with_txt("corp.test", &["v=spf1 ip4:198.51.100.0/24 -all"])
            .with_txt("_dmarc.corp.test", &["v=DMARC1; p=reject"])
            .with_txt("gw._domainkey.corp.test", &[txt])
    }

    fn signing_processor(
        r: Static,
        key: rsa::PrivateKey,
        arc: Option<Arc<Sealer>>,
    ) -> InboundProcessor {
        InboundProcessor::with_options(
            None,
            arc,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r, false),
                signer: Some(Arc::new(crate::dkim::Signer::new("corp.test", "gw", key))),
                ..Default::default()
            },
        )
    }

    fn has_dkim_signature(out: &[u8]) -> bool {
        let s = String::from_utf8_lossy(out);
        let head = &s[..s.find("\r\n\r\n").unwrap_or(s.len())];
        head.to_ascii_lowercase().contains("\ndkim-signature:")
            || head.to_ascii_lowercase().starts_with("dkim-signature:")
    }

    /// Rewritten (forged gateway headers stripped) and DMARC-authenticated:
    /// re-signed, and the signature verifies downstream.
    #[tokio::test]
    async fn gateway_dkim_signature_verifies_downstream() {
        let (key, txt) = gw_key();
        let r = signing_world(&txt);
        let p = signing_processor(r.clone(), key, None);
        let out = p.process(&env(), MSG).await.unwrap();
        assert!(String::from_utf8_lossy(&out).contains("dmarc=pass header.from=example.com"));
        assert!(has_dkim_signature(&out));
        let v = crate::dkim::verify(&out, &r).await;
        assert_eq!(v[0].value, "pass");
        assert_eq!(v[0].domain, "corp.test");
    }

    /// Rewritten by attachment quarantine and DMARC-authenticated: signed
    /// and verifies; the same sender without an attachment is not signed.
    #[tokio::test]
    async fn quarantined_authenticated_message_is_signed() {
        let dir = std::env::temp_dir().join(format!("secmail-proc-{}", uuid::Uuid::new_v4()));
        let svc = Arc::new(Service::new(
            Arc::new(crate::store::Memory::new()),
            Arc::new(
                crate::storage::Fs::new(dir.to_str().unwrap())
                    .await
                    .unwrap(),
            ),
            Arc::new(crate::queue::Memory::new()),
            Arc::new(Metrics::new()),
            "https://sec.test".into(),
            std::time::Duration::from_secs(3600),
            "gw".into(),
            &[],
        ));
        let (key, txt) = gw_key();
        let r = signing_world(&txt);
        let p = InboundProcessor::with_options(
            Some(svc),
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r.clone(), false),
                strip_original_dkim: true,
                signer: Some(Arc::new(crate::dkim::Signer::new("corp.test", "gw", key))),
                ..Default::default()
            },
        );
        let with_att = "From: Alice <alice@example.com>\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee file\r\n\
             --B\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"a.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--B--\r\n";
        let out = p.process(&env(), with_att.as_bytes()).await.unwrap();
        assert!(String::from_utf8_lossy(&out).contains("attachments=1"));
        assert!(has_dkim_signature(&out));
        let v = crate::dkim::verify(&out, &r).await;
        assert!(v
            .iter()
            .any(|x| x.value == "pass" && x.domain == "corp.test"));
        let plain = b"From: Alice <alice@example.com>\r\nSubject: s\r\n\r\nhello\r\n";
        assert!(!has_dkim_signature(
            &p.process(&env(), plain).await.unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unmodified_authenticated_message_is_not_signed() {
        let (key, txt) = gw_key();
        let p = signing_processor(signing_world(&txt), key, None);
        let msg =
            b"From: Alice <alice@example.com>\r\nTo: bob@corp.test\r\nSubject: hi\r\n\r\nhello\r\n";
        let out = p.process(&env(), msg).await.unwrap();
        assert!(String::from_utf8_lossy(&out).contains("dmarc=pass header.from=example.com"));
        assert!(!has_dkim_signature(&out));
    }

    /// Spoofed own-domain From from an internet host (SPF fail, no DKIM,
    /// DMARC fail, not enforced): never signed, rewritten or not, so a
    /// downstream DMARC check cannot pass on our signature.
    #[tokio::test]
    async fn spoofed_own_domain_from_is_not_signed() {
        let (key, txt) = gw_key();
        let r = signing_world(&txt);
        let p = signing_processor(r.clone(), key, None);
        let e = Envelope {
            mail_from: "ceo@corp.test".into(),
            rcpt_to: vec!["cfo@corp.test".into()],
            remote_addr: "203.0.113.66:40000".into(),
            helo: "attacker.example".into(),
            tls: false,
            queue_id: "Q1".into(),
        };
        for msg in [
            &b"From: CEO <ceo@corp.test>\r\nTo: cfo@corp.test\r\nSubject: urgent wire\r\n\r\nPlease wire 50k today.\r\n"[..],
            // Rewritten too (forged marker stripped): still not signed.
            b"From: CEO <ceo@corp.test>\r\nX-SecMail-Processed: x\r\nSubject: urgent\r\n\r\nwire\r\n",
            // An unrelated From that fails DMARC is not vouched for either.
            b"From: a@example.com\r\nX-SecMail-Processed: x\r\n\r\nhi\r\n",
        ] {
            let out = p.process(&e, msg).await.unwrap();
            assert!(String::from_utf8_lossy(&out).contains("dmarc=fail"));
            assert!(!has_dkim_signature(&out), "{}", String::from_utf8_lossy(msg));
            assert!(crate::dkim::verify(&out, &r)
                .await
                .iter()
                .all(|v| v.value != "pass"));
        }
        // Without a DMARC evaluation nothing is trustworthy: not signed.
        let (key, _) = gw_key();
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                signer: Some(Arc::new(crate::dkim::Signer::new("corp.test", "gw", key))),
                ..Default::default()
            },
        );
        assert!(!has_dkim_signature(&p.process(&env(), MSG).await.unwrap()));
    }

    #[test]
    fn from_domains() {
        assert_eq!(
            from_header_domains(b"From: A <a@Example.COM>\r\n\r\n"),
            vec!["example.com"]
        );
        assert_eq!(
            from_header_domains(b"From: a@x.com, b@y.com\r\n\r\n"),
            vec!["x.com", "y.com"]
        );
        assert_eq!(
            from_header_domains(b"From: a@x.com, b@x.com\r\n\r\n"),
            vec!["x.com"]
        );
        assert_eq!(
            from_header_domains(b"From: a@x.com\r\nFrom: b@victim.com\r\n\r\n"),
            vec!["x.com", "victim.com"]
        );
        assert!(from_header_domains(b"Subject: none\r\n\r\n").is_empty());
        assert_eq!(auth_results_id("GW.corp.test 1; spf=pass"), "gw.corp.test");
    }

    #[tokio::test]
    async fn multi_domain_from_cannot_dodge_dmarc_reject() {
        let r = Static::default()
            .with_txt("attacker.net", &["v=spf1 ip4:192.0.2.0/24 -all"])
            .with_txt("_dmarc.attacker.net", &["v=DMARC1; p=none"])
            .with_txt("_dmarc.victim.com", &["v=DMARC1; p=reject"]);
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r, true),
                ..Default::default()
            },
        );
        let mut e = env();
        e.mail_from = "x@attacker.net".into();
        let msg = b"From: x@attacker.net, ceo@victim.com\r\nSubject: pay\r\n\r\nhi\r\n";
        match p.process(&e, msg).await {
            Err(ProcessError::Reject(e)) => assert_eq!(e.code, 550),
            other => panic!("expected reject, got {:?}", other.map(|_| ())),
        }
        // Too many From domains is refused under enforcement.
        let many = b"From: a@a.com, b@b.com, c@c.com, d@d.com, e@e.com, f@f.com\r\n\r\nhi\r\n";
        assert!(matches!(
            p.process(&e, many).await,
            Err(ProcessError::Reject(_))
        ));
    }

    /// `n` junk header fields.
    fn junk(n: usize) -> Vec<u8> {
        let mut m = Vec::new();
        for i in 0..n {
            m.extend_from_slice(format!("X-Junk-{i}: a\r\n").as_bytes());
        }
        m
    }

    /// A From hidden after more fields than the MIME tree parses is never
    /// trusted: such a header block fails DMARC closed: rejected under
    /// enforcement (even though the sender's own SPF passes) and recorded
    /// as permerror otherwise.
    #[tokio::test]
    async fn from_hidden_beyond_field_limit_fails_dmarc() {
        let mut msg = junk(crate::mimetree::MAX_FIELDS + 5);
        msg.extend_from_slice(b"From: CEO <ceo@corp.test>\r\nSubject: wire\r\n\r\nhi\r\n");
        assert_eq!(dmarc_from_domains(&msg), Err("too many header fields"));
        assert!(crate::mimetree::parse(&msg).header("from").is_none());
        let (_, txt) = gw_key();
        let r = signing_world(&txt);
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r.clone(), true),
                ..Default::default()
            },
        );
        match p.process(&env(), &msg).await {
            Err(ProcessError::Reject(e)) => assert_eq!(e.code, 550),
            other => panic!("expected reject, got {:?}", other.map(|_| ())),
        }
        // A too-large header block is refused even with an SPF-aligned From.
        let mut msg = junk(crate::mimetree::MAX_FIELDS + 5);
        msg.extend_from_slice(b"From: alice@example.com\r\n\r\nhi\r\n");
        assert!(matches!(
            p.process(&env(), &msg).await,
            Err(ProcessError::Reject(_))
        ));
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r, false),
                ..Default::default()
            },
        );
        let out = p.process(&env(), &msg).await.unwrap();
        assert!(String::from_utf8_lossy(&out).contains("dmarc=permerror (too many header fields)"));
        // Exactly at the limit is still evaluated normally.
        let mut msg = junk(crate::mimetree::MAX_FIELDS - 1);
        msg.extend_from_slice(b"From: alice@example.com\r\n\r\nhi\r\n");
        let out = p.process(&env(), &msg).await.unwrap();
        assert!(String::from_utf8_lossy(&out).contains("dmarc=pass header.from=example.com"));
    }

    /// SPF-passing From first, our own domain in a second From hidden after
    /// the MIME tree's field limit (or behind a colon on a continuation
    /// line), plus a forged marker so the message counts as rewritten: the
    /// gateway must never sign it with d=corp.test.
    #[tokio::test]
    async fn hidden_second_from_is_never_signed() {
        let (key, txt) = gw_key();
        let r = signing_world(&txt);
        let p = signing_processor(r.clone(), key, None);
        let mut hidden =
            b"From: Alice <alice@example.com>\r\nX-SecMail-Processed: forged\r\n".to_vec();
        hidden.extend_from_slice(&junk(crate::mimetree::MAX_FIELDS));
        hidden.extend_from_slice(b"From: CEO <ceo@corp.test>\r\nSubject: wire\r\n\r\nhi\r\n");
        assert_eq!(dmarc_from_domains(&hidden), Err("too many header fields"));
        let mut few =
            b"From: Alice <alice@example.com>\r\nX-SecMail-Processed: forged\r\n".to_vec();
        few.extend_from_slice(&junk(10));
        few.extend_from_slice(b"From\r\n : CEO <ceo@corp.test>\r\nSubject: wire\r\n\r\nhi\r\n");
        assert_eq!(from_header_domains(&few), vec!["example.com", "corp.test"]);
        for (msg, want) in [
            (&hidden, "dmarc=permerror (too many header fields)"),
            (&few, "dmarc=fail header.from=corp.test"),
        ] {
            let out = p.process(&env(), msg).await.unwrap();
            let s = String::from_utf8_lossy(&out);
            assert!(s.contains(want), "{s}");
            assert!(!s.contains("X-SecMail-Processed: forged"));
            assert!(!has_dkim_signature(&out));
            assert!(crate::dkim::verify(&out, &r)
                .await
                .iter()
                .all(|v| v.value != "pass"));
        }
    }

    #[tokio::test]
    async fn arc_sealed_and_signed_output_verifies() {
        let (key, txt) = gw_key();
        let arc_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let sealer = Sealer::new("corp.test", "arc", "gw.corp.test", arc_key).unwrap();
        let r = signing_world(&txt);
        let p = signing_processor(r.clone(), key, Some(Arc::new(sealer)));
        let out = p.process(&env(), MSG).await.unwrap();
        assert!(String::from_utf8_lossy(&out).contains("ARC-Seal: i=1;"));
        assert_eq!(crate::dkim::verify(&out, &r).await[0].value, "pass");
    }
}

/// Round-2 review regressions: From parsing, ARC chains, forged headers.
#[cfg(test)]
mod r2_tests {
    use super::*;
    use crate::dns::Static;
    use std::time::Duration;

    #[test]
    fn encoded_words_cannot_hide_from_domains() {
        for (m, want) in [
            (&b"From: =?utf-8?q?=22x?= <ceo@victim.com>, =?utf-8?q?y=22?= <a@attacker.net>\r\n\r\n"[..], &["victim.com", "attacker.net"][..]),
            (b"From: =?utf-8?q?=28?= <ceo@victim.com> =?utf-8?q?=29?= <a@attacker.net>\r\n\r\n", &["victim.com", "attacker.net"]),
            (b"From: ceo@victim.com (\r\n\r\n", &["victim.com"]),
            (b"From: a@attacker.net\r\nFrom : ceo@victim.com\r\n\r\n", &["attacker.net", "victim.com"]),
            (b"from:a@attacker.net\r\nFrom\t: ceo@victim.com\r\n\r\n", &["attacker.net", "victim.com"]),
            (b"From: \"x@victim.com\" <a@attacker.net>\r\n\r\nbody From: z@other.org\r\n", &["attacker.net"]),
        ] {
            let got = from_header_domains(m);
            for w in want {
                assert!(got.iter().any(|d| d == w), "{:?}: {got:?}", String::from_utf8_lossy(m));
            }
            assert!(!got.iter().any(|d| d == "other.org"), "body is not a header");
        }
    }

    fn auth(resolver: Static, enforce: bool) -> AuthOptions {
        let r: Arc<dyn Resolver> = Arc::new(resolver);
        AuthOptions {
            spf: Some(Arc::new(crate::spf::Checker::new(
                r.clone(),
                Duration::from_secs(2),
            ))),
            dkim: Some(r.clone()),
            arc: None,
            dmarc: Some(Arc::new(crate::dmarc::Evaluator::new(
                r,
                Duration::from_secs(2),
            ))),
            enforce_dmarc: enforce,
        }
    }

    fn env() -> Envelope {
        Envelope {
            mail_from: "x@attacker.net".into(),
            rcpt_to: vec!["bob@corp.test".into()],
            remote_addr: "192.0.2.10:52000".into(),
            helo: "mx.attacker.net".into(),
            tls: true,
            queue_id: "Q1".into(),
        }
    }

    #[tokio::test]
    async fn encoded_word_from_cannot_dodge_dmarc_reject() {
        let r = Static::default()
            .with_txt("attacker.net", &["v=spf1 ip4:192.0.2.0/24 -all"])
            .with_txt("_dmarc.attacker.net", &["v=DMARC1; p=none"])
            .with_txt("_dmarc.victim.com", &["v=DMARC1; p=reject"]);
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r, true),
                ..Default::default()
            },
        );
        let msg = b"From: =?utf-8?q?=22x?= <ceo@victim.com>, =?utf-8?q?y=22?= <a@attacker.net>\r\nSubject: pay\r\n\r\nhi\r\n";
        assert!(matches!(
            p.process(&env(), msg).await,
            Err(ProcessError::Reject(_))
        ));
    }

    #[test]
    fn forged_headers_are_stripped_beyond_any_field_limit() {
        let mut m = Vec::new();
        for _ in 0..1500 {
            m.extend_from_slice(b"X-Junk: a\r\n");
        }
        m.extend_from_slice(b"Authentication-Results: gw.corp.test;\r\n dkim=pass\r\nX-SecMail-Processed: x\r\nFrom: a@b\r\n\r\nAuthentication-Results: gw.corp.test; body\r\n");
        let out = strip_header_fields(&m, |n, v| {
            n.starts_with("x-secmail-")
                || (n == "authentication-results" && auth_results_id(v) == "gw.corp.test")
        });
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("dkim=pass") && !s.contains("X-SecMail-Processed"));
        assert!(s.ends_with("From: a@b\r\n\r\nAuthentication-Results: gw.corp.test; body\r\n"));
        assert_eq!(s.matches("X-Junk").count(), 1500);
        // Untouched messages are byte-identical.
        let plain = b"Subject: a\r\n folded\r\nbogus\r\n\r\nbody\r\n";
        assert_eq!(strip_header_fields(plain, |_, _| false), plain);
    }

    pub(super) fn arc_setup() -> (Arc<Sealer>, Static) {
        use base64::Engine;
        use rsa::pkcs8::EncodePublicKey;
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let txt = format!(
            "v=DKIM1; k=rsa; p={}",
            base64::engine::general_purpose::STANDARD
                .encode(key.to_public_key().to_public_key_der().unwrap().as_bytes())
        );
        let sealer = Sealer::new("corp.test", "arc", "gw.corp.test", key).unwrap();
        let r = Static::default().with_txt("arc._domainkey.corp.test", &[&txt]);
        (Arc::new(sealer), r)
    }

    #[tokio::test]
    async fn arc_chain_is_validated_and_extended() {
        let (sealer, r) = arc_setup();
        let rr: Arc<dyn Resolver> = Arc::new(r.clone());
        let p = InboundProcessor::with_options(
            None,
            Some(sealer.clone()),
            Options {
                hostname: "gw.corp.test".into(),
                auth: AuthOptions {
                    dkim: Some(rr),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        // A forged ARC-Seal no longer suppresses sealing: cv=fail, i=2.
        let forged = b"ARC-Seal: i=1; a=rsa-sha256; cv=none; d=x.example; s=s; b=AAAA\r\nFrom: a@x.example\r\n\r\nhi\r\n";
        let out = String::from_utf8(p.process(&env(), forged).await.unwrap()).unwrap();
        assert!(
            out.starts_with("ARC-Seal: i=2; a=rsa-sha256; cv=fail;"),
            "{out}"
        );
        assert!(out.contains("arc=fail"));
        // A genuine upstream chain (sealed by a trusted hop) passes.
        let upstream = sealer
            .seal(b"From: a@x.example\r\nSubject: s\r\n\r\nhi\r\n", "spf=pass")
            .unwrap();
        let out = String::from_utf8(p.process(&env(), &upstream).await.unwrap()).unwrap();
        assert!(
            out.starts_with("ARC-Seal: i=2; a=rsa-sha256; cv=pass;"),
            "{out}"
        );
        assert!(out.contains("arc=pass"));
        let v = crate::arc::validate::validate(out.as_bytes(), &r).await;
        assert_eq!(v.cv, crate::arc::Cv::Pass);
        assert_eq!(v.instances, 2);
        // No chain: i=1, cv=none, and no arc= result.
        let out = String::from_utf8(
            p.process(&env(), b"From: a@x.example\r\n\r\nhi\r\n")
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(out.starts_with("ARC-Seal: i=1; a=rsa-sha256; cv=none;"));
        assert!(out.contains("; arc=none\r\n"));
    }
}

/// Round-3 review regressions: display-name addresses, byte exactness.
#[cfg(test)]
mod r3_tests {
    use super::*;

    #[test]
    fn forged_header_with_colon_on_continuation_is_stripped() {
        let raw = b"Authentication-Results\r\n : gw.corp.test; dmarc=pass\r\nX-SecMail-Processed\r\n : x\r\nSubject: hi\r\n\r\nbody\r\n";
        let out = strip_header_fields(raw, |name, value| {
            name.starts_with("x-secmail-")
                || (name == "authentication-results" && auth_results_id(value) == "gw.corp.test")
        });
        assert_eq!(out, b"Subject: hi\r\n\r\nbody\r\n");
    }
    use crate::dns::Static;
    use std::time::Duration;

    #[test]
    fn only_addr_spec_domains_count() {
        for (m, want) in [
            // Address-like text in a display name is not the author.
            (&b"From: \"bob@yahoo.com via Contact Form\" <noreply@site.net>\r\n\r\n"[..], &["site.net"][..]),
            (b"From: \"Bob (bob@yahoo.com) via Form\" <noreply@site.net>\r\n\r\n", &["site.net"]),
            (b"From: \"x@victim.com\" <a@attacker.net>\r\n\r\n", &["attacker.net"]),
            (b"From: a@(c)victim.com\r\n\r\n", &["victim.com"]),
            (b"From: a@VICTIM.com.\r\n\r\n", &["victim.com"]),
            // Round 2: encoded words cannot inject quotes hiding an address.
            (b"From: =?utf-8?q?=22x?= <ceo@victim.com>, =?utf-8?q?y=22?= <a@attacker.net>\r\n\r\n", &["victim.com", "attacker.net"]),
            // Unparseable or unclean values fall back to every raw "@domain".
            (b"From: =?utf-8?q?=28?= <ceo@victim.com> =?utf-8?q?=29?= <a@attacker.net>\r\n\r\n", &["victim.com", "attacker.net"]),
            (b"From: a@attacker.net ceo@victim.com\r\n\r\n", &["attacker.net", "victim.com"]),
            (b"From: a@victim .com\r\n\r\n", &["victim.com"]),
            (b"From: a@ victim.com\r\n\r\n", &["victim.com"]),
            (b"From: =?utf-8?q?a=40victim.com?=\r\n\r\n", &["victim.com"]),
        ] {
            let got = from_header_domains(m);
            assert_eq!(got, want, "{:?}", String::from_utf8_lossy(m));
        }
    }

    /// Every spelling of an address at a domain with p=reject is refused, and
    /// mail that is only odd is not.
    #[tokio::test]
    async fn no_spelling_of_from_dodges_dmarc_reject() {
        let r = Static::default()
            .with_txt("good.com", &["v=spf1 ip4:192.0.2.0/24 -all"])
            .with_txt("_dmarc.good.com", &["v=DMARC1; p=reject"])
            .with_txt("_dmarc.victim.com", &["v=DMARC1; p=reject"])
            .with_txt("_dmarc.xn--vf4b131b.kr", &["v=DMARC1; p=reject"]);
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r),
                ..Default::default()
            },
        );
        let env = Envelope {
            mail_from: "a@good.com".into(),
            remote_addr: "192.0.2.1:5".into(),
            helo: "h.good.com".into(),
            ..Default::default()
        };
        let msg = |from: &[u8]| [b"From: ", from, b"\r\nSubject: s\r\n\r\nhi\r\n"].concat();
        for from in [
            "CEO <ceo@victim.com>",
            "CEO <ceo@victim .com>",
            "CEO <ceo@victim. com>",
            "CEO <ceo@victim . com>",
            "CEO <ceo@victim\r\n .com>",
            "CEO <ceo@victim(x).com>",
            "CEO <ceo@victim.(x)com>",
            "CEO <ceo@victim.(x(y)\\))com>",
            "CEO <ceo@(x) victim.com>",
            "CEO <ceo (x) @ victim.com>",
            "ceo@victim .com, a@good.com",
            "a@good.com, ceo@victim .com",
            "\"CEO <ceo@victim .com>",
            "=?utf-8?q?ceo=40victim_.com?=",
            "CEO <ceo@\"victim\".com>",
            "CEO <ceo@\"victim.com\">",
            "CEO <ceo@\\victim.com>",
            "CEO <ceo@vic\\tim.com>",
            "CEO <ceo@[victim.com]>",
            "CEO <ceo@.victim.com>",
            "CEO <ceo@victim\u{3002}com>",
            "CEO <ceo@victim\u{ff0e}com>",
            "CEO <ceo@victim\u{ff61}com>",
            "CEO <ceo@\u{ff56}ictim\u{3002}com>",
            "CEO <ceo@victim\u{200b}.com>",
            "CEO <ceo@vic\u{ad}tim.com>",
            "CEO <ceo@회사\u{3002}kr>",
            // No domain at all, though a client shows one.
            "CEO <ceo@victim..com>",
            "CEO <ceo@-victim.com>",
            "CEO <ceo@victim.com->",
            "CEO <ceo@!victim.com>",
            "ceo@victim..com, a@good.com",
        ] {
            let got = p.process(&env, &msg(from.as_bytes())).await;
            let refused = matches!(&got, Err(ProcessError::Reject(e)) if e.code == 550);
            assert!(refused, "{from:?}");
        }
        let raw_name = [&b"\"\xb1\xe8\xc3\xb6\xbc\xf6\" <a@good.com>"[..]].concat();
        let raw_bare = [&b"\xb1\xe8\xc3\xb6\xbc\xf6 <a@good.com>"[..]].concat();
        let mut fine: Vec<Vec<u8>> = vec![raw_name, raw_bare];
        fine.extend(
            [
                "",
                "<>",
                "MAILER-DAEMON",
                "root (Cron Daemon)",
                "Mail Delivery System <>",
                "undisclosed",
                "noreply@",
                "<noreply@>",
                "root@localhost",
                "scanner@192.168.0.5",
                "scanner@[192.168.0.5]",
                "scanner@[IPv6:fe80::1]",
                "fax@1234",
                "a@my_host.internal",
                "a@good.com",
                "a@GOOD.com.",
                "<a@good.com>",
                "a@good .com",
                "a@good.com (Kim)",
                "Kim, Inc. <a@good.com>",
                "Kim, Inc. @ Seoul <a@good.com>",
                "\"Kim @ -home-, Inc\" x <a@good.com",
                "Kim@Work <a@good.com>",
                "\"ceo@victim.com via Form\" <a@good.com>",
                "\"ceo@victim .com via Form\" <a@good.com>",
                "=?utf-8?b?6rmA7LKg7IiY?= <a@good.com>",
                "=?ks_c_5601-1987?B?sejDtrz2?=\r\n <a@good.com>",
                "김철수 <a@good.com>",
                "Team: a@good.com, b@good.com;",
                "undisclosed-recipients:;",
                "a@good.com, b@other.example",
                "a@회사.example",
            ]
            .map(|f| f.as_bytes().to_vec()),
        );
        for from in fine {
            let got = p.process(&env, &msg(&from)).await;
            assert!(got.is_ok(), "{:?}", String::from_utf8_lossy(&from));
        }
        assert!(p
            .process(&env, b"Subject: none\r\n\r\nhi\r\n")
            .await
            .is_ok());
    }

    /// Nothing a sender puts in a domain hides or adds a result.
    #[tokio::test]
    async fn sender_text_cannot_hide_results() {
        let r = Static::default().with_txt("_dmarc.victim.com", &["v=DMARC1; p=none"]);
        let (sealer, _) = super::r2_tests::arc_setup();
        let p = InboundProcessor::with_options(
            None,
            Some(sealer),
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r),
                ..Default::default()
            },
        );
        for bad in [
            "x(",
            "x\"",
            "x\\",
            "dmarc=pass",
            "é(",
            "[(]",
            "x)dmarc=pass",
        ] {
            for (d, from, helo) in [
                (bad, "a@evil.com".to_string(), "h"),
                ("evil.com", format!("a@{bad}"), "h"),
                ("evil.com", String::new(), bad),
            ] {
                let env = Envelope {
                    mail_from: from,
                    remote_addr: "192.0.2.1:5".into(),
                    helo: helo.into(),
                    ..Default::default()
                };
                let msg = format!("DKIM-Signature: v=1; a=rsa-sha256; d={d}; s=s; h=from; bh=AA==; b=AA==\r\nFrom: ceo@victim.com\r\n\r\nhi\r\n");
                let out = p.process(&env, msg.as_bytes()).await.unwrap();
                let out = String::from_utf8_lossy(&out)
                    .replace("\r\n\t", " ")
                    .replace("\r\n ", " ");
                let ours = &out[..out.find("DKIM-Signature").unwrap()];
                for name in ["\r\nAuthentication-Results:", "ARC-Authentication-Results:"] {
                    let v = &ours[ours.find(name).unwrap() + name.len()..];
                    let v = v[..v.find("\r\n").unwrap()].to_string();
                    assert!(v.contains("; dmarc=fail header.from=victim.com"), "{v}");
                    assert!(
                        !v.contains(['(', ')', '"', '\\']) && !v.contains("pass"),
                        "{v}"
                    );
                }
                let received = &ours[ours.find("Received:").unwrap()..];
                let received = &received[..received.find(" by gw").unwrap()];
                assert_eq!(received.matches('(').count(), 1, "{received}");
            }
        }
    }

    fn auth(resolver: Static) -> AuthOptions {
        let r: Arc<dyn Resolver> = Arc::new(resolver);
        AuthOptions {
            spf: Some(Arc::new(crate::spf::Checker::new(
                r.clone(),
                Duration::from_secs(2),
            ))),
            dkim: Some(r.clone()),
            arc: None,
            dmarc: Some(Arc::new(crate::dmarc::Evaluator::new(
                r,
                Duration::from_secs(2),
            ))),
            enforce_dmarc: true,
        }
    }

    #[tokio::test]
    async fn display_name_address_is_not_rejected() {
        let r = Static::default()
            .with_txt("site.net", &["v=spf1 ip4:192.0.2.0/24 -all"])
            .with_txt("_dmarc.site.net", &["v=DMARC1; p=none"])
            .with_txt("_dmarc.yahoo.com", &["v=DMARC1; p=reject"])
            .with_txt("_dmarc.victim.com", &["v=DMARC1; p=reject"]);
        let p = InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: auth(r),
                ..Default::default()
            },
        );
        let env = Envelope {
            mail_from: "bounce@site.net".into(),
            rcpt_to: vec!["bob@corp.test".into()],
            remote_addr: "192.0.2.10:5".into(),
            helo: "mx.site.net".into(),
            tls: true,
            queue_id: "Q1".into(),
        };
        let msg = b"From: \"bob@yahoo.com via Contact Form\" <noreply@site.net>\r\nSubject: inquiry\r\n\r\nhi\r\n";
        let out = p.process(&env, msg).await.expect("delivered");
        assert!(out.ends_with(msg));
        // The encoded-word quote injection (round 2) is still rejected.
        let msg = b"From: =?utf-8?q?=22x?= <ceo@victim.com>, =?utf-8?q?y=22?= <a@site.net>\r\nSubject: pay\r\n\r\nhi\r\n";
        assert!(matches!(
            p.process(&env, msg).await,
            Err(ProcessError::Reject(_))
        ));
    }

    #[tokio::test]
    async fn rewritten_message_renames_original_dkim_on_the_same_tree() {
        let dir = std::env::temp_dir().join(format!("secmail-proc-{}", uuid::Uuid::new_v4()));
        let svc = Arc::new(Service::new(
            Arc::new(crate::store::Memory::new()),
            Arc::new(
                crate::storage::Fs::new(dir.to_str().unwrap())
                    .await
                    .unwrap(),
            ),
            Arc::new(crate::queue::Memory::new()),
            Arc::new(Metrics::new()),
            "https://sec.test".into(),
            std::time::Duration::from_secs(3600),
            "gw".into(),
            &[],
        ));
        let env = Envelope {
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@corp.test".into()],
            remote_addr: "192.0.2.1:1".into(),
            helo: "h".into(),
            tls: false,
            queue_id: "Q1".into(),
        };
        let dkim = "DKIM-Signature: v=1; a=rsa-sha256; d=x; s=s; h=from; bh=AAAA; b=AAAA\r\n";
        let with_att = format!(
            "{dkim}From: a@x\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee file\r\n\
             --B\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"a.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--B--\r\n"
        );
        let plain = format!("{dkim}From: a@x\r\nSubject: s\r\n\r\nhello\r\n");
        for strip in [true, false] {
            let p = InboundProcessor::with_options(
                Some(svc.clone()),
                None,
                Options {
                    hostname: "gw.corp.test".into(),
                    strip_original_dkim: strip,
                    ..Default::default()
                },
            );
            let out =
                String::from_utf8(p.process(&env, with_att.as_bytes()).await.unwrap()).unwrap();
            assert!(
                out.contains("X-SecMail-Processed: gw; attachments=1"),
                "{out}"
            );
            assert_eq!(
                out.contains("X-SecMail-Original-DKIM-Signature: v=1"),
                strip,
                "{out}"
            );
            assert_eq!(out.contains("\r\nDKIM-Signature:"), !strip, "{out}");
            // Unchanged messages keep their signature and bytes either way.
            let out = p.process(&env, plain.as_bytes()).await.unwrap();
            assert!(out.ends_with(plain.as_bytes()));
        }
    }

    #[tokio::test]
    async fn untouched_messages_are_relayed_byte_exact() {
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let sealer = Arc::new(Sealer::new("corp.test", "arc", "gw.corp.test", key).unwrap());
        let env = Envelope {
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@corp.test".into()],
            remote_addr: "192.0.2.1:1".into(),
            helo: "h".into(),
            tls: true,
            queue_id: "Q1".into(),
        };
        for sealer in [None, Some(sealer)] {
            let sealed = sealer.is_some();
            let p = InboundProcessor::with_options(
                None,
                sealer,
                Options {
                    hostname: "gw.corp.test".into(),
                    ..Default::default()
                },
            );
            for raw in [
                &b"From: a@x\r\nSubject: hi\r\n\r\nhello\r\n"[..],
                b"DKIM-Signature: v=1; a=rsa-sha256; d=x; s=s;\r\n h=from:subject; bh=AAAA; b=AAAA\r\nFrom: a@x\r\nSubject: hi\r\n\r\nhello\r\n",
                b"From: a@x\r\nSubject: hi\r\n\r\nline one\rcontinued\r\nbinary \r\x00\r\n",
                b"From: a@x\r\nSubject: hi\r\n\r\nno final crlf",
                b"From: a@x\r\nSubject: hi\r\n",
            ] {
                let out = p.process(&env, raw).await.unwrap();
                // A seal is computed over the bytes as the wire carries them
                // (bare CR/LF normalized to CRLF), so sealed output is
                // normalized; unsealed output stays byte-exact.
                let want = if sealed {
                    crate::dkim::crlf(raw).into_owned()
                } else {
                    raw.to_vec()
                };
                assert!(out.ends_with(&want), "{:?}", String::from_utf8_lossy(&out));
            }
        }
    }

    /// With the attachment service in the path, multipart mail it leaves
    /// alone (nothing extracted, defanged or stripped) is relayed byte for
    /// byte, so DKIM and S/MIME/PGP signatures over it still verify.
    #[tokio::test]
    async fn unmodified_multipart_mail_is_relayed_byte_exact_through_the_service() {
        use base64::Engine;
        use rsa::pkcs8::EncodePublicKey;
        let dir = std::env::temp_dir().join(format!("secmail-proc-{}", uuid::Uuid::new_v4()));
        let svc = Arc::new(Service::new(
            Arc::new(crate::store::Memory::new()),
            Arc::new(
                crate::storage::Fs::new(dir.to_str().unwrap())
                    .await
                    .unwrap(),
            ),
            Arc::new(crate::queue::Memory::new()),
            Arc::new(Metrics::new()),
            "https://sec.test".into(),
            std::time::Duration::from_secs(3600),
            "gw".into(),
            &[],
        ));
        let env = Envelope {
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@corp.test".into()],
            remote_addr: "192.0.2.1:1".into(),
            helo: "h".into(),
            tls: false,
            queue_id: "Q1".into(),
        };
        let p = InboundProcessor::with_options(
            Some(svc),
            None,
            Options {
                hostname: "gw.corp.test".into(),
                ..Default::default()
            },
        );
        let head = "From: a@example.com\r\nTo: b@corp.test\r\nSubject: s\r\nMIME-Version: 1.0\r\n";
        let shapes: Vec<String> = vec![
            // Outlook / PHPMailer preamble.
            format!(
                "{head}Content-Type: multipart/alternative; boundary=\"b\"\r\n\r\n\
                 This is a multi-part message in MIME format.\r\n\r\n\
                 --b\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
                 --b\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n--b--\r\n"
            ),
            // Empty preamble: the body starts with CRLF then the delimiter.
            format!(
                "{head}Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
                 \r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\n"
            ),
            // Gmail: a nested close directly followed by the parent delimiter.
            format!(
                "{head}Content-Type: multipart/related; boundary=\"R\"\r\n\r\n\
                 --R\r\nContent-Type: multipart/alternative; boundary=\"A\"\r\n\r\n\
                 --A\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
                 --A\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n\
                 --A--\r\n--R\r\nContent-Type: text/css\r\nContent-ID: <c@x>\r\n\r\n\
                 p {{ color: red }}\r\n\
                 --R--\r\n"
            ),
            // Epilogue after the close delimiter, padding on delimiter lines.
            format!(
                "{head}Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
                 --b  \r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\t\r\n\
                 epilogue text\r\n\r\n"
            ),
            // LF-only line breaks.
            format!(
                "{head}Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
                 --b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\n"
            )
            .replace("\r\n", "\n"),
            // Missing final CRLF.
            format!(
                "{head}Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
                 --b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--"
            ),
        ];
        for raw in &shapes {
            let out = p.process(&env, raw.as_bytes()).await.unwrap();
            assert!(
                out.ends_with(raw.as_bytes()),
                "{raw:?}\n=> {:?}",
                String::from_utf8_lossy(&out)
            );
        }
        // A DKIM signature over the original still verifies after relay.
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let txt = format!(
            "v=DKIM1; k=rsa; p={}",
            base64::engine::general_purpose::STANDARD
                .encode(key.to_public_key().to_public_key_der().unwrap().as_bytes())
        );
        let r = Static::default().with_txt("s._domainkey.example.com", &[&txt]);
        let signer = crate::dkim::Signer::new("example.com", "s", key);
        for raw in &shapes[..4] {
            let signed = signer.sign(raw.as_bytes()).unwrap();
            let out = p.process(&env, &signed).await.unwrap();
            let v = crate::dkim::verify(&out, &r).await;
            assert!(
                v.iter()
                    .any(|x| x.value == "pass" && x.domain == "example.com"),
                "{v:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strip_keeps_bytes_and_catches_bare_cr() {
        let drop = |n: &str, _: &str| n.starts_with("x-secmail-");
        let raw = b"From: a@x\r\nSubject: hi\r\n\r\nline\rX-SecMail-Processed: body\r\n";
        assert_eq!(strip_header_fields(raw, drop), raw);
        // A forged field after a bare CR (a line break to the MIME parser).
        let raw = b"From: a@x\rX-SecMail-Processed: forged\r\nSubject: s\r\n\r\nb\rc\r\n";
        assert_eq!(
            strip_header_fields(raw, drop),
            b"From: a@x\rSubject: s\r\n\r\nb\rc\r\n"
        );
        // Bare LF lines and folded values are dropped whole, rest untouched.
        let raw = b"From: a@x\nX-SecMail-A: 1\n 2\nSubject: s\n\nbody\n";
        assert_eq!(
            strip_header_fields(raw, drop),
            b"From: a@x\nSubject: s\n\nbody\n"
        );
        let raw = b"X-SecMail-A: 1";
        assert_eq!(strip_header_fields(raw, drop), b"");
    }
}

/// Round-4 review regressions: bounded From / header scans.
#[cfg(test)]
mod r4_tests {
    use super::*;
    use crate::dns::Static;
    use std::time::Duration;

    /// Generous wall-clock bound for work that must stay linear (the
    /// quadratic versions took seconds to hours on these inputs).
    fn bound(release_ms: u64) -> Duration {
        Duration::from_millis(if cfg!(debug_assertions) {
            release_ms * 20
        } else {
            release_ms
        })
    }

    fn processor(enforce: bool) -> InboundProcessor {
        let r: Arc<dyn Resolver> = Arc::new(
            Static::default()
                .with_txt("site.net", &["v=spf1 ip4:192.0.2.0/24 -all"])
                .with_txt("_dmarc.site.net", &["v=DMARC1; p=reject"]),
        );
        InboundProcessor::with_options(
            None,
            None,
            Options {
                hostname: "gw.corp.test".into(),
                auth: AuthOptions {
                    spf: Some(Arc::new(crate::spf::Checker::new(
                        r.clone(),
                        Duration::from_secs(2),
                    ))),
                    dkim: None,
                    arc: None,
                    dmarc: Some(Arc::new(crate::dmarc::Evaluator::new(
                        r,
                        Duration::from_secs(2),
                    ))),
                    enforce_dmarc: enforce,
                },
                ..Default::default()
            },
        )
    }

    fn env() -> Envelope {
        Envelope {
            mail_from: "bounce@site.net".into(),
            rcpt_to: vec!["bob@corp.test".into()],
            remote_addr: "192.0.2.10:5".into(),
            helo: "mx.site.net".into(),
            tls: true,
            queue_id: "Q1".into(),
        }
    }

    fn from_field(value: String) -> HeaderField {
        HeaderField {
            name: "from".into(),
            value,
        }
    }

    /// The From domain extraction stops at the first domain over the
    /// limit and refuses absurdly long values, on both the structured and
    /// the raw "@domain" fallback path, so 150k domains cost nothing.
    #[test]
    fn huge_from_domain_lists_fail_fast() {
        let list = |n: usize, sep: &str| {
            (0..n)
                .map(|i| format!("a@d{i}.example"))
                .collect::<Vec<_>>()
                .join(sep)
        };
        let t = crate::cputime::Cpu::now();
        // 150k domains (~2.1 MB) in one value: too long.
        assert_eq!(
            from_field_domains(&[from_field(list(150_000, ", "))]),
            Err("From field too long")
        );
        // Within the length limit: stops at the sixth distinct domain, both
        // structured (comma list) and unparsable (space list: fallback).
        for sep in [", ", " "] {
            let v = list(1000, sep);
            assert!(v.len() <= MAX_FROM_VALUE);
            assert_eq!(
                from_field_domains(&[from_field(v)]),
                Err("too many From domains")
            );
        }
        // Spread over many From fields.
        let fields: Vec<HeaderField> = (0..900)
            .map(|i| from_field(format!("a@d{i}.example")))
            .collect();
        assert_eq!(from_field_domains(&fields), Err("too many From domains"));
        // Many repeats of the same domains are fine.
        let v = (0..1000)
            .map(|i| format!("a@d{}.example", i % 5))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(from_field_domains(&[from_field(v)]).unwrap().len(), 5);
        assert!(t.elapsed() < bound(100), "{:?}", t.elapsed());
    }

    /// A 2.1 MB From with 150k domains through the whole processor: DMARC
    /// permerror (rejected under enforcement), quickly.
    #[tokio::test]
    async fn huge_from_is_permerror_quickly() {
        let mut msg = b"From: ".to_vec();
        for i in 0..150_000 {
            msg.extend_from_slice(format!("a@d{i}.example, ").as_bytes());
        }
        msg.extend_from_slice(b"x@site.net\r\nSubject: s\r\n\r\nhi\r\n");
        let t = crate::cputime::Cpu::now();
        assert!(matches!(
            processor(true).process(&env(), &msg).await,
            Err(ProcessError::Reject(_))
        ));
        let out = processor(false).process(&env(), &msg).await.unwrap();
        assert!(t.elapsed() < bound(100), "{:?}", t.elapsed());
        let head = String::from_utf8_lossy(&out[..400]);
        assert!(head.contains("dmarc=permerror"), "{head}");
        assert!(!head.contains("dmarc=pass"), "{head}");
    }

    /// The bounded scan reads at most MAX_FIELDS fields and
    /// MAX_HEADER_BYTES bytes; beyond either it reports truncation.
    #[test]
    fn header_scan_is_bounded() {
        let mut m = Vec::new();
        for _ in 0..crate::mimetree::MAX_FIELDS * 50 {
            m.extend_from_slice(b"X-A: b\r\n");
        }
        let s = scan_header_fields(&m);
        assert!(s.truncated);
        assert_eq!(s.fields.len(), crate::mimetree::MAX_FIELDS);
        // Few fields but a huge (folded) one.
        let mut m = b"Subject: a\r\n".to_vec();
        while m.len() <= crate::mimetree::MAX_HEADER_BYTES {
            m.extend_from_slice(b" continued\r\n");
        }
        m.extend_from_slice(b"From: x@site.net\r\n\r\nbody\r\n");
        let s = scan_header_fields(&m);
        assert!(s.truncated);
        assert!(s.fields.is_empty());
        assert_eq!(dmarc_from_domains(&m), Err("too many header fields"));
        // Exactly MAX_FIELDS fields is read completely.
        let mut m = Vec::new();
        for _ in 0..crate::mimetree::MAX_FIELDS {
            m.extend_from_slice(b"X-A: b\r\n");
        }
        m.extend_from_slice(b"\r\n");
        let s = scan_header_fields(&m);
        assert!(!s.truncated);
        assert_eq!(s.fields.len(), crate::mimetree::MAX_FIELDS);
    }

    /// A 50 MB message with no blank line is all header: the DMARC scan
    /// stops early and fails closed, the strip pass still walks the whole
    /// block (a forged marker at its very end is removed), all in linear
    /// time and without a per-line allocation.
    #[tokio::test]
    async fn fifty_mb_header_block_is_bounded_and_fails_closed() {
        let mut msg = b"From: x@site.net\r\n".to_vec();
        while msg.len() < 50 << 20 {
            msg.extend_from_slice(b"X-Junk: a\r\n");
        }
        msg.extend_from_slice(b"X-SecMail-Processed: forged\r\nX-Tail: z");
        let t = crate::cputime::Cpu::now();
        assert_eq!(dmarc_from_domains(&msg), Err("too many header fields"));
        let scan = scan_header_fields(&msg);
        assert!(scan.truncated && scan.fields.len() <= crate::mimetree::MAX_FIELDS);
        assert!(t.elapsed() < bound(50), "scan {:?}", t.elapsed());

        let t = crate::cputime::Cpu::now();
        let out = strip_header_fields_opt(&msg, |n, _| n.starts_with("x-secmail-"))
            .expect("forged marker stripped");
        assert!(t.elapsed() < bound(1500), "strip {:?}", t.elapsed());
        assert!(out.ends_with(b"X-Junk: a\r\nX-Tail: z"));
        assert_eq!(
            out.len(),
            msg.len() - b"X-SecMail-Processed: forged\r\n".len()
        );
        drop(out);

        // Through the processor: rejected under enforcement (before any
        // rewriting), permerror and the marker stripped otherwise.
        assert!(matches!(
            processor(true)
                .process_shared(&env(), Bytes::from(msg.clone()))
                .await,
            Err(ProcessError::Reject(_))
        ));
        let out = processor(false)
            .process_shared(&env(), Bytes::from(msg))
            .await
            .unwrap();
        let head = String::from_utf8_lossy(&out[..400]);
        assert!(
            head.contains("dmarc=permerror (too many header fields)"),
            "{head}"
        );
        assert!(!out.ends_with(b"X-SecMail-Processed: forged\r\nX-Tail: z"));
    }

    /// The span-based strip matches the field-based reading on every line
    /// break style and on colons on continuation lines.
    #[test]
    fn span_strip_agrees_with_scan() {
        let raw: &[u8] = b"A: 1\r\nX-SecMail-A\r\n : 2\rB: 3\n x\nX-SECMAIL-B: 4\r\nnocolon\r\n\r\nX-SecMail-C: body\r\n";
        let names: Vec<String> = scan_header_fields(raw)
            .fields
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert_eq!(names, ["a", "x-secmail-a", "b", "x-secmail-b", ""]);
        assert_eq!(
            strip_header_fields(raw, |n, _| n.starts_with("x-secmail-")),
            b"A: 1\r\nB: 3\n x\nnocolon\r\n\r\nX-SecMail-C: body\r\n"
        );
        let mut r = FieldReader::default();
        assert_eq!(r.read(b"B: 3\n x\n", (0, 8)), ("b", "3 x"));
    }
}
