//! Loads the gateway configuration from a YAML file. `${NAME}` and
//! `${NAME:-default}` references are expanded from the environment before
//! parsing so secrets need not be on disk (see [`expand_env`]).
//! Port of the Go `internal/config` (full feature set).

use std::time::Duration;

use serde::{Deserialize, Serialize};

mod yaml;

pub mod dur {
    //! Go-style duration (`"60s"`, `"5m"`, `"72h"`, `"1h30m"`, `"0s"`) <-> Duration.
    use super::Duration;
    use serde::{Deserialize, Deserializer};

    pub fn parse(s: &str) -> Result<Duration, String> {
        let s = s.trim();
        if s.is_empty() {
            return Ok(Duration::ZERO);
        }
        if s == "0" {
            return Ok(Duration::ZERO);
        }
        let mut total = Duration::ZERO;
        let mut num = String::new();
        let mut it = s.strip_prefix('+').unwrap_or(s).chars().peekable();
        let mut saw = false;
        while let Some(&c) = it.peek() {
            if c.is_ascii_digit() || c == '.' {
                num.push(c);
                it.next();
                continue;
            }
            // read unit (1-2 chars)
            let mut unit = String::new();
            while let Some(&u) = it.peek() {
                if u.is_ascii_alphabetic() || u == 'µ' {
                    unit.push(u);
                    it.next();
                } else {
                    break;
                }
            }
            let v: f64 = num
                .parse()
                .map_err(|_| format!("bad number in duration {s:?}"))?;
            let mult = match unit.as_str() {
                "ns" => 1e-9,
                "us" | "µs" => 1e-6,
                "ms" => 1e-3,
                "s" => 1.0,
                "m" => 60.0,
                "h" => 3600.0,
                other => return Err(format!("unknown duration unit {other:?} in {s:?}")),
            };
            total = Duration::try_from_secs_f64(v * mult)
                .ok()
                .and_then(|d| total.checked_add(d))
                .ok_or_else(|| format!("duration {s:?} out of range"))?;
            num.clear();
            saw = true;
        }
        if !saw {
            return Err(format!("missing unit in duration {s:?}"));
        }
        Ok(total)
    }

    pub fn de_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        // Accept a missing/empty value as zero.
        let s = Option::<String>::deserialize(d)?;
        match s {
            None => Ok(Duration::ZERO),
            Some(s) => parse(&s).map_err(serde::de::Error::custom),
        }
    }
}

// ---- policy / action / auth constants ----
pub const POLICY_REWRITE: &str = "rewrite";
pub const POLICY_PASSTHROUGH: &str = "passthrough";
pub const POLICY_REJECT: &str = "reject";
pub const ACTION_ALLOW: &str = "allow";
pub const ACTION_NOTIFY: &str = "notify";
pub const ACTION_HOLD: &str = "hold";
pub const ACTION_BLOCK: &str = "block";
pub const AUTH_NONE: &str = "none";
pub const AUTH_OTP: &str = "otp";
pub const AUTH_HEADER: &str = "header";

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub timezone: String,
    pub smtp: Smtp,
    pub upstream: Upstream,
    pub rewrite: Rewrite,
    pub dkim: Dkim,
    pub arc: Arc,
    pub spf: Spf,
    pub dmarc: Dmarc,
    pub portal: Portal,
    pub internal_api: InternalApi,
    pub storage: Storage,
    pub database: Database,
    pub redis: Redis,
    pub queue: Queue,
    pub outbound: Outbound,
    pub dlp: Dlp,
    pub webhook: Webhook,
    pub dnsbl: Dnsbl,
    pub greylist: Greylist,
    pub analysis: Analysis,
    pub analyzer: Analyzer,
    /// Non-fatal findings of loading/validation (unknown keys, a
    /// relative storage directory). Printed by the binary at startup.
    #[serde(skip)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Smtp {
    pub listen: String,
    pub hostname: String,
    pub accepted_domains: Vec<String>,
    pub max_message_bytes: i64,
    pub max_recipients: i32,
    pub max_line_length: i32,
    #[serde(deserialize_with = "dur::de_opt")]
    pub read_timeout: Duration,
    #[serde(deserialize_with = "dur::de_opt")]
    pub write_timeout: Duration,
    pub max_connections: i32,
    pub max_connections_per_ip: i32,
    pub tls_cert_file: String,
    pub tls_key_file: String,
    pub rate_limit_per_ip_rps: f64,
    pub rate_limit_per_ip_burst: i64,
    /// Limit on a whole SMTP session, however active it is (0 = none).
    #[serde(
        rename = "max_session_duration",
        alias = "session_timeout",
        deserialize_with = "dur::de_opt"
    )]
    pub session_timeout: Duration,
    /// Limit on one DATA upload (0 = none).
    #[serde(deserialize_with = "dur::de_opt")]
    pub data_timeout: Duration,
    /// Concurrent DATA phases, all clients (0 = 32).
    pub max_concurrent_data: i32,
    /// Concurrent DATA phases per client IP / IPv6 /64 (0 = 8; inbound only).
    pub max_data_per_ip: i32,
    /// Message bytes received and being processed at once, inbound and
    /// outbound listeners together (processing holds a few copies of each
    /// message, so peak memory is a small multiple). Past it DATA gets 452.
    pub max_inflight_bytes: i64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Upstream {
    pub addr: String,
    pub helo_name: String,
    pub starttls: bool,
    pub insecure_skip_verify: bool,
    #[serde(deserialize_with = "dur::de_opt")]
    pub timeout: Duration,
    pub require_tls: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Rewrite {
    pub keep_inline_images: bool,
    pub signed_policy: String,
    pub encrypted_policy: String,
    pub gateway_id: String,
    pub blocked_extensions: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Dkim {
    pub verify_inbound: bool,
    pub strip_original: bool,
    /// dkim.sign: re-sign only rewritten mail whose original DMARC passed.
    /// Inbound mail is DKIM-signed with this domain key only when the
    /// gateway changed it (attachments quarantined or forged headers
    /// stripped, which can break the original signature) *and* our own
    /// DMARC evaluation passed for every header From domain. Unmodified
    /// mail and mail failing DMARC (e.g. a spoofed own-domain From) are
    /// never signed; requires dmarc.verify_inbound.
    pub sign: bool,
    pub domain: String,
    pub selector: String,
    pub private_key_file: String,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Arc {
    pub sign: bool,
    pub domain: String,
    pub selector: String,
    pub private_key_file: String,
    pub authserv_id: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Spf {
    pub verify_inbound: bool,
    #[serde(deserialize_with = "dur::de_opt")]
    pub timeout: Duration,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Dmarc {
    pub verify_inbound: bool,
    #[serde(deserialize_with = "dur::de_opt")]
    pub timeout: Duration,
    pub enforce: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Portal {
    pub listen: String,
    pub public_base_url: String,
    #[serde(deserialize_with = "dur::de_opt")]
    pub link_ttl: Duration,
    /// Lifetime of a one-time download ticket.
    #[serde(deserialize_with = "dur::de_opt")]
    pub ticket_ttl: Duration,
    pub rate_limit_rps: f64,
    pub rate_limit_burst: i32,
    pub tls_cert_file: String,
    pub tls_key_file: String,
    pub auth: PortalAuth,
    /// Take the client IP from X-Forwarded-For. Honoured only for requests
    /// arriving from one of `trusted_proxies`; requires that list.
    pub trust_proxy_headers: bool,
    /// Reverse proxies (IP addresses or CIDR networks) allowed to set
    /// X-Forwarded-For and, in header auth mode, the identity header.
    pub trusted_proxies: Vec<String>,
    pub enum_per_ip_burst: i64,
    pub enum_global_rps: f64,
    /// Concurrent connections per client address (IPv6: per /64);
    /// `trusted_proxies` are exempt. 0 = unlimited. Default
    /// [`crate::http::MAX_HTTP_CONNECTIONS_PER_IP`].
    pub max_connections_per_ip: usize,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct PortalAuth {
    pub mode: String,
    pub session_secret: String,
    pub trusted_header: String,
    pub otp_from: String,
    #[serde(deserialize_with = "dur::de_opt")]
    pub session_ttl: Duration,
    #[serde(deserialize_with = "dur::de_opt")]
    pub otp_ttl: Duration,
    pub otp_max_attempts: i32,
    #[serde(deserialize_with = "dur::de_opt")]
    pub otp_resend_after: Duration,
    /// Let any user of an accepted domain open attachment links.
    pub allow_domain_users: bool,
    /// Wrong OTP codes allowed per address within `otp_lockout_window`
    /// (counted across re-sent codes) before the address is locked.
    pub otp_lockout_failures: u32,
    #[serde(deserialize_with = "dur::de_opt")]
    pub otp_lockout_window: Duration,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct InternalApi {
    pub listen: String,
    pub token: String,
    pub admin_token: String,
    pub advertise_url: String,
    /// Concurrent connections per client address on the ops / internal API
    /// listener. 0 (the default) = unlimited: callers are token-authenticated
    /// and often arrive through a service mesh or SNAT from one address.
    pub max_connections_per_ip: usize,
}

/// Object storage: `fs` (a directory; `storage.dir` is a legacy alias of
/// `storage.fs.dir`) or `s3`.
#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Storage {
    #[serde(rename = "type")]
    pub kind: String,
    pub encryption_key: String,
    pub s3: S3Storage,
    pub fs: FsStorage,
    /// Legacy alias of `fs.dir` (used when `fs.dir` is empty).
    pub dir: String,
}

/// S3 / MinIO.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct S3Storage {
    /// `host[:port]`.
    pub endpoint: String,
    pub region: String,
    /// Created at startup if it does not exist.
    pub bucket: String,
    /// Empty: the credentials of the platform (IAM role).
    pub access_key: String,
    pub secret_key: String,
    pub use_ssl: bool,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct FsStorage {
    pub dir: String,
}

/// Directory used when neither `storage.fs.dir` nor `storage.dir` is set.
pub const DEFAULT_STORAGE_DIR: &str = "./data/objects";

impl Storage {
    /// The resolved filesystem directory (valid after [`Config::validate`]).
    pub fn dir(&self) -> &str {
        if !self.fs.dir.is_empty() {
            &self.fs.dir
        } else if !self.dir.is_empty() {
            &self.dir
        } else {
            DEFAULT_STORAGE_DIR
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Database {
    #[serde(rename = "type")]
    pub kind: String,
    pub dsn: String,
    pub max_conns: i32,
    pub min_conns: i32,
    #[serde(deserialize_with = "dur::de_opt")]
    pub conn_max_lifetime: Duration,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Redis {
    pub addr: String,
    /// Connections for the commands of this instance (0: a few; each carries
    /// many commands at once, so a Go value is more than enough).
    pub pool_size: i32,
    pub password: String,
    pub db: i64,
}

/// Analysis queue backend.
#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Queue {
    /// "memory" (in-process; verdicts via the internal API) or "redis".
    #[serde(rename = "type")]
    pub kind: String,
    pub key_prefix: String,
}

impl Default for Queue {
    fn default() -> Self {
        Queue {
            kind: "memory".into(),
            key_prefix: "secmail".into(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Outbound {
    pub enabled: bool,
    pub listen: String,
    pub max_message_bytes: i64,
    pub allowed_clients: Vec<String>,
    pub sender_domains: Vec<String>,
    pub next_hop: Upstream,
    /// Messages of one envelope sender processed at once, so that one sender
    /// cannot take all of `smtp.max_concurrent_data` (0: a quarter of it).
    /// Others wait, up to 30 s, then get 451.
    pub max_concurrent_per_sender: i64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Dlp {
    pub scan_attachments: bool,
    /// Longest one outbound message's DLP scan may take (0, the default:
    /// 105s, what is safe in an SMTP session of 2 minutes). Past it the rest is unscanned and the message is
    /// treated as incomplete (strictest configured action).
    #[serde(deserialize_with = "dur::de_opt")]
    pub scan_timeout: Duration,
    /// Megabytes of decompressed attachments all scans together hold in
    /// memory (0: a quarter of the memory of the machine or container). What
    /// finds no room before `scan_timeout` counts as not inspected.
    pub scan_memory_mb: i64,
    /// Child processes that read PDFs, OLE files and pictures (0: 4), the
    /// megabytes of memory of each (0: by that of the machine), and their CPU
    /// and waiting time for one file (0: 30s).
    pub parser_processes: i64,
    pub parser_memory_mb: i64,
    #[serde(deserialize_with = "dur::de_opt")]
    pub parser_timeout: Duration,
    /// 7-Zip, for 7z, RAR, xz and Zstandard archives ("": looked for on PATH,
    /// "none": none).
    pub sevenzip_command: String,
    pub ocr: DlpOcr,
    pub actions: DlpActions,
    pub notify_sender: bool,
    pub admins: Vec<String>,
    pub auditors: Vec<String>,
    pub notify_from: String,
    #[serde(deserialize_with = "dur::de_opt")]
    pub hold_ttl: Duration,
    pub exempt_senders: Vec<String>,
    pub exempt_recipient_domains: Vec<String>,
    pub scan_internal: bool,
    pub dry_run: bool,
    pub digest: Digest,
    /// Built-in detector IDs to turn off.
    pub disabled: Vec<String>,
    /// Bulk thresholds per detector ID.
    pub min_counts: std::collections::HashMap<String, usize>,
    /// Organisation-specific patterns.
    pub rules: Vec<DlpRule>,
    /// Escalate identity-revealing datasets to high (default true).
    pub combine_pii: Option<bool>,
    /// Distinct PII types in one location that escalate (default 2).
    pub combine_min_pii: usize,
    /// Records of one PII type in one location that escalate (default 20).
    pub combine_bulk: usize,
}

/// Text recognition in pictures (Tesseract), and the programs that turn files
/// into pictures. 0 or "" is the default.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DlpOcr {
    pub enabled: bool,
    pub command: String,
    pub languages: String,
    /// Page segmentation mode.
    pub psm: u32,
    /// Pictures read per message, and the pixels of the smallest.
    pub max_images: usize,
    pub min_pixels: usize,
    /// Per picture, and per message.
    #[serde(deserialize_with = "dur::de_opt")]
    pub timeout: Duration,
    #[serde(deserialize_with = "dur::de_opt")]
    pub total_timeout: Duration,
    /// Pictures side by side per message.
    pub concurrency: usize,
    /// Programs of each kind for the whole server.
    pub max_processes: usize,
    /// "": looked for on PATH, "none": none (such files are uninspectable).
    pub heif_command: String,
    pub pdf_render_command: String,
    pub pdf_text_command: String,
    /// Pages rendered per PDF, and their long side in pixels.
    pub pdf_max_pages: usize,
    pub pdf_scale_to: usize,
}

impl Default for DlpOcr {
    fn default() -> Self {
        DlpOcr {
            enabled: false,
            command: "tesseract".into(),
            languages: "kor+eng".into(),
            psm: 4,
            max_images: 20,
            min_pixels: 150 * 60,
            timeout: Duration::from_secs(20),
            total_timeout: Duration::from_secs(60),
            concurrency: 2,
            max_processes: 4,
            heif_command: String::new(),
            pdf_render_command: String::new(),
            pdf_text_command: String::new(),
            pdf_max_pages: 10,
            pdf_scale_to: 2400,
        }
    }
}

impl DlpOcr {
    fn options(&self) -> crate::dlp::OcrOptions {
        crate::dlp::OcrOptions {
            enabled: self.enabled,
            command: self.command.clone(),
            languages: self.languages.clone(),
            psm: self.psm,
            max_images: self.max_images,
            min_pixels: self.min_pixels,
            max_pixels: 0,
            timeout: self.timeout,
            total_timeout: self.total_timeout,
            concurrency: self.concurrency,
            max_processes: self.max_processes,
            convert: crate::dlp::ConverterOptions {
                heif_command: self.heif_command.clone(),
                pdf_render_command: self.pdf_render_command.clone(),
                pdf_text_command: self.pdf_text_command.clone(),
                scale_to: self.pdf_scale_to,
                max_pages: self.pdf_max_pages,
            },
        }
    }
}

/// A custom DLP detector (same keys as the Go `dlp.rules` entries).
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct DlpRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub severity: String,
    pub category: String,
    pub min_count: usize,
    pub context: Vec<String>,
}

impl Dlp {
    /// Scanner options for this policy (custom rules are compiled, and
    /// rejected, by [`crate::dlp::Scanner::new`]).
    pub fn scanner_options(&self) -> crate::dlp::Options {
        crate::dlp::Options {
            disabled: self.disabled.clone(),
            min_counts: self.min_counts.clone(),
            rules: self
                .rules
                .iter()
                .map(|r| crate::dlp::Rule {
                    id: r.id.clone(),
                    name: r.name.clone(),
                    pattern: r.pattern.clone(),
                    severity: r.severity.clone(),
                    category: r.category.clone(),
                    min_count: r.min_count,
                    context: r.context.clone(),
                })
                .collect(),
            scan_attachments: self.scan_attachments,
            scan_timeout: if self.scan_timeout.is_zero() {
                crate::dlp::scan::DEFAULT_SCAN_TIMEOUT
            } else {
                self.scan_timeout
            },
            scan_memory: u64::try_from(self.scan_memory_mb).unwrap_or(0) << 20,
            combine_pii: self.combine_pii.unwrap_or(true),
            combine_min_pii: self.combine_min_pii,
            combine_bulk: self.combine_bulk,
            ocr: self.ocr.options(),
            parsers: crate::dlp::ParserLimits {
                processes: usize::try_from(self.parser_processes).unwrap_or(0),
                memory_mb: u64::try_from(self.parser_memory_mb).unwrap_or(0),
                timeout: self.parser_timeout,
            },
            sevenzip_command: self.sevenzip_command.clone(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct DlpActions {
    pub high: String,
    pub medium: String,
    pub low: String,
    pub uninspectable: String,
    pub encrypted: String,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Digest {
    pub enabled: bool,
    #[serde(deserialize_with = "dur::de_opt")]
    pub interval: Duration,
    pub recipients: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Webhook {
    pub url: String,
    pub secret: String,
    #[serde(deserialize_with = "dur::de_opt")]
    pub timeout: Duration,
    pub retries: i32,
    #[serde(deserialize_with = "dur::de_opt")]
    pub backoff: Duration,
    pub dead_letter_file: String,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Dnsbl {
    pub zones: Vec<String>,
    #[serde(deserialize_with = "dur::de_opt")]
    pub timeout: Duration,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Greylist {
    pub enabled: bool,
    #[serde(deserialize_with = "dur::de_opt")]
    pub delay: Duration,
    #[serde(deserialize_with = "dur::de_opt")]
    pub expiry: Duration,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct Analysis {
    #[serde(deserialize_with = "dur::de_opt")]
    pub timeout: Duration,
    pub max_attempts: i32,
    #[serde(deserialize_with = "dur::de_opt")]
    pub verdict_reuse_window: Duration,
    #[serde(deserialize_with = "dur::de_opt")]
    pub janitor_interval: Duration,
    /// Audit records older than this are deleted (0: never).
    #[serde(deserialize_with = "dur::de_opt")]
    pub audit_retention: Duration,
    pub notify_recipients: bool,
    pub notify_from: String,
}

/// The optional in-process analyzer of the Go build tagged `malengine`: not in
/// this program (nor in the default Go one), which works with the external
/// analyzer. The settings are read and ignored, with a warning when enabled.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Analyzer {
    pub enabled: bool,
    pub yara_dir: String,
    pub block_level: String,
    pub threat_intel: bool,
    pub sandbox: bool,
    pub max_file_size: i64,
    pub workers: i32,
}

// ---- defaults (mirror Go Default()) ----

// Section defaults live on the section types so that a partially written
// section in YAML (`#[serde(default)]`) keeps the defaults of the fields it
// omits, instead of falling back to zero values.

impl Default for Dkim {
    fn default() -> Self {
        Dkim {
            verify_inbound: false,
            strip_original: true,
            sign: false,
            domain: String::new(),
            selector: String::new(),
            private_key_file: String::new(),
        }
    }
}

impl Default for Spf {
    fn default() -> Self {
        Spf {
            verify_inbound: false,
            timeout: Duration::from_secs(10),
        }
    }
}

impl Default for Dmarc {
    fn default() -> Self {
        Dmarc {
            verify_inbound: false,
            timeout: Duration::from_secs(5),
            enforce: false,
        }
    }
}

impl Default for InternalApi {
    fn default() -> Self {
        InternalApi {
            listen: "127.0.0.1:8081".into(),
            token: String::new(),
            admin_token: String::new(),
            advertise_url: String::new(),
            max_connections_per_ip: 0,
        }
    }
}

impl Default for Redis {
    fn default() -> Self {
        Redis {
            addr: "localhost:6379".into(),
            pool_size: 0,
            password: String::new(),
            db: 0,
        }
    }
}

impl Default for Outbound {
    fn default() -> Self {
        Outbound {
            enabled: false,
            listen: ":10025".into(),
            max_message_bytes: 50 << 20,
            allowed_clients: Vec::new(),
            sender_domains: Vec::new(),
            next_hop: Upstream::default(),
            max_concurrent_per_sender: 0,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            timezone: "Asia/Seoul".into(),
            smtp: Smtp::default(),
            upstream: Upstream::default(),
            rewrite: Rewrite::default(),
            dkim: Dkim::default(),
            arc: Arc::default(),
            spf: Spf::default(),
            dmarc: Dmarc::default(),
            portal: Portal::default(),
            internal_api: InternalApi::default(),
            storage: Storage::default(),
            database: Database::default(),
            queue: Queue::default(),
            redis: Redis::default(),
            outbound: Outbound::default(),
            dlp: Dlp::default(),
            webhook: Webhook::default(),
            dnsbl: Dnsbl::default(),
            greylist: Greylist::default(),
            analysis: Analysis::default(),
            analyzer: Analyzer::default(),
            warnings: Vec::new(),
        }
    }
}

impl Default for Smtp {
    fn default() -> Self {
        Smtp {
            listen: ":2525".into(),
            hostname: "localhost".into(),
            accepted_domains: vec![],
            max_message_bytes: 50 << 20,
            max_recipients: 100,
            max_line_length: 2000,
            read_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(60),
            max_connections: 1024,
            max_connections_per_ip: 50,
            tls_cert_file: String::new(),
            tls_key_file: String::new(),
            rate_limit_per_ip_rps: 0.0,
            rate_limit_per_ip_burst: 0,
            session_timeout: Duration::from_secs(30 * 60),
            data_timeout: Duration::from_secs(10 * 60),
            max_concurrent_data: 32,
            max_data_per_ip: 0,
            max_inflight_bytes: 512 << 20,
        }
    }
}

impl Default for Upstream {
    fn default() -> Self {
        Upstream {
            addr: String::new(),
            helo_name: String::new(),
            starttls: false,
            insecure_skip_verify: false,
            timeout: Duration::from_secs(60),
            require_tls: false,
        }
    }
}

impl Default for Rewrite {
    fn default() -> Self {
        Rewrite {
            keep_inline_images: true,
            signed_policy: POLICY_REWRITE.into(),
            encrypted_policy: POLICY_PASSTHROUGH.into(),
            gateway_id: "secmail".into(),
            blocked_extensions: vec![],
        }
    }
}

impl Default for Portal {
    fn default() -> Self {
        Portal {
            listen: ":8080".into(),
            public_base_url: "http://localhost:8080".into(),
            link_ttl: Duration::from_secs(14 * 24 * 3600),
            ticket_ttl: Duration::from_secs(60),
            rate_limit_rps: 5.0,
            rate_limit_burst: 20,
            tls_cert_file: String::new(),
            tls_key_file: String::new(),
            auth: PortalAuth::default(),
            trust_proxy_headers: false,
            trusted_proxies: Vec::new(),
            enum_per_ip_burst: 10,
            enum_global_rps: 20.0,
            max_connections_per_ip: crate::http::MAX_HTTP_CONNECTIONS_PER_IP,
        }
    }
}

impl Default for PortalAuth {
    fn default() -> Self {
        PortalAuth {
            mode: AUTH_NONE.into(),
            session_secret: String::new(),
            trusted_header: String::new(),
            otp_from: String::new(),
            session_ttl: Duration::from_secs(12 * 3600),
            otp_ttl: Duration::from_secs(10 * 60),
            otp_max_attempts: 5,
            otp_resend_after: Duration::from_secs(60),
            allow_domain_users: false,
            otp_lockout_failures: 10,
            otp_lockout_window: Duration::from_secs(3600),
        }
    }
}

impl Default for Storage {
    fn default() -> Self {
        Storage {
            kind: "fs".into(),
            encryption_key: String::new(),
            s3: S3Storage::default(),
            fs: FsStorage::default(),
            dir: String::new(),
        }
    }
}

impl Default for Database {
    fn default() -> Self {
        Database {
            kind: "memory".into(),
            dsn: String::new(),
            max_conns: 20,
            min_conns: 2,
            conn_max_lifetime: Duration::from_secs(30 * 60),
        }
    }
}

impl Default for Dlp {
    fn default() -> Self {
        Dlp {
            scan_attachments: true,
            scan_timeout: crate::dlp::scan::DEFAULT_SCAN_TIMEOUT,
            scan_memory_mb: 0,
            parser_processes: 4,
            parser_memory_mb: 0,
            parser_timeout: Duration::from_secs(30),
            sevenzip_command: String::new(),
            ocr: DlpOcr::default(),
            actions: DlpActions::default(),
            notify_sender: true,
            admins: vec![],
            auditors: vec![],
            notify_from: String::new(),
            hold_ttl: Duration::from_secs(72 * 3600),
            exempt_senders: vec![],
            exempt_recipient_domains: vec![],
            scan_internal: false,
            dry_run: false,
            digest: Digest::default(),
            disabled: vec![],
            min_counts: Default::default(),
            rules: vec![],
            combine_pii: None,
            combine_min_pii: 2,
            combine_bulk: 20,
        }
    }
}

impl Default for DlpActions {
    fn default() -> Self {
        DlpActions {
            high: ACTION_HOLD.into(),
            medium: ACTION_NOTIFY.into(),
            low: ACTION_ALLOW.into(),
            uninspectable: ACTION_NOTIFY.into(),
            encrypted: ACTION_HOLD.into(),
        }
    }
}

impl Default for Analysis {
    fn default() -> Self {
        Analysis {
            timeout: Duration::from_secs(5 * 60),
            max_attempts: 3,
            verdict_reuse_window: Duration::from_secs(24 * 3600),
            janitor_interval: Duration::from_secs(60),
            audit_retention: Duration::ZERO,
            notify_recipients: false,
            notify_from: String::new(),
        }
    }
}

/// Loads a config file, expanding `${ENV}` references, applying defaults for
/// missing keys, and validating. Port of Go `Load`.
pub fn load(path: &str) -> Result<Config, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("open {path}: {e}"))?;
    load_str(&raw)
}

/// Like [`load`] but from an in-memory YAML string (for tests).
/// Settings applied by a reload (SIGHUP); every other one needs a restart.
const RELOADABLE: &[&str] = &[
    "dlp.actions",
    "dlp.exempt_senders",
    "dlp.exempt_recipient_domains",
    "dlp.dry_run",
    "dlp.scan_internal",
    "rewrite.blocked_extensions",
];

/// The settings (names only: values may be secrets) that differ between the
/// `running` configuration and `new` and take effect only with a restart.
pub fn restart_needed(running: &Config, new: &Config) -> Vec<String> {
    fn walk(path: &str, a: &serde_json::Value, b: &serde_json::Value, out: &mut Vec<String>) {
        if a == b || RELOADABLE.contains(&path) {
            return;
        }
        match (a.as_object(), b.as_object()) {
            // (A duration is an object of seconds and nanoseconds.)
            (Some(x), Some(y)) if !x.contains_key("nanos") && x.keys().eq(y.keys()) => {
                for (k, v) in x {
                    let sub = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    walk(&sub, v, &y[k], out);
                }
            }
            _ => out.push(path.to_string()),
        }
    }
    let value = |c: &Config| serde_json::to_value(c).unwrap_or_default();
    let mut out = Vec::new();
    walk("", &value(running), &value(new), &mut out);
    out
}

pub fn load_str(raw: &str) -> Result<Config, String> {
    let expanded = expand_env(raw)?;
    let (mut cfg, unknown) =
        yaml::from_str::<Config>(&expanded).map_err(|e| format!("parse config: {e}"))?;
    cfg.warnings.extend(
        unknown
            .into_iter()
            .map(|k| format!("unknown config key {k} is ignored")),
    );
    cfg.validate()?;
    Ok(cfg)
}

/// Replaces the references to environment variables in the YAML text `s`,
/// except in comments: `${NAME}` fails when NAME is not set (an empty value
/// is a value); `${NAME:-default}` stands for the default when it is not set
/// or empty. Every other `$` is an ordinary character (passwords, regular
/// expressions). Port of Go `expandEnv`.
fn expand_env(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut missing: Vec<String> = Vec::new();
    let mut comments = CommentFinder::default();
    for line in s.split_inclusive('\n') {
        let (mut rest, comment) = line.split_at(comments.comment(line));
        while let Some(i) = rest.find("${") {
            out.push_str(&rest[..i]);
            let Some((name, default, len)) = env_ref(&rest[i..]) else {
                out.push_str("${");
                rest = &rest[i + 2..];
                continue;
            };
            match (std::env::var(name), default) {
                (Ok(v), None) => out.push_str(&v),
                (Ok(v), Some(_)) if !v.is_empty() => out.push_str(&v),
                (_, Some(d)) => out.push_str(d),
                (Err(_), None) => {
                    if !missing.iter().any(|m| m == name) {
                        missing.push(name.to_string());
                    }
                }
            }
            rest = &rest[i + len..];
        }
        out.push_str(rest);
        out.push_str(comment);
    }
    if missing.is_empty() {
        return Ok(out);
    }
    Err(format!(
        "environment variables not set: {} (set them, or write ${{NAME:-default}}, or ${{NAME:-}} for an optional value)",
        missing.join(", ")
    ))
}

/// Parses the `${NAME}` or `${NAME:-default}` that `s` starts with: the name,
/// the default and the length of the reference.
fn env_ref(s: &str) -> Option<(&str, Option<&str>, usize)> {
    let end = s.find('}')?;
    let inner = s.get(2..end)?;
    let (name, default) = match inner.split_once(":-") {
        Some((n, d)) => (n, Some(d)),
        None => (inner, None),
    };
    let ok = !inner.contains('\n')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && name.bytes().next().is_some_and(|b| !b.is_ascii_digit());
    ok.then_some((name, default, end + 1))
}

/// Finds the comments of YAML text fed to it line by line.
#[derive(Default)]
struct CommentFinder {
    /// The open quote: `'` or `"`, or 0.
    quote: u8,
    /// Inside a block scalar (`|` or `>`): lines indented more than this.
    block: Option<usize>,
}

impl CommentFinder {
    /// Where the comment of `line` starts; its length without one.
    fn comment(&mut self, line: &str) -> usize {
        let indent = line.len() - line.trim_start_matches(' ').len();
        if let Some(block) = self.block {
            if line.trim().is_empty() || indent > block {
                return line.len();
            }
            self.block = None;
        }
        let b = line.as_bytes();
        let mut end = b.len();
        let mut start = true; // a quoted scalar may start here
        let mut i = 0;
        while i < b.len() {
            let c = b[i];
            if self.quote == b'"' && c == b'\\' {
                i += 1;
            } else if self.quote != 0 {
                if c == self.quote {
                    self.quote = 0;
                }
            } else if c == b'#' && (i == 0 || matches!(b[i - 1], b' ' | b'\t')) {
                end = i;
                break;
            } else if matches!(c, b'\'' | b'"') && (start || i > 0 && b[i - 1] == c) {
                self.quote = c;
            } else if !matches!(c, b' ' | b'\t') {
                start = b"[{,:-?".contains(&c);
            }
            i += 1;
        }
        if self.quote == 0 {
            let mut words = line[..end].split_whitespace();
            if let Some(last) = words.next_back() {
                let alone = words.next().is_none();
                let rest = last.strip_prefix(['|', '>']);
                if (!alone || indent == 0)
                    && rest.is_some_and(|r| {
                        r.bytes()
                            .all(|c| matches!(c, b'+' | b'-') || c.is_ascii_digit())
                    })
                {
                    self.block = Some(indent);
                }
            }
        }
        end
    }
}

/// The display time zone for times shown to people (portal, notices,
/// digests): a fixed offset with its label, or an IANA zone whose offset
/// and abbreviation are resolved at the instant being formatted (so DST
/// is applied per time, not frozen at startup).
#[derive(Clone, Debug, PartialEq)]
pub enum DisplayZone {
    /// Minutes east of UTC and the label printed after times (empty: "UTC"
    /// or the numeric offset).
    Fixed(i32, String),
    Iana(chrono_tz::Tz),
}

impl Default for DisplayZone {
    fn default() -> Self {
        DisplayZone::Fixed(0, "UTC".into())
    }
}

impl DisplayZone {
    /// `t` as "YYYY-MM-DD HH:MM" in this zone, and the zone's label at `t`
    /// ("KST", "CEST", "UTC+09:00", ...).
    pub fn local(&self, t: chrono::DateTime<chrono::Utc>) -> (String, String) {
        const FMT: &str = "%Y-%m-%d %H:%M";
        match self {
            DisplayZone::Fixed(mins, label) => {
                let off = chrono::FixedOffset::east_opt(mins * 60)
                    .unwrap_or_else(|| chrono::FixedOffset::east_opt(0).unwrap());
                let label = if !label.is_empty() {
                    label.clone()
                } else if *mins == 0 {
                    "UTC".into()
                } else {
                    off.to_string()
                };
                (t.with_timezone(&off).format(FMT).to_string(), label)
            }
            DisplayZone::Iana(tz) => {
                let l = t.with_timezone(tz);
                let abbr = l.format("%Z").to_string();
                // Zones without an abbreviation print a bare offset ("+04").
                let label = if abbr.starts_with(['+', '-']) {
                    format!("UTC{abbr}")
                } else {
                    abbr
                };
                (l.format(FMT).to_string(), label)
            }
        }
    }

    /// `t` formatted with its label: "2026-05-02 00:30 KST".
    pub fn format(&self, t: chrono::DateTime<chrono::Utc>) -> String {
        let (s, label) = self.local(t);
        format!("{s} {label}")
    }
}

/// The time zone of this machine: `TZ`, /etc/localtime or /etc/timezone. The
/// present offset when none of them names it.
fn system_zone() -> DisplayZone {
    let link = std::fs::read_link("/etc/localtime").ok();
    let link = link.and_then(|p| {
        let p = p.to_string_lossy().into_owned();
        p.split_once("zoneinfo/").map(|(_, n)| n.to_string())
    });
    let names = [
        std::env::var("TZ").ok(),
        link,
        std::fs::read_to_string("/etc/timezone").ok(),
    ];
    for n in names.into_iter().flatten() {
        match n.trim().trim_start_matches(':') {
            "UTC" => return DisplayZone::default(),
            n => {
                if let Ok(z) = n.parse::<chrono_tz::Tz>() {
                    return DisplayZone::Iana(z);
                }
            }
        }
    }
    let secs = chrono::Local::now().offset().local_minus_utc();
    match secs / 60 {
        0 => DisplayZone::default(),
        m => DisplayZone::Fixed(m, format!("UTC{}", chrono::Local::now().offset())),
    }
}

/// Parses the configured display time zone: "UTC" (or empty), an IANA
/// zone name (Europe/Berlin, America/New_York, Asia/Seoul, ...), "Local" (the
/// zone of this machine), or a fixed
/// offset written `±HH:MM`, `±HHMM` or `±HH` (labelled by the offset
/// actually applied, e.g. "UTC+09:00"). Anything else is an error, never a
/// silent UTC.
pub fn parse_timezone(tz: &str) -> Result<DisplayZone, String> {
    let t = tz.trim();
    match t {
        "" | "UTC" | "Etc/UTC" | "Z" | "Factory" => return Ok(DisplayZone::default()),
        "Local" => return Ok(system_zone()),
        _ => {}
    }
    if let Ok(z) = t.parse::<chrono_tz::Tz>() {
        return Ok(DisplayZone::Iana(z));
    }
    let bad = || {
        format!("timezone {t:?}: unsupported (use UTC, an IANA zone name, +HH:MM, +HHMM or +HH)")
    };
    let (sign, rest) = match t.as_bytes().first() {
        Some(b'+') => (1, &t[1..]),
        Some(b'-') => (-1, &t[1..]),
        _ => return Err(bad()),
    };
    if !rest.bytes().all(|b| b.is_ascii_digit() || b == b':') {
        return Err(bad());
    }
    let (h, m) = match (rest.len(), rest.split_once(':')) {
        (5, Some((h, m))) if h.len() == 2 => (h, m),
        (4, None) => (&rest[..2], &rest[2..]),
        (2, None) => (rest, "00"),
        _ => return Err(bad()),
    };
    let (h, m): (i32, i32) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if h > 14 || m > 59 {
        return Err(bad());
    }
    let mins = sign * (h * 60 + m);
    if mins == 0 {
        return Ok(DisplayZone::default());
    }
    let s = if sign < 0 { '-' } else { '+' };
    Ok(DisplayZone::Fixed(mins, format!("UTC{s}{h:02}:{m:02}")))
}

impl Config {
    /// Validates and normalizes the config in place. Port of Go `Validate`.
    pub fn validate(&mut self) -> Result<(), String> {
        let mut errs: Vec<String> = Vec::new();

        if let Err(e) = parse_timezone(&self.timezone) {
            errs.push(e);
        }

        if self.upstream.addr.is_empty() {
            errs.push("upstream.addr is required".into());
        }
        match self.queue.kind.as_str() {
            "memory" => {}
            "redis" => {
                if self.redis.addr.is_empty() {
                    self.redis.addr = Redis::default().addr;
                }
            }
            v => errs.push(format!("queue.type: unknown value {v:?} (memory|redis)")),
        }
        match self.database.kind.as_str() {
            "memory" => {}
            "postgres" if self.database.dsn.is_empty() => {
                errs.push("database.dsn is required when database.type is postgres".into())
            }
            "postgres" => {}
            v => errs.push(format!(
                "database.type: unknown value {v:?} (memory|postgres)"
            )),
        }
        match self.storage.kind.as_str() {
            "" | "fs" => {
                self.storage.kind = "fs".into();
                if self.storage.fs.dir.is_empty() {
                    self.storage.fs.dir = if self.storage.dir.is_empty() {
                        self.warnings.push(format!(
                            "storage.fs.dir is not set; using {DEFAULT_STORAGE_DIR} (relative to the working directory)"
                        ));
                        DEFAULT_STORAGE_DIR.to_string()
                    } else {
                        self.storage.dir.clone()
                    };
                }
                if !std::path::Path::new(&self.storage.fs.dir).is_absolute() {
                    self.warnings.push(format!(
                        "storage.fs.dir {:?} is relative: objects land under the working directory",
                        self.storage.fs.dir
                    ));
                }
            }
            "s3" => {
                for (key, v) in [
                    ("endpoint", &self.storage.s3.endpoint),
                    ("bucket", &self.storage.s3.bucket),
                ] {
                    if v.is_empty() {
                        errs.push(format!(
                            "storage.s3.{key} is required when storage.type is s3"
                        ));
                    }
                }
            }
            v => errs.push(format!("storage.type: unknown value {v:?} (fs|s3)")),
        }
        if !self.storage.encryption_key.is_empty() {
            let k = self.storage.encryption_key.trim();
            if k.len() != 64 || !k.chars().all(|c| c.is_ascii_hexdigit()) {
                errs.push("storage.encryption_key must be 64 hex characters (AES-256)".into());
            }
        }
        if (self.smtp.tls_cert_file.is_empty()) != (self.smtp.tls_key_file.is_empty()) {
            errs.push("smtp.tls_cert_file and smtp.tls_key_file must be set together".into());
        }
        if (self.portal.tls_cert_file.is_empty()) != (self.portal.tls_key_file.is_empty()) {
            errs.push("portal.tls_cert_file and portal.tls_key_file must be set together".into());
        }
        // Zero intervals and lifetimes: the janitor would sweep without a
        // pause, links, codes and held mail would expire at once. (Negative
        // durations do not parse.) Settings where 0 means "unlimited", "off"
        // or "the default" accept it.
        let otp = self.portal.auth.mode == AUTH_OTP;
        for (key, bad) in [
            (
                "analysis.janitor_interval",
                self.analysis.janitor_interval.is_zero(),
            ),
            ("analysis.timeout", self.analysis.timeout.is_zero()),
            ("dlp.hold_ttl", self.dlp.hold_ttl.is_zero()),
            ("portal.link_ttl", self.portal.link_ttl.is_zero()),
            ("portal.ticket_ttl", self.portal.ticket_ttl.is_zero()),
            (
                "portal.auth.session_ttl",
                otp && self.portal.auth.session_ttl.is_zero(),
            ),
            (
                "portal.auth.otp_ttl",
                otp && self.portal.auth.otp_ttl.is_zero(),
            ),
        ] {
            if bad {
                errs.push(format!("{key} must be positive"));
            }
        }
        if self.portal.rate_limit_rps > 0.0 && self.portal.rate_limit_burst <= 0 {
            errs.push("portal.rate_limit_burst must be positive when portal.rate_limit_rps is set (every request would be refused)".into());
        }
        for (key, v) in [
            ("smtp.max_recipients", self.smtp.max_recipients),
            ("smtp.max_line_length", self.smtp.max_line_length),
            ("smtp.max_connections", self.smtp.max_connections),
            (
                "smtp.max_connections_per_ip",
                self.smtp.max_connections_per_ip,
            ),
        ] {
            if v < 0 {
                errs.push(format!("{key} must not be negative"));
            }
        }
        if self.smtp.max_message_bytes <= 0 {
            errs.push(
                "smtp.max_message_bytes must be positive (messages are buffered in memory)".into(),
            );
        }
        if self.outbound.enabled && self.outbound.max_message_bytes <= 0 {
            errs.push("outbound.max_message_bytes must be positive".into());
        }
        if self.smtp.accepted_domains.is_empty() {
            errs.push("smtp.accepted_domains must not be empty (open relay protection)".into());
        }
        if self.dmarc.verify_inbound && !self.spf.verify_inbound && !self.dkim.verify_inbound {
            errs.push(
                "dmarc.verify_inbound requires spf.verify_inbound and/or dkim.verify_inbound"
                    .into(),
            );
        }
        for d in self.smtp.accepted_domains.iter_mut() {
            *d = d.trim().to_lowercase();
        }
        self.portal.public_base_url = self
            .portal
            .public_base_url
            .trim_end_matches('/')
            .to_string();
        self.internal_api.advertise_url = self
            .internal_api
            .advertise_url
            .trim_end_matches('/')
            .to_string();

        match self.rewrite.signed_policy.as_str() {
            POLICY_REWRITE | POLICY_PASSTHROUGH => {}
            v => errs.push(format!("rewrite.signed_policy: unknown value {v:?}")),
        }
        match self.rewrite.encrypted_policy.as_str() {
            POLICY_PASSTHROUGH | POLICY_REJECT => {}
            v => errs.push(format!("rewrite.encrypted_policy: unknown value {v:?}")),
        }

        match self.portal.auth.mode.as_str() {
            AUTH_NONE => {}
            AUTH_OTP => {
                if self.portal.auth.session_secret.len() < 32 {
                    errs.push("portal.auth.session_secret must be at least 32 characters".into());
                }
                if self.portal.auth.otp_from.is_empty() {
                    errs.push("portal.auth.otp_from is required in otp mode".into());
                }
            }
            AUTH_HEADER => {
                if self.portal.auth.trusted_header.is_empty() {
                    errs.push("portal.auth.trusted_header is required in header mode".into());
                }
                // The identity header is only trusted from these peers;
                // without them every client could claim any address.
                if self.portal.trusted_proxies.is_empty() {
                    errs.push(
                        "portal.trusted_proxies is required in header mode (the authenticating proxy)"
                            .into(),
                    );
                }
            }
            v => errs.push(format!("portal.auth.mode: unknown value {v:?}")),
        }
        if self.portal.auth.mode == AUTH_OTP && self.portal.auth.otp_lockout_failures == 0 {
            errs.push("portal.auth.otp_lockout_failures must be at least 1".into());
        }
        if self.portal.trust_proxy_headers && self.portal.trusted_proxies.is_empty() {
            errs.push(
                "portal.trust_proxy_headers requires portal.trusted_proxies (X-Forwarded-For is client-controlled otherwise)"
                    .into(),
            );
        }
        if let Err(e) = crate::portal::parse_nets(&self.portal.trusted_proxies) {
            errs.push(format!("portal.trusted_proxies: {e}"));
        }

        // (A listener that ignored a mistyped entry would be open to fewer
        // or, with none left, to all.)
        if let Err(e) = crate::portal::parse_nets(&self.outbound.allowed_clients) {
            errs.push(format!("outbound.allowed_clients: {e}"));
        }
        if self.outbound.enabled {
            if self.outbound.next_hop.addr.is_empty() {
                errs.push("outbound.next_hop.addr is required".into());
            }
            if self.outbound.allowed_clients.is_empty() {
                errs.push(
                    "outbound.allowed_clients must list the internal mail servers (open relay protection)".into(),
                );
            }
            if self.outbound.sender_domains.is_empty() {
                self.outbound.sender_domains = self.smtp.accepted_domains.clone();
            }
            for d in self.outbound.sender_domains.iter_mut() {
                *d = d.trim().to_lowercase();
            }
            if self.dlp.actions.encrypted.is_empty() {
                self.dlp.actions.encrypted = self.dlp.actions.uninspectable.clone();
            }
            let a = &self.dlp.actions;
            for (name, v) in [
                ("high", &a.high),
                ("medium", &a.medium),
                ("low", &a.low),
                ("uninspectable", &a.uninspectable),
                ("encrypted", &a.encrypted),
            ] {
                match v.as_str() {
                    ACTION_ALLOW | ACTION_NOTIFY | ACTION_HOLD | ACTION_BLOCK => {}
                    other => errs.push(format!("dlp.actions.{name}: unknown action {other:?}")),
                }
            }
            if self.dlp.notify_from.is_empty()
                && (self.dlp.notify_sender || !self.dlp.admins.is_empty())
            {
                errs.push("dlp.notify_from is required for notifications".into());
            }
            let any_hold = [&a.high, &a.medium, &a.low, &a.uninspectable, &a.encrypted]
                .iter()
                .any(|v| v.as_str() == ACTION_HOLD);
            if any_hold && self.dlp.admins.is_empty() {
                errs.push("dlp.admins is required when an action is \"hold\"".into());
            }
            if any_hold && self.portal.public_base_url.trim().is_empty() {
                self.warnings.push(
                    "portal.public_base_url is empty: the review links of held mail lead nowhere"
                        .into(),
                );
            }
        }

        if self.dkim.sign
            && (self.dkim.domain.is_empty()
                || self.dkim.selector.is_empty()
                || self.dkim.private_key_file.is_empty())
        {
            errs.push("dkim.sign requires domain, selector and private_key_file".into());
        }
        if self.arc.sign {
            if self.arc.domain.is_empty() {
                self.arc.domain = self.dkim.domain.clone();
            }
            if self.arc.selector.is_empty() {
                self.arc.selector = self.dkim.selector.clone();
            }
            if self.arc.private_key_file.is_empty() {
                self.arc.private_key_file = self.dkim.private_key_file.clone();
            }
            if self.arc.authserv_id.is_empty() {
                self.arc.authserv_id = self.smtp.hostname.clone();
            }
            if self.arc.domain.is_empty()
                || self.arc.selector.is_empty()
                || self.arc.private_key_file.is_empty()
            {
                errs.push("arc.sign requires domain, selector and private_key_file (or dkim.* to inherit from)".into());
            }
        }
        if self.upstream.require_tls {
            if !self.upstream.starttls {
                errs.push("upstream.require_tls needs upstream.starttls: true".into());
            }
            if self.upstream.insecure_skip_verify {
                errs.push(
                    "upstream.require_tls forbids upstream.insecure_skip_verify: true".into(),
                );
            }
        }
        if self.outbound.next_hop.require_tls {
            if !self.outbound.next_hop.starttls {
                errs.push(
                    "outbound.next_hop.require_tls needs outbound.next_hop.starttls: true".into(),
                );
            }
            if self.outbound.next_hop.insecure_skip_verify {
                errs.push(
                    "outbound.next_hop.require_tls forbids outbound.next_hop.insecure_skip_verify: true"
                        .into(),
                );
            }
        }
        // An analyzer can do without the internal API (it reads the object
        // store and answers through Redis), but not with encrypted objects.
        if self.queue.kind == "redis"
            && self.internal_api.advertise_url.is_empty()
            && !self.storage.encryption_key.is_empty()
        {
            self.warnings.push(
                "internal_api.advertise_url is empty: analysis jobs carry no content_url, and an analyzer cannot read the encrypted objects itself"
                    .into(),
            );
        }
        if !self.internal_api.advertise_url.is_empty() {
            let u = &self.internal_api.advertise_url;
            let ok = (u.starts_with("http://") || u.starts_with("https://"))
                && !u.contains(['?', '#', '@', ' ']);
            if !ok {
                errs.push(format!(
                    "internal_api.advertise_url {u:?} must be an http(s) URL without credentials, query or fragment"
                ));
            }
        }
        if self.outbound.enabled || !self.dlp.rules.is_empty() {
            let mut seen = std::collections::HashSet::new();
            for r in &self.dlp.rules {
                if r.id.trim().is_empty() {
                    errs.push("dlp.rules: every rule needs an id".into());
                } else if !seen.insert(r.id.as_str()) {
                    errs.push(format!("dlp.rules: duplicate id {:?}", r.id));
                }
                if r.pattern.is_empty() {
                    errs.push(format!("dlp.rules {:?}: pattern is required", r.id));
                }
            }
            if let Err(e) = crate::dlp::Scanner::new(self.dlp.scanner_options()) {
                errs.push(e);
            }
        }
        if !self.internal_api.listen.is_empty() && self.internal_api.token.len() < 16 {
            errs.push("internal_api.token must be at least 16 characters".into());
        }
        if !self.internal_api.admin_token.is_empty() && self.internal_api.admin_token.len() < 16 {
            errs.push("internal_api.admin_token must be at least 16 characters".into());
        }
        if !self.internal_api.admin_token.is_empty()
            && self.internal_api.admin_token == self.internal_api.token
        {
            errs.push("internal_api.admin_token must differ from internal_api.token".into());
        }
        for (key, v) in [
            (
                "outbound.max_concurrent_per_sender",
                self.outbound.max_concurrent_per_sender,
            ),
            ("dlp.scan_memory_mb", self.dlp.scan_memory_mb),
            ("dlp.parser_processes", self.dlp.parser_processes),
            ("dlp.parser_memory_mb", self.dlp.parser_memory_mb),
        ] {
            if v < 0 {
                errs.push(format!("{key} must not be negative"));
            }
        }
        if self.smtp.max_inflight_bytes <= 0 {
            errs.push("smtp.max_inflight_bytes must be positive".into());
        } else {
            let biggest = if self.outbound.enabled {
                self.smtp
                    .max_message_bytes
                    .max(self.outbound.max_message_bytes)
            } else {
                self.smtp.max_message_bytes
            };
            if self.smtp.max_inflight_bytes == Smtp::default().max_inflight_bytes {
                self.smtp.max_inflight_bytes = self.smtp.max_inflight_bytes.max(biggest);
            }
            if self.smtp.max_inflight_bytes < biggest {
                errs.push(format!(
                    "smtp.max_inflight_bytes ({}) must be at least the largest max_message_bytes ({biggest})",
                    self.smtp.max_inflight_bytes
                ));
            }
        }
        // Below 0 stands for the default, as for pgx; the pool never holds
        // more than its maximum.
        self.database.max_conns = self.database.max_conns.max(0);
        self.database.min_conns = self.database.min_conns.max(0);
        if self.database.max_conns > 0 && self.database.min_conns > self.database.max_conns {
            self.warnings.push(format!(
                "database.min_conns ({}) is more than database.max_conns ({1}); {1} is used",
                self.database.min_conns, self.database.max_conns
            ));
            self.database.min_conns = self.database.max_conns;
        }
        if self.analyzer.enabled {
            self.warnings.push(
                "analyzer.enabled is set but this build has no in-process analyzer; ignoring (use the external worker)".into(),
            );
        }
        if !self.webhook.url.is_empty() {
            if let Err(e) = crate::webhook::parse_url(&self.webhook.url) {
                errs.push(format!("webhook.url: {e}"));
            }
        }
        self.webhook.retries = self.webhook.retries.max(0);
        if self.analysis.max_attempts < 1 {
            self.analysis.max_attempts = 1;
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }
}

#[cfg(test)]
mod go_tests;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_needed_names_what_a_reload_does_not_apply() {
        let load = |s: &str| {
            load_str(&format!(
                "upstream: {{addr: 'mail:25'}}\ninternal_api: {{token: analyzer-token-0123456789}}\nsmtp:\n  accepted_domains: [example.com]\n{s}"
            ))
            .unwrap()
        };
        let old = load("");
        assert!(restart_needed(&old, &load("")).is_empty());
        let new = load(
            "  listen: ':2526'\n  read_timeout: 7s\nrewrite: {blocked_extensions: [exe]}\n\
             dlp: {dry_run: true, actions: {high: block}, exempt_senders: [a@example.com], \
             scan_internal: true, exempt_recipient_domains: [b.example], min_counts: {kr_mobile: 9}}\n",
        );
        assert_eq!(
            restart_needed(&old, &new),
            ["dlp.min_counts", "smtp.listen", "smtp.read_timeout"]
        );
    }

    /// Every name in the time zone data of Go 1.26 (`testdata/go-zones.txt`).
    #[test]
    fn every_zone_go_knows() {
        let names = include_str!("../testdata/go-zones.txt");
        assert_eq!(names.lines().count(), 598);
        for n in names.lines() {
            assert!(parse_timezone(n).is_ok(), "{n}");
        }
    }

    #[test]
    fn timezone_parsing() {
        use chrono::TimeZone;
        let fixed = |m: i32, l: &str| DisplayZone::Fixed(m, l.into());
        for (tz, want) in [
            ("", fixed(0, "UTC")),
            ("UTC", fixed(0, "UTC")),
            ("+09:00", fixed(540, "UTC+09:00")),
            ("+0900", fixed(540, "UTC+09:00")),
            ("+09", fixed(540, "UTC+09:00")),
            ("-0530", fixed(-330, "UTC-05:30")),
            ("-03:30", fixed(-210, "UTC-03:30")),
            ("+00:00", fixed(0, "UTC")),
            ("Asia/Seoul", DisplayZone::Iana(chrono_tz::Asia::Seoul)),
            (
                "Europe/Berlin",
                DisplayZone::Iana(chrono_tz::Europe::Berlin),
            ),
            (
                "America/New_York",
                DisplayZone::Iana(chrono_tz::America::New_York),
            ),
            // Links and old names, as in Go's zone list.
            ("US/Pacific", DisplayZone::Iana(chrono_tz::US::Pacific)),
            ("ROK", DisplayZone::Iana(chrono_tz::ROK)),
            (
                "Asia/Calcutta",
                DisplayZone::Iana(chrono_tz::Asia::Calcutta),
            ),
            ("Etc/GMT-9", DisplayZone::Iana(chrono_tz::Etc::GMTMinus9)),
        ] {
            assert_eq!(parse_timezone(tz).unwrap(), want, "{tz}");
        }
        for bad in [
            "KST",
            "Mars/Olympus",
            "europe/berlin ",
            "+9",
            "+090",
            "+09:0",
            "+25:00",
            "+09:60",
            "0900",
            "+0x:00",
            "+09:00:00",
        ] {
            assert!(parse_timezone(bad).is_err(), "{bad}");
        }
        // IANA zones resolve offset and abbreviation at the formatted
        // instant (DST), not once at startup.
        let winter = chrono::Utc.with_ymd_and_hms(2026, 1, 15, 12, 0, 0).unwrap();
        let summer = chrono::Utc.with_ymd_and_hms(2026, 7, 15, 12, 0, 0).unwrap();
        let berlin = parse_timezone("Europe/Berlin").unwrap();
        assert_eq!(berlin.format(winter), "2026-01-15 13:00 CET");
        assert_eq!(berlin.format(summer), "2026-07-15 14:00 CEST");
        let ny = parse_timezone("America/New_York").unwrap();
        assert_eq!(ny.format(winter), "2026-01-15 07:00 EST");
        assert_eq!(ny.format(summer), "2026-07-15 08:00 EDT");
        let seoul = parse_timezone("Asia/Seoul").unwrap();
        assert_eq!(seoul.format(summer), "2026-07-15 21:00 KST");
        assert_eq!(fixed(330, "").format(winter), "2026-01-15 17:30 +05:30");
        let mut cfg = load_str(
            "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n",
        )
        .unwrap();
        cfg.timezone = "+0900".into();
        assert!(cfg.validate().is_ok());
        cfg.timezone = "America/New_York".into();
        assert!(cfg.validate().is_ok());
        cfg.timezone = "Mars/Olympus".into();
        let e = cfg.validate().unwrap_err();
        assert!(e.contains("timezone"), "{e}");
    }

    #[test]
    fn partial_sections_keep_field_defaults() {
        let cfg = load_str(
            "smtp:\n  accepted_domains: [corp.test]\nupstream:\n  addr: 127.0.0.1:25\n\
             outbound:\n  enabled: true\n  allowed_clients: [10.0.0.5]\n  next_hop:\n    addr: 127.0.0.1:26\n\
             dkim:\n  verify_inbound: true\nspf:\n  verify_inbound: true\n\
             internal_api:\n  token: 0123456789abcdef0123\nredis:\n  db: 2\n\
             dlp:\n  notify_from: d@corp.test\n  admins: [a@corp.test]\n",
        )
        .unwrap();
        assert_eq!(cfg.outbound.max_message_bytes, 50 << 20);
        assert_eq!(cfg.outbound.listen, ":10025");
        assert!(cfg.dkim.strip_original);
        assert_eq!(cfg.spf.timeout, Duration::from_secs(10));
        assert_eq!(cfg.internal_api.listen, "127.0.0.1:8081");
        assert_eq!(cfg.redis.addr, "localhost:6379");
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(dur::parse("60s").unwrap(), Duration::from_secs(60));
        assert_eq!(dur::parse("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(dur::parse("72h").unwrap(), Duration::from_secs(72 * 3600));
        assert_eq!(dur::parse("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(dur::parse("0s").unwrap(), Duration::ZERO);
        assert_eq!(dur::parse("").unwrap(), Duration::ZERO);
        assert!(dur::parse("5x").is_err());
    }

    #[test]
    fn valid_minimal_config() {
        let cfg = load_str(
            "upstream:\n  addr: 127.0.0.1:25\nsmtp:\n  accepted_domains: [example.com]\ninternal_api:\n  token: 0123456789abcdef0123\n",
        )
        .expect("valid config");
        assert_eq!(cfg.smtp.accepted_domains, vec!["example.com".to_string()]);
        assert_eq!(cfg.smtp.max_connections_per_ip, 50); // default applied
        assert_eq!(cfg.dlp.actions.high, "hold"); // default applied
    }

    #[test]
    fn domain_normalised() {
        let cfg = load_str(
            "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [Example.COM]}\ninternal_api: {listen: ''}\n",
        )
        .unwrap();
        assert_eq!(cfg.smtp.accepted_domains[0], "example.com");
    }

    #[test]
    fn validation_failures() {
        let base = "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n";
        let secret = "x".repeat(32);
        let bad = vec![
            ("no upstream", "smtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n".to_string()),
            ("open relay", "upstream: {addr: 'mx:25'}\ninternal_api: {listen: ''}\n".to_string()),
            ("short secret", format!("{base}portal: {{auth: {{mode: otp, session_secret: short, otp_from: a@b.c}}}}\n")),
            ("otp without from", format!("{base}portal: {{auth: {{mode: otp, session_secret: {secret}}}}}\n")),
            ("header without name", format!("{base}portal: {{auth: {{mode: header}}, trusted_proxies: [10.0.0.1]}}\n")),
            ("header without proxies", format!("{base}portal: {{auth: {{mode: header, trusted_header: X-Email}}}}\n")),
            ("xff without proxies", format!("{base}portal: {{trust_proxy_headers: true}}\n")),
            ("bad proxy", format!("{base}portal: {{trusted_proxies: ['10.0.0.0/40']}}\n")),
            ("unknown auth mode", format!("{base}portal: {{auth: {{mode: magic}}}}\n")),
            ("weak api token", "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ':8081', token: x}\n".to_string()),
            ("require_tls without starttls", "upstream: {addr: 'mx:25', require_tls: true}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n".to_string()),
            ("require_tls insecure", "upstream: {addr: 'mx:25', starttls: true, require_tls: true, insecure_skip_verify: true}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n".to_string()),
        ];
        for (name, body) in bad {
            assert!(
                load_str(&body).is_err(),
                "{name}: expected validation error"
            );
        }
        // require_tls with verified starttls is valid.
        load_str("upstream: {addr: 'mx:25', starttls: true, require_tls: true}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n").expect("require_tls+starttls valid");
        // Header mode / XFF behind configured proxies is valid.
        let cfg = load_str(&format!("{base}portal: {{trust_proxy_headers: true, trusted_proxies: [10.0.0.0/8, '::1'], auth: {{mode: header, trusted_header: X-Email}}}}\n"))
            .expect("header mode behind trusted proxies");
        assert_eq!(cfg.portal.trusted_proxies.len(), 2);
        assert_eq!(cfg.portal.auth.otp_lockout_failures, 10);
    }

    const BASE: &str = "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\ninternal_api: {listen: ''}\n";

    #[test]
    fn http_connection_caps() {
        // Portal: 64 per client by default; the ops / internal API listener
        // is unlimited (0) by default. Both are known keys (no warning).
        let cfg = load_str(BASE).unwrap();
        assert_eq!(cfg.portal.max_connections_per_ip, 64);
        assert_eq!(cfg.internal_api.max_connections_per_ip, 0);
        let cfg = load_str(
            "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\n\
             portal: {max_connections_per_ip: 0}\ninternal_api: {listen: '', max_connections_per_ip: 500}\n",
        )
        .unwrap();
        assert_eq!(cfg.portal.max_connections_per_ip, 0);
        assert_eq!(cfg.internal_api.max_connections_per_ip, 500);
        assert!(
            !cfg.warnings
                .iter()
                .any(|w| w.contains("max_connections_per_ip")),
            "{:?}",
            cfg.warnings
        );
        assert!(load_str(&format!("{BASE}portal: {{max_connections_per_ip: -1}}\n")).is_err());
    }

    #[test]
    fn utf8_and_env_expansion() {
        std::env::set_var("SECMAIL_TEST_GW_ID", "게이트웨이-1");
        let cfg = load_str(&format!(
            "# 한국어 주석: 보안 메일 게이트웨이 ${{UNSET_SECMAIL_X}}\n{BASE}rewrite:\n  gateway_id: \"${{SECMAIL_TEST_GW_ID}}/본사\"\n\
             analysis:\n  notify_from: \"알림 <n@a.com>\"\n"
        ))
        .expect("non-ASCII config");
        assert_eq!(cfg.rewrite.gateway_id, "게이트웨이-1/본사");
        assert_eq!(cfg.analysis.notify_from, "알림 <n@a.com>");
    }

    /// The cases of Go TestExpandEnv.
    #[test]
    fn env_references() {
        std::env::set_var("SECMAIL_TEST_SET", "v$1");
        std::env::set_var("SECMAIL_TEST_EMPTY", "");
        for (input, want) in [
            ("a: ${SECMAIL_TEST_SET}", "a: v$1"),
            ("a: ${SECMAIL_TEST_EMPTY}.", "a: ."),
            ("a: ${SECMAIL_TEST_NONE:-x y}", "a: x y"),
            ("a: ${SECMAIL_TEST_NONE:-}", "a: "),
            ("a: ${SECMAIL_TEST_EMPTY:-d}", "a: d"),
            ("a: ${SECMAIL_TEST_SET:-d}", "a: v$1"),
            // Anything else keeps its "$".
            ("a: pa$word1", "a: pa$word1"),
            (
                "a: '\\$100 $$ $5 ${ ${} ${1} ${a b}'",
                "a: '\\$100 $$ $5 ${ ${} ${1} ${a b}'",
            ),
            ("a: ${ ${SECMAIL_TEST_SET}", "a: ${ v$1"),
            ("가: 나$다", "가: 나$다"),
            // Comments are not looked at, "#" in values is no comment.
            (
                "# ${SECMAIL_TEST_NONE}\na: 1 # ${SECMAIL_TEST_NONE}\n",
                "# ${SECMAIL_TEST_NONE}\na: 1 # ${SECMAIL_TEST_NONE}\n",
            ),
            ("a: 'x # ${SECMAIL_TEST_SET}'", "a: 'x # v$1'"),
            ("a: \"x \\\" # ${SECMAIL_TEST_SET}\"", "a: \"x \\\" # v$1\""),
            (
                "a: it's # ${SECMAIL_TEST_NONE}",
                "a: it's # ${SECMAIL_TEST_NONE}",
            ),
            (
                "a: |\n  # ${SECMAIL_TEST_SET}\nb: 1 # ${SECMAIL_TEST_NONE}",
                "a: |\n  # v$1\nb: 1 # ${SECMAIL_TEST_NONE}",
            ),
            ("a: x#${SECMAIL_TEST_SET}", "a: x#v$1"),
        ] {
            assert_eq!(expand_env(input).as_deref(), Ok(want), "{input}");
        }
        let e =
            expand_env("a: ${SECMAIL_TEST_NONE}\nb: ${SECMAIL_TEST_NONE2} ${SECMAIL_TEST_NONE}")
                .unwrap_err();
        assert!(
            e.contains("not set: SECMAIL_TEST_NONE, SECMAIL_TEST_NONE2 ("),
            "{e}"
        );
    }

    #[test]
    fn zero_and_negative_values() {
        let otp = "mode: otp, session_secret: 0123456789abcdef0123456789abcdef, otp_from: a@b.c";
        for (bad, want) in [
            (
                "analysis: {janitor_interval: 0s}",
                "analysis.janitor_interval must be positive",
            ),
            (
                "analysis: {timeout: 0s}",
                "analysis.timeout must be positive",
            ),
            ("dlp: {hold_ttl: 0s}", "dlp.hold_ttl must be positive"),
            ("portal: {link_ttl: 0s}", "portal.link_ttl must be positive"),
            (
                "portal: {ticket_ttl: 0s}",
                "portal.ticket_ttl must be positive",
            ),
            (
                "portal: {rate_limit_burst: 0}",
                "portal.rate_limit_burst must be positive",
            ),
            ("analysis: {janitor_interval: -1m}", "duration"),
            (
                "smtp: {accepted_domains: [a.com], max_line_length: -1}",
                "smtp.max_line_length must not be negative",
            ),
            (
                "smtp: {accepted_domains: [a.com], max_message_bytes: 0}",
                "smtp.max_message_bytes must be positive",
            ),
        ]
        .into_iter()
        .map(|(b, w)| (b.to_string(), w))
        .chain([
            (
                format!("portal: {{auth: {{{otp}, otp_ttl: 0s}}}}"),
                "portal.auth.otp_ttl must be positive",
            ),
            (
                format!("portal: {{auth: {{{otp}, session_ttl: 0s}}}}"),
                "portal.auth.session_ttl must be positive",
            ),
        ]) {
            let body = format!(
                "upstream: {{addr: 'mx:25'}}\ninternal_api: {{listen: ''}}\n{}{bad}\n",
                if bad.starts_with("smtp:") {
                    ""
                } else {
                    "smtp: {accepted_domains: [a.com]}\n"
                }
            );
            let e = load_str(&body).unwrap_err();
            assert!(e.contains(want), "{bad}: {e}");
        }
        // Zero means unlimited, off or the default here.
        load_str(&format!(
            "{BASE}analysis: {{verdict_reuse_window: 0s, audit_retention: 0s}}\nspf: {{timeout: 0s}}\n\
             portal: {{rate_limit_rps: 0, rate_limit_burst: 0, auth: {{otp_ttl: 0s}}}}\n"
        ))
        .unwrap();
    }

    #[test]
    fn storage_type_and_dir() {
        let cfg = load_str(&format!(
            "{BASE}storage: {{type: fs, fs: {{dir: /var/lib/x}}}}\n"
        ))
        .unwrap();
        assert_eq!(cfg.storage.dir(), "/var/lib/x");
        assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
        // Legacy alias.
        let cfg = load_str(&format!("{BASE}storage: {{dir: /srv/obj}}\n")).unwrap();
        assert_eq!(cfg.storage.dir(), "/srv/obj");
        // Default: relative, with a warning.
        let cfg = load_str(BASE).unwrap();
        assert_eq!(cfg.storage.dir(), DEFAULT_STORAGE_DIR);
        assert!(cfg.warnings.iter().any(|w| w.contains("storage.fs.dir")));
        let cfg = load_str(&format!(
            "{BASE}storage:\n  type: s3\n  s3: {{endpoint: 'minio:9000', region: r, bucket: b, access_key: a, secret_key: 012, use_ssl: yes}}\n"
        ))
        .unwrap();
        assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
        let s3 = &cfg.storage.s3;
        assert_eq!(
            (s3.endpoint.as_str(), s3.secret_key.as_str()),
            ("minio:9000", "012")
        );
        assert!(s3.use_ssl);
        let e = load_str(&format!("{BASE}storage: {{type: s3, s3: {{bucket: b}}}}\n")).unwrap_err();
        assert!(e.contains("storage.s3.endpoint is required"), "{e}");
        assert!(load_str(&format!("{BASE}storage: {{type: gcs}}\n")).is_err());
    }

    #[test]
    fn dlp_tools_are_configured() {
        let cfg = load_str(&format!(
            "{BASE}dlp:\n  parser_processes: 2\n  parser_memory_mb: 300\n  parser_timeout: 5s\n  sevenzip_command: none\n  ocr:\n    enabled: true\n    command: /opt/t\n    languages: eng\n    psm: 6\n    max_images: 3\n    min_pixels: 7\n    timeout: 2s\n    total_timeout: 9s\n    concurrency: 1\n    max_processes: 5\n    heif_command: none\n    pdf_render_command: /opt/r\n    pdf_text_command: /opt/x\n    pdf_max_pages: 4\n    pdf_scale_to: 900\n"
        ))
        .unwrap();
        assert!(
            !cfg.warnings.iter().any(|w| w.contains("dlp")),
            "{:?}",
            cfg.warnings
        );
        let o = cfg.dlp.scanner_options();
        assert_eq!(
            format!("{:?} {:?} {}", o.parsers, o.ocr, o.sevenzip_command),
            "ParserLimits { processes: 2, memory_mb: 300, timeout: 5s } OcrOptions { enabled: true, \
             command: \"/opt/t\", languages: \"eng\", psm: 6, max_images: 3, min_pixels: 7, \
             max_pixels: 0, timeout: 2s, total_timeout: 9s, concurrency: 1, max_processes: 5, \
             convert: ConverterOptions { heif_command: \"none\", pdf_render_command: \"/opt/r\", \
             pdf_text_command: \"/opt/x\", scale_to: 900, max_pages: 4 } } none"
        );
        let d = load_str(BASE).unwrap().dlp.scanner_options();
        let default = crate::dlp::OcrOptions::default();
        assert_eq!(d.ocr.total_timeout, default.total_timeout);
        assert_eq!((d.parsers.processes, d.parsers.timeout.as_secs()), (4, 30));
    }

    #[test]
    fn unknown_keys_are_warned_not_fatal() {
        let cfg = load_str(&format!(
            "{BASE}dlp:\n  bogus: 7z\n  ocr: {{enabled: true, bogus: 1}}\nbogus_top: 1\n"
        ))
        .unwrap();
        for k in ["dlp.bogus", "dlp.ocr.bogus", "bogus_top"] {
            assert!(
                cfg.warnings.iter().any(|w| w.contains(k)),
                "{k}: {:?}",
                cfg.warnings
            );
        }
    }

    #[test]
    fn redis_queue_and_analyzer_endpoints() {
        let tok = "internal_api: {listen: ':8081', token: 0123456789abcdef0123";
        let base =
            "upstream: {addr: 'mx:25'}\nsmtp: {accepted_domains: [a.com]}\nqueue: {type: redis}\n";
        // An analyzer that reads the object store needs no internal API.
        let advertised = |c: Config| c.warnings.iter().all(|w| !w.contains("advertise_url"));
        assert!(advertised(load_str(&format!("{base}{tok}}}\n")).unwrap()));
        load_str(&format!(
            "{base}internal_api: {{listen: ''}}\nredis: {{addr: ''}}\n"
        ))
        .unwrap();
        let key = "0".repeat(64);
        let enc = format!("{base}{tok}}}\nstorage: {{encryption_key: '{key}'}}\n");
        assert!(!advertised(load_str(&enc).unwrap()));
        let e = load_str(&format!("{base}{tok}, advertise_url: 'ftp://s'}}\n")).unwrap_err();
        assert!(e.contains("advertise_url"), "{e}");
        let cfg = load_str(&format!(
            "{base}{tok}, advertise_url: 'http://secmail:8081/'}}\n"
        ))
        .unwrap();
        assert_eq!(cfg.internal_api.advertise_url, "http://secmail:8081");
    }

    #[test]
    fn next_hop_tls_combination() {
        let ob = "outbound: {enabled: true, allowed_clients: [10.0.0.1], next_hop: {addr: 'n:25'";
        let dlp = "dlp: {notify_from: d@a.com, admins: [s@a.com]}\n";
        assert!(load_str(&format!(
            "{BASE}{dlp}{ob}, starttls: true, require_tls: true, insecure_skip_verify: true}}}}\n"
        ))
        .is_err());
        assert!(load_str(&format!("{BASE}{dlp}{ob}, require_tls: true}}}}\n")).is_err());
        load_str(&format!(
            "{BASE}{dlp}{ob}, starttls: true, require_tls: true}}}}\n"
        ))
        .expect("verified TLS");
    }

    #[test]
    fn dlp_policy_keys_are_wired() {
        let ob =
            "outbound: {enabled: true, allowed_clients: [10.0.0.1], next_hop: {addr: 'n:25'}}\n";
        let cfg = load_str(&format!(
            "{BASE}{ob}dlp:\n  notify_from: d@a.com\n  admins: [s@a.com]\n  scan_attachments: false\n  scan_timeout: 15s\n  scan_memory_mb: 64\n  disabled: [jwt]\n\
             \x20 min_counts: {{kr_mobile: 3}}\n  combine_pii: false\n  combine_min_pii: 3\n  combine_bulk: 50\n\
             \x20 rules:\n    - id: codename\n      name: 프로젝트 코드명\n      pattern: 'PRJ-(ORION-\\d{{3}})'\n      severity: high\n"
        ))
        .unwrap();
        let o = cfg.dlp.scanner_options();
        assert!(!o.scan_attachments && !o.combine_pii);
        assert_eq!(o.scan_timeout, Duration::from_secs(15));
        assert_eq!(o.scan_memory, 64 << 20);
        assert_eq!((o.combine_min_pii, o.combine_bulk), (3, 50));
        assert_eq!(o.disabled, vec!["jwt".to_string()]);
        assert_eq!(o.min_counts["kr_mobile"], 3);
        let sc = crate::dlp::Scanner::new(o).unwrap();
        let f = sc.scan_text("x", "PRJ-ORION-123");
        assert!(
            f.iter()
                .any(|f| f.detector == "codename" && f.name == "프로젝트 코드명"),
            "{f:?}"
        );
        // Defaults: combine on, attachments scanned.
        let d = Dlp::default().scanner_options();
        assert!(d.scan_attachments && d.combine_pii);
        assert_eq!(d.scan_timeout, Duration::from_secs(105));
        // Bad rules are configuration errors.
        for bad in [
            "rules: [{id: r, pattern: '(', severity: high}]",
            "rules: [{id: r, pattern: 'x', severity: urgent}]",
            "rules: [{pattern: 'x', severity: high}]",
            "rules: [{id: r, pattern: 'x', severity: high}, {id: r, pattern: 'y', severity: low}]",
        ] {
            assert!(
                load_str(&format!(
                    "{BASE}{ob}dlp: {{notify_from: d@a.com, admins: [s@a.com], {bad}}}\n"
                ))
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn runtime_keys_are_validated_or_rejected() {
        // Defaults.
        let cfg = load_str(BASE).unwrap();
        assert_eq!(cfg.smtp.max_inflight_bytes, 512 << 20);
        assert_eq!(cfg.portal.ticket_ttl, Duration::from_secs(60));
        assert_eq!(cfg.smtp.session_timeout, Duration::from_secs(30 * 60));
        assert_eq!(cfg.smtp.data_timeout, Duration::from_secs(10 * 60));
        assert_eq!((cfg.database.min_conns, cfg.database.max_conns), (2, 20));
        assert_eq!(
            cfg.analysis.verdict_reuse_window,
            Duration::from_secs(24 * 3600)
        );

        let cfg = load_str(&format!(
            "{BASE}webhook: {{url: 'https://siem.test/hook', secret: s, retries: 2, backoff: 2s, timeout: 3s}}\n\
             database: {{min_conns: 5, max_conns: 10, conn_max_lifetime: 10m}}\n\
             analysis: {{verdict_reuse_window: 1h}}\ndlp: {{scan_internal: true}}\n"
        ))
        .unwrap();
        assert_eq!(cfg.webhook.retries, 2);
        assert_eq!(cfg.database.conn_max_lifetime, Duration::from_secs(600));
        assert_eq!(cfg.analysis.verdict_reuse_window, Duration::from_secs(3600));
        assert!(cfg.dlp.scan_internal);
        assert!(crate::webhook::from_config(&cfg.webhook).is_some());

        // What Go accepts is no error here either.
        let cfg = load_str(&format!(
            "{BASE}portal: {{ticket_ttl: 5m}}\nredis: {{pool_size: 20}}\n\
             database: {{min_conns: 30, max_conns: 10}}\nwebhook: {{url: 'http://u:p@x/', retries: -1}}\n\
             analyzer: {{enabled: true, yara_dir: /x}}\ntimezone: Local\n"
        ))
        .unwrap();
        assert_eq!(cfg.portal.ticket_ttl, Duration::from_secs(300));
        assert_eq!((cfg.database.min_conns, cfg.webhook.retries), (10, 0));
        assert!(cfg.warnings.iter().any(|w| w.contains("analyzer.enabled")));
        for (key, want) in [("max_session_duration", 0), ("session_timeout", 0)] {
            let y = format!("upstream: {{addr: 'mx:25'}}\ninternal_api: {{listen: ''}}\nsmtp: {{accepted_domains: [a.com], {key}: 0s, max_message_bytes: 1073741824}}\n");
            let cfg = load_str(&y).unwrap();
            assert_eq!(cfg.smtp.session_timeout, Duration::from_secs(want));
            assert_eq!(cfg.smtp.max_inflight_bytes, 1 << 30);
            assert!(
                !cfg.warnings.iter().any(|w| w.contains(key)),
                "{:?}",
                cfg.warnings
            );
        }

        for (bad, want) in [
            ("analysis: {audit_retention: 5x}", "analysis.audit_retention"),
            ("outbound: {allowed_clients: [10.0.0.300]}", "outbound.allowed_clients: invalid IP address"),
            ("webhook: {url: 'ftp://x'}", "webhook.url"),
            ("smtp: {accepted_domains: [a.com]}\ndlp: {parser_processes: -1}", "dlp.parser_processes must not be negative"),
            ("smtp: {accepted_domains: [a.com]}\ndlp: {parser_memory_mb: -1}", "dlp.parser_memory_mb must not be negative"),
            ("smtp: {accepted_domains: [a.com]}\ndlp: {scan_memory_mb: -1}", "dlp.scan_memory_mb must not be negative"),
            ("smtp: {accepted_domains: [a.com]}\noutbound: {max_concurrent_per_sender: -1}", "outbound.max_concurrent_per_sender must not be negative"),
            ("smtp: {accepted_domains: [a.com], max_inflight_bytes: 0}", "smtp.max_inflight_bytes must be positive"),
            (
                "smtp: {accepted_domains: [a.com], max_message_bytes: 1000, max_inflight_bytes: 999}",
                "must be at least the largest max_message_bytes (1000)",
            ),
        ] {
            let body = format!("upstream: {{addr: 'mx:25'}}\ninternal_api: {{listen: ''}}\n{}{bad}\n",
                if bad.starts_with("smtp:") { "" } else { "smtp: {accepted_domains: [a.com]}\n" });
            let e = load_str(&body).unwrap_err();
            assert!(e.contains(want), "{bad}: {e}");
        }
        // The outbound limit counts too when the outbound listener is on.
        let e = load_str(
            "upstream: {addr: 'mx:25'}\ninternal_api: {listen: ''}\n\
             smtp: {accepted_domains: [a.com], max_message_bytes: 100, max_inflight_bytes: 1000}\n\
             dlp: {notify_from: d@a.com, admins: [s@a.com]}\n\
             outbound: {enabled: true, max_message_bytes: 2000, allowed_clients: [10.0.0.1], next_hop: {addr: 'n:25'}}\n",
        )
        .unwrap_err();
        assert!(e.contains("largest max_message_bytes (2000)"), "{e}");
    }

    /// Go TestExampleConfigLoads.
    #[test]
    fn shipped_configs_validate() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        let vars = [
            ("${SECMAIL_INTERNAL_TOKEN}", "0123456789abcdef0123456789"),
            ("${SECMAIL_ADMIN_TOKEN}", "fedcba9876543210fedcba9876"),
            (
                "${SECMAIL_SESSION_SECRET}",
                "s3cr3t-s3cr3t-s3cr3t-s3cr3t-s3cr3t-xx",
            ),
            ("${SECMAIL_DATABASE_DSN}", "postgres://u:p@db/secmail"),
            ("${SECMAIL_STORAGE_KEY}", ""),
            ("${SECMAIL_S3_ACCESS_KEY}", "ak"),
            ("${SECMAIL_S3_SECRET_KEY}", "sk"),
            ("${S3_ACCESS_KEY}", "ak"),
            ("${S3_SECRET_KEY}", "sk"),
            ("${SECMAIL_REDIS_PASSWORD}", "pw"),
            ("${MAIL_DOMAIN}", "example.com"),
            ("${PORTAL_BASE_URL}", "https://mail.example.com"),
            ("${MAIL_TIMEZONE}", "Asia/Seoul"),
            ("${MAIL_CONTAINER_IP}", "172.29.0.10"),
        ];
        for f in [
            "config.example.yaml",
            "deploy/config.docker.yaml",
            "deploy/config.postfix.yaml",
        ] {
            let mut raw = std::fs::read_to_string(format!("{root}/{f}")).unwrap();
            for (k, v) in vars {
                raw = raw.replace(k, v);
            }
            let cfg = load_str(&raw).unwrap_or_else(|e| panic!("{f}: {e}"));
            assert_eq!(cfg.portal.auth.mode, AUTH_OTP, "{f}");
            // (The DLP keys not read yet are the DLP module's.)
            let w: Vec<_> = cfg
                .warnings
                .iter()
                .filter(|w| !w.contains(" dlp."))
                .collect();
            assert!(w.is_empty(), "{f}: {w:?}");
        }
    }
}
