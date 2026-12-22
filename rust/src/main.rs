//! secmail binary entry point (Rust port).
//!
//! Subcommands:
//!   secmail validate-config -config config.yaml   check config, exit
//!   secmail                 -config config.yaml   run the gateway

use std::sync::Arc;
use std::time::Duration;

use secmail::arc::Sealer;
use secmail::config::{self, Config};
use secmail::dns::Resolver;
use secmail::gateway::{Backend, BackendOptions};
use secmail::http::{ops_router, AppState};
use secmail::metrics::Metrics;
use secmail::processor::{AuthOptions, InboundProcessor, Options as ProcOptions};
use secmail::smtpclient::Options as SmtpOptions;

fn main() {
    // The parsers of DLP run in children of this program.
    secmail::dlp::run_child();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("validate-config") {
        std::process::exit(match validate_config(&args[2..]) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                1
            }
        });
    }

    let cfg_path = flag(&args, "-config").unwrap_or_else(|| "config.yaml".to_string());
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    if let Err(e) = rt.block_on(run(&cfg_path)) {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}

/// Finds `-flag value` in argv.
fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn validate_config(args: &[String]) -> Result<(), String> {
    let path = flag(args, "-config").unwrap_or_else(|| "config.yaml".to_string());
    let cfg = config::load(&path)?;
    for w in &cfg.warnings {
        eprintln!("warning: {w}");
    }
    println!("{path}: OK");
    Ok(())
}

/// The scanner of outgoing mail, and what it works with for the log.
fn dlp_scanner(cfg: &Config, metrics: &Metrics) -> Result<Arc<secmail::dlp::Scanner>, String> {
    let n = secmail::dlp::remove_stale_temp();
    if n > 0 {
        tracing::warn!(
            directories = n,
            "removed attachments a crashed process left in the temporary directory"
        );
    }
    let mut opts = cfg.dlp.scanner_options();
    if opts.ocr.enabled {
        opts.ocr.check().map_err(|e| format!("dlp.ocr: {e}"))?;
        let languages = &cfg.dlp.ocr.languages;
        tracing::info!(engine = "tesseract", languages = %languages, "dlp OCR enabled");
    }
    opts.timer = Some(metrics.external_tool_seconds.clone());
    let scanner = secmail::dlp::Scanner::new(opts).map_err(|e| format!("dlp: {e}"))?;
    let s = scanner.setup();
    tracing::info!(
        system_memory_mb = s.system_memory_mb,
        scan_memory_mb = s.scan_memory_mb,
        parser_processes = s.parsers.processes,
        parser_memory_mb = s.parsers.memory_mb,
        parser_timeout = ?s.parsers.timeout,
        "dlp limits"
    );
    tracing::info!(
        heif = %s.heif,
        pdf_render = %s.pdf_render,
        pdf_text = %s.pdf_text,
        archive_7z = %s.archive_7z,
        "dlp converters"
    );
    Ok(Arc::new(scanner))
}

/// Normalizes a listen spec like ":2525" to a bindable address.
fn bind_addr(listen: &str) -> String {
    if let Some(rest) = listen.strip_prefix(':') {
        format!("0.0.0.0:{rest}")
    } else {
        listen.to_string()
    }
}

fn smtp_opts(u: &config::Upstream, default_helo: &str) -> SmtpOptions {
    SmtpOptions {
        addr: u.addr.clone(),
        helo_name: if u.helo_name.is_empty() {
            default_helo.to_string()
        } else {
            u.helo_name.clone()
        },
        timeout: u.timeout,
        starttls: u.starttls,
        require_tls: u.require_tls,
        insecure_skip_verify: u.insecure_skip_verify,
    }
}

/// Connection/session limits shared by the inbound and outbound listeners
/// (`budget`: the global in-flight message bytes, one for both).
fn limits(cfg: &Config, budget: &secmail::gateway::ByteBudget) -> BackendOptions {
    let n = |v: i32| usize::try_from(v).unwrap_or(0);
    BackendOptions {
        read_timeout: cfg.smtp.read_timeout,
        write_timeout: cfg.smtp.write_timeout,
        max_connections: n(cfg.smtp.max_connections),
        max_connections_per_ip: n(cfg.smtp.max_connections_per_ip),
        max_recipients: n(cfg.smtp.max_recipients),
        max_line_length: n(cfg.smtp.max_line_length),
        session_timeout: cfg.smtp.session_timeout,
        data_timeout: cfg.smtp.data_timeout,
        max_concurrent_data: n(cfg.smtp.max_concurrent_data),
        max_data_per_ip: n(cfg.smtp.max_data_per_ip),
        inflight: Some(budget.clone()),
        ..Default::default()
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("odd length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// The DLP hold reviewer for the portal and the internal API: relays released
/// holds to the next hop and, with a notifier, tells the sender the outcome.
fn hold_reviewer(
    store: &Arc<dyn secmail::store::Store>,
    storage: &Arc<dyn secmail::storage::Storage>,
    next_hop: &SmtpOptions,
    notifier: &Option<Arc<secmail::notify::Notifier>>,
    metrics: &Arc<Metrics>,
) -> Arc<dyn secmail::portal::HoldReviewer> {
    let base: Arc<dyn secmail::portal::HoldReviewer> = Arc::new(
        secmail::janitor::RelayHoldReviewer::new(store.clone(), storage.clone(), next_hop.clone())
            .with_metrics(metrics.clone()),
    );
    match notifier {
        Some(n) => Arc::new(secmail::notify::NotifyingHoldReviewer::new(
            base,
            store.clone(),
            n.clone(),
        )),
        None => base,
    }
}

/// Exports the NotAfter of the certificate `component` currently serves.
fn cert_expiry_hook(metrics: &Arc<Metrics>, component: &'static str) -> secmail::tls::OnCertLoad {
    let m = metrics.clone();
    Arc::new(move |not_after| match not_after {
        Some(t) => m.set_cert_expiry(component, t),
        None => eprintln!("tls: {component}: could not read the certificate's expiry"),
    })
}

/// Builds the Redis URL from host:port (or a full redis:// URL) plus auth/db.
/// The password is percent-encoded so characters like '@', ':' or '/' in it
/// cannot change the host the client connects to.
fn redis_url(r: &config::Redis) -> String {
    if r.addr.starts_with("redis://") || r.addr.starts_with("rediss://") {
        return r.addr.clone();
    }
    let auth = if r.password.is_empty() {
        String::new()
    } else {
        format!(":{}@", percent_encode(&r.password))
    };
    format!("redis://{auth}{}/{}", r.addr, r.db)
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Applies the reloadable settings of the config file on every SIGHUP (the
/// DLP policy and the blocked extensions; see config.example.yaml). A file
/// that is invalid changes nothing.
#[cfg(unix)]
async fn reload_on_hangup(
    mut hup: tokio::signal::unix::Signal,
    cfg_path: String,
    running: Config,
    service: Arc<secmail::service::Service>,
    outbound: Option<Arc<secmail::outbound::Service>>,
) {
    while hup.recv().await.is_some() {
        let new = match config::load(&cfg_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: config reload failed; keeping current policy: {e}");
                continue;
            }
        };
        for w in &new.warnings {
            eprintln!("config warning: {w}");
        }
        service.set_blocked_extensions(&new.rewrite.blocked_extensions);
        if let Some(o) = &outbound {
            o.reload_policy(secmail::outbound::Policy::from_config(&new.dlp));
        }
        let changed = config::restart_needed(&running, &new);
        if !changed.is_empty() {
            eprintln!(
                "config warning: changed settings need a restart to take effect: {}",
                changed.join(", ")
            );
        }
        eprintln!("config reloaded (dynamic DLP policy) from {cfg_path}");
    }
}

async fn run(cfg_path: &str) -> Result<(), String> {
    // From here on a SIGHUP does not end the process; one that arrives while
    // it starts is handled once it runs.
    #[cfg(unix)]
    let hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("signal handler: {e}"))?;
    let cfg: Config = config::load(cfg_path)?;
    for w in &cfg.warnings {
        eprintln!("config warning: {w}");
    }
    let metrics = Arc::new(Metrics::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let upstream = smtp_opts(&cfg.upstream, &cfg.smtp.hostname);

    // ---- persistence ----
    let store: Arc<dyn secmail::store::Store> = if cfg.database.kind == "postgres" {
        let pg = secmail::store::postgres::Postgres::connect_with(
            &cfg.database.dsn,
            secmail::store::postgres::PoolOptions {
                max_conns: cfg.database.max_conns.max(1) as usize,
                min_conns: cfg.database.min_conns.max(0) as usize,
                max_lifetime: Some(cfg.database.conn_max_lifetime),
            },
        )
        .await?;
        eprintln!("store: postgres (migrations applied)");
        Arc::new(pg)
    } else {
        eprintln!("store: in-memory (data is lost on restart)");
        Arc::new(secmail::store::Memory::new())
    };
    let mut storage: Arc<dyn secmail::storage::Storage> = Arc::new(
        secmail::storage::Fs::new(cfg.storage.dir())
            .await
            .map_err(|e| e.to_string())?,
    );
    eprintln!("storage: fs {}", cfg.storage.dir());
    if !cfg.storage.encryption_key.is_empty() {
        let key = hex_decode(&cfg.storage.encryption_key)
            .map_err(|e| format!("storage.encryption_key: {e}"))?;
        storage =
            Arc::new(secmail::storage::Encrypted::new(storage, &key).map_err(|e| e.to_string())?);
        eprintln!("attachment at-rest encryption enabled (AES-256-GCM)");
    }

    // ---- security event webhook (MALICIOUS verdicts, DLP decisions) ----
    let webhook = secmail::webhook::from_config(&cfg.webhook).map(|n| {
        Arc::new(n.with_dropped_counter(metrics.webhook_dropped.with_label_values(&["queue_full"])))
    });
    if webhook.is_some() {
        // The path/query may carry a token: only scheme and host are logged.
        eprintln!(
            "webhook enabled: {}",
            secmail::webhook::redacted_url(&cfg.webhook.url)
        );
    }

    // ---- analysis queue ----
    let verdicts = Arc::new(
        secmail::janitor::VerdictHandler::new(store.clone(), metrics.clone())
            .with_webhook(webhook.clone())
            .with_notifier_opt(
                cfg.analysis.notify_recipients && !cfg.analysis.notify_from.is_empty(),
                || {
                    Arc::new(secmail::janitor::SmtpMailer::new(
                        upstream.clone(),
                        &cfg.analysis.notify_from,
                        "보안 메일 게이트웨이",
                    ))
                },
            ),
    );
    let queue: Arc<dyn secmail::queue::Queue> = if cfg.queue.kind == "redis" {
        let rq = Arc::new(
            secmail::redisq::RedisQueue::connect(&redis_url(&cfg.redis), &cfg.queue.key_prefix)
                .await?,
        );
        let (c, h, sd) = (rq.clone(), verdicts.clone(), shutdown_rx.clone());
        tokio::spawn(async move { c.consume_results(h.as_ref(), sd).await });
        eprintln!(
            "queue: redis {} (verdict consumer started)",
            secmail::redisq::redact_url(&cfg.redis.addr)
        );
        rq
    } else {
        eprintln!("queue: in-memory (verdicts arrive via the internal API)");
        Arc::new(secmail::queue::Memory::new())
    };

    // ---- background janitor ----
    let audit_retention = match cfg.analysis.audit_retention.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            Some(config::dur::parse(s).map_err(|e| format!("analysis.audit_retention: {e}"))?)
        }
        _ => None,
    };
    let tz = config::parse_timezone(&cfg.timezone)?;
    // DLP notices (detections, hold review links, expiries) only exist with
    // the outbound listener.
    let notifier: Option<Arc<secmail::notify::Notifier>> = if cfg.outbound.enabled {
        secmail::notify::Notifier::smtp(
            upstream.clone(),
            secmail::notify::Options {
                admins: cfg.dlp.admins.clone(),
                from: cfg.dlp.notify_from.clone(),
                notify_sender: cfg.dlp.notify_sender,
                own_domains: if cfg.outbound.sender_domains.is_empty() {
                    cfg.smtp.accepted_domains.clone()
                } else {
                    cfg.outbound.sender_domains.clone()
                },
                public_base_url: cfg.portal.public_base_url.clone(),
                tz: tz.clone(),
            },
        )
        .map(Arc::new)
    } else {
        None
    };
    tokio::spawn(
        secmail::janitor::Janitor {
            store: store.clone(),
            storage: storage.clone(),
            queue: queue.clone(),
            analysis_timeout: cfg.analysis.timeout,
            max_attempts: cfg.analysis.max_attempts,
            audit_retention,
            advertise_url: cfg.internal_api.advertise_url.clone(),
            hold_notifier: notifier.clone(),
            metrics: Some(metrics.clone()),
        }
        .run(cfg.analysis.janitor_interval, shutdown_rx.clone()),
    );

    // ---- inbound quarantine ----
    let service = Arc::new(
        secmail::service::Service::new(
            store.clone(),
            storage.clone(),
            queue.clone(),
            metrics.clone(),
            cfg.portal.public_base_url.clone(),
            cfg.portal.link_ttl,
            cfg.rewrite.gateway_id.clone(),
            &cfg.rewrite.blocked_extensions,
        )
        .with_advertise_url(&cfg.internal_api.advertise_url)
        .with_verdict_reuse(cfg.analysis.verdict_reuse_window)
        .with_verdict_handler(verdicts.clone())
        .with_rewrite(secmail::mimetree::Options {
            keep_inline_images: cfg.rewrite.keep_inline_images,
            signed_passthrough: cfg.rewrite.signed_policy == config::POLICY_PASSTHROUGH,
            encrypted_reject: cfg.rewrite.encrypted_policy == config::POLICY_REJECT,
        }),
    );

    // ---- inbound authentication ----
    let resolver: Arc<dyn Resolver> = Arc::new(secmail::dns::Hickory::new());
    let auth = AuthOptions {
        spf: cfg.spf.verify_inbound.then(|| {
            Arc::new(secmail::spf::Checker::new(
                resolver.clone(),
                cfg.spf.timeout,
            )) as Arc<dyn secmail::spf::Check>
        }),
        dkim: cfg.dkim.verify_inbound.then(|| resolver.clone()),
        arc: cfg.arc.sign.then(|| resolver.clone()),
        dmarc: cfg.dmarc.verify_inbound.then(|| {
            Arc::new(secmail::dmarc::Evaluator::new(
                resolver.clone(),
                cfg.dmarc.timeout,
            ))
        }),
        enforce_dmarc: cfg.dmarc.enforce,
    };
    let signer = if cfg.dkim.sign {
        let pem = std::fs::read_to_string(&cfg.dkim.private_key_file)
            .map_err(|e| format!("dkim key: {e}"))?;
        Some(Arc::new(secmail::dkim::Signer::load(
            &cfg.dkim.domain,
            &cfg.dkim.selector,
            &pem,
        )?))
    } else {
        None
    };
    let arc = if cfg.arc.sign {
        let pem = std::fs::read_to_string(&cfg.arc.private_key_file)
            .map_err(|e| format!("arc key: {e}"))?;
        Some(Arc::new(Sealer::load(
            &cfg.arc.domain,
            &cfg.arc.selector,
            &cfg.arc.authserv_id,
            &pem,
        )?))
    } else {
        None
    };
    let processor = Arc::new(InboundProcessor::with_options(
        Some(service.clone()),
        arc,
        ProcOptions {
            hostname: cfg.smtp.hostname.clone(),
            auth,
            strip_original_dkim: cfg.dkim.strip_original,
            signer,
            metrics: Some(metrics.clone()),
        },
    ));

    // ---- optional inbound protections ----
    let mut greylist: Option<Arc<dyn secmail::gateway::Greylister>> = None;
    if cfg.greylist.enabled {
        let gl = Arc::new(
            secmail::greylist::Greylist::new(cfg.greylist.delay, cfg.greylist.expiry)
                .with_full_counter(metrics.greylist_full.clone()),
        );
        let sweep = gl.clone();
        tokio::spawn(async move {
            // Every 5 minutes, so expired entries do not hold table space
            // (allow() also drops a client's own expired entries lazily).
            let mut t = tokio::time::interval(Duration::from_secs(5 * 60));
            loop {
                t.tick().await;
                sweep.sweep();
            }
        });
        greylist = Some(gl);
        eprintln!("greylisting enabled");
    }
    let mut rate_limit: Option<Arc<dyn secmail::gateway::RateLimiter>> = None;
    if let Some(rl) = secmail::ratelimit::Limiter::new(
        cfg.smtp.rate_limit_per_ip_rps,
        cfg.smtp.rate_limit_per_ip_burst,
    ) {
        let rl = Arc::new(rl);
        let sweep = rl.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(600));
            loop {
                t.tick().await;
                sweep.sweep(Duration::from_secs(3600));
            }
        });
        rate_limit = Some(rl);
        eprintln!("inbound per-IP rate limit enabled");
    }
    let mut conn_gate: Option<Arc<dyn secmail::gateway::ConnGate>> = None;
    if let Some(c) =
        secmail::dnsbl::AsyncChecker::new(&cfg.dnsbl.zones, resolver.clone(), cfg.dnsbl.timeout)
    {
        conn_gate = Some(Arc::new(c));
        eprintln!("dnsbl enabled: {:?}", cfg.dnsbl.zones);
    }
    let smtp_tls = if cfg.smtp.tls_cert_file.is_empty() {
        None
    } else {
        eprintln!("inbound STARTTLS enabled");
        Some(secmail::tls::reloading_server_config(
            &cfg.smtp.tls_cert_file,
            &cfg.smtp.tls_key_file,
            Some(cert_expiry_hook(&metrics, "smtp")),
        )?)
    };

    // ---- inbound SMTP proxy ----
    let budget = secmail::gateway::ByteBudget::new(cfg.smtp.max_inflight_bytes as usize);
    let backend = Arc::new(Backend::new(
        processor,
        BackendOptions {
            recipient_domains: cfg.smtp.accepted_domains.clone(),
            hostname: cfg.smtp.hostname.clone(),
            max_message_bytes: cfg.smtp.max_message_bytes as usize,
            conn_gate,
            upstream: upstream.clone(),
            greylist,
            rate_limit,
            tls: smtp_tls.clone(),
            metrics: Some(metrics.clone()),
            ..limits(&cfg, &budget)
        },
    ));

    // ---- optional outbound DLP listener ----
    let next_hop = smtp_opts(&cfg.outbound.next_hop, &cfg.smtp.hostname);
    let mut outbound_task: Option<tokio::task::JoinHandle<std::io::Result<()>>> = None;
    let mut outbound_svc: Option<Arc<secmail::outbound::Service>> = None;
    if cfg.outbound.enabled {
        let scanner = dlp_scanner(&cfg, &metrics)?;
        let out_svc = Arc::new(
            secmail::outbound::Service::new(
                scanner,
                store.clone(),
                storage.clone(),
                secmail::outbound::Policy::from_config(&cfg.dlp),
                cfg.dlp.hold_ttl,
            )
            .with_notifier_opt(notifier.clone())
            .with_webhook(webhook.clone())
            .with_metrics(metrics.clone())
            .with_internal_domains(&cfg.outbound.sender_domains),
        );
        outbound_svc = Some(out_svc.clone());
        let obe = Arc::new(Backend::new(
            out_svc,
            BackendOptions {
                sender_domains: if cfg.outbound.sender_domains.is_empty() {
                    cfg.smtp.accepted_domains.clone()
                } else {
                    cfg.outbound.sender_domains.clone()
                },
                hostname: cfg.smtp.hostname.clone(),
                name: "outbound".into(),
                max_message_bytes: cfg.outbound.max_message_bytes as usize,
                upstream: next_hop.clone(),
                tls: smtp_tls.clone(),
                allowed_clients: cfg.outbound.allowed_clients.clone(),
                // Only allow-listed internal servers connect here, and they
                // send everything from a few addresses: no per-IP caps
                // beyond the global ones.
                max_connections_per_ip: usize::MAX,
                max_data_per_ip: usize::MAX,
                max_data_per_sender: match cfg.outbound.max_concurrent_per_sender {
                    n if n > 0 => n as usize,
                    _ => match cfg.smtp.max_concurrent_data {
                        n if n > 0 => (n as usize / 4).max(1),
                        _ => secmail::gateway::DEFAULT_MAX_CONCURRENT_DATA / 4,
                    },
                },
                ..limits(&cfg, &budget)
            },
        ));
        let out_listen = bind_addr(&cfg.outbound.listen);
        let out_l = tokio::net::TcpListener::bind(&out_listen)
            .await
            .map_err(|e| format!("bind outbound {out_listen}: {e}"))?;
        eprintln!(
            "outbound DLP proxy listening on {out_listen} -> next-hop {}",
            next_hop.addr
        );
        outbound_task = Some(tokio::spawn(obe.serve(out_l)));
        if cfg.dlp.digest.enabled {
            match secmail::notify::Digest::smtp(
                store.clone(),
                upstream.clone(),
                &cfg.dlp.notify_from,
                &cfg.dlp.digest.recipients,
                &cfg.dlp.admins,
                tz.clone(),
            ) {
                Some(d) => {
                    tokio::spawn(d.run(cfg.dlp.digest.interval, shutdown_rx.clone()));
                }
                None => {
                    eprintln!("dlp.digest enabled but no notify_from/recipients: digest disabled")
                }
            }
        }
    }

    let smtp_listen = bind_addr(&cfg.smtp.listen);
    let smtp_l = tokio::net::TcpListener::bind(&smtp_listen)
        .await
        .map_err(|e| format!("bind smtp {smtp_listen}: {e}"))?;
    eprintln!(
        "inbound SMTP proxy listening on {smtp_listen} -> upstream {}",
        cfg.upstream.addr
    );
    let mut smtp_task = tokio::spawn(backend.serve(smtp_l));

    // ---- recipient portal (downloads, OTP login, DLP review + dashboard) ----
    let mut portal =
        secmail::portal::PortalState::new(store.clone(), storage.clone(), metrics.clone())
            .with_options(secmail::portal::PortalOptions {
                auth_mode: secmail::portal::AuthMode::parse(&cfg.portal.auth.mode)
                    .unwrap_or_default(),
                session_secret: cfg.portal.auth.session_secret.as_bytes().to_vec(),
                session_ttl: cfg.portal.auth.session_ttl,
                otp_ttl: cfg.portal.auth.otp_ttl,
                otp_max_attempts: cfg.portal.auth.otp_max_attempts.max(1) as u32,
                otp_resend_after: cfg.portal.auth.otp_resend_after,
                otp_from: cfg.portal.auth.otp_from.clone(),
                trusted_header: cfg.portal.auth.trusted_header.clone(),
                secure_cookie: cfg.portal.public_base_url.starts_with("https://"),
                allow_domain_users: cfg.portal.auth.allow_domain_users,
                accepted_domains: cfg.smtp.accepted_domains.clone(),
                dlp_admins: cfg.dlp.admins.clone(),
                dlp_auditors: cfg.dlp.auditors.clone(),
                public_base_url: cfg.portal.public_base_url.clone(),
                tz,
                rate_limit_rps: cfg.portal.rate_limit_rps,
                rate_limit_burst: cfg.portal.rate_limit_burst as i64,
                enum_per_ip_burst: cfg.portal.enum_per_ip_burst,
                enum_global_rps: cfg.portal.enum_global_rps,
                trust_proxy_headers: cfg.portal.trust_proxy_headers,
            })
            .with_trusted_proxies(&cfg.portal.trusted_proxies)?
            .with_otp_lockout(
                cfg.portal.auth.otp_lockout_failures,
                cfg.portal.auth.otp_lockout_window,
            );
    if !cfg.portal.auth.otp_from.is_empty() {
        portal = portal.with_mailer(Arc::new(secmail::janitor::SmtpMailer::new(
            upstream.clone(),
            &cfg.portal.auth.otp_from,
            "보안 메일 게이트웨이",
        )));
    }
    if cfg.outbound.enabled {
        portal = portal.with_holds(hold_reviewer(
            &store, &storage, &next_hop, &notifier, &metrics,
        ));
    }
    let portal_listen = bind_addr(&cfg.portal.listen);
    let portal_l = tokio::net::TcpListener::bind(&portal_listen)
        .await
        .map_err(|e| format!("bind portal {portal_listen}: {e}"))?;
    let portal_app = secmail::portal::router(portal);
    // Trusted reverse proxies carry many clients' connections: no per-IP cap.
    let portal_conn = secmail::http::ServeOptions {
        max_per_ip: cfg.portal.max_connections_per_ip,
        per_ip_exempt: secmail::portal::parse_nets(&cfg.portal.trusted_proxies)?,
    };
    let mut portal_task = if cfg.portal.tls_cert_file.is_empty() {
        eprintln!("portal listening on http://{portal_listen}");
        tokio::spawn(secmail::http::serve_with(
            portal_l,
            portal_app,
            None,
            portal_conn,
        ))
    } else {
        let tls = secmail::tls::reloading_server_config(
            &cfg.portal.tls_cert_file,
            &cfg.portal.tls_key_file,
            Some(cert_expiry_hook(&metrics, "portal")),
        )?;
        eprintln!("portal listening on https://{portal_listen}");
        tokio::spawn(secmail::http::serve_with(
            portal_l,
            portal_app,
            Some(tls),
            portal_conn,
        ))
    };

    // ---- ops / internal API (metrics, health, analyzer verdicts, DLP admin) ----
    let ops_listen = bind_addr(if cfg.internal_api.listen.is_empty() {
        "127.0.0.1:8081"
    } else {
        &cfg.internal_api.listen
    });
    let ops_l = tokio::net::TcpListener::bind(&ops_listen)
        .await
        .map_err(|e| format!("bind ops {ops_listen}: {e}"))?;
    let mut app = ops_router(AppState {
        metrics: metrics.clone(),
        ready: Some(secmail::http::Readiness {
            store: store.clone(),
            storage: storage.clone(),
            queue: queue.clone(),
        }),
    });
    if !cfg.internal_api.token.is_empty() {
        let mut api = secmail::internalapi::ApiState {
            store: store.clone(),
            token: cfg.internal_api.token.clone(),
            admin_token: cfg.internal_api.admin_token.clone(),
        }
        .with_verdicts(verdicts.clone())
        .with_storage(storage.clone())
        .with_reanalyzer(Arc::new(secmail::janitor::Reanalyzer {
            store: store.clone(),
            storage: storage.clone(),
            queue: queue.clone(),
            metrics: metrics.clone(),
            advertise_url: cfg.internal_api.advertise_url.clone(),
        }));
        if let Some(s) = &outbound_svc {
            api = api.with_outbound(s.clone());
        }
        if cfg.outbound.enabled {
            api = api.with_holds(hold_reviewer(
                &store, &storage, &next_hop, &notifier, &metrics,
            ));
        }
        app = app.merge(secmail::internalapi::router(api));
        eprintln!("internal API mounted (/internal/v1/...)");
        if cfg.internal_api.advertise_url.is_empty() {
            eprintln!("internal_api.advertise_url not set: analysis jobs carry no content_url/verdict_url");
        }
    }
    eprintln!("ops HTTP (/metrics, /healthz, /readyz) listening on {ops_listen}");
    // Token-authenticated callers, often behind a mesh / SNAT: no per-IP
    // cap unless configured.
    let ops_conn = secmail::http::ServeOptions {
        max_per_ip: cfg.internal_api.max_connections_per_ip,
        per_ip_exempt: Vec::new(),
    };
    let http_task = tokio::spawn(secmail::http::serve_with(ops_l, app, None, ops_conn));

    #[cfg(unix)]
    tokio::spawn(reload_on_hangup(
        hup,
        cfg_path.to_string(),
        cfg,
        service,
        outbound_svc,
    ));

    // Run until Ctrl-C / SIGTERM or a listener fails.
    let term = async {
        #[cfg(unix)]
        {
            let mut s =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            match s.as_mut() {
                Some(s) => {
                    s.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        }
        #[cfg(not(unix))]
        std::future::pending::<()>().await
    };
    let res = tokio::select! {
        _ = tokio::signal::ctrl_c() => { eprintln!("shutting down"); Ok(()) }
        _ = term => { eprintln!("shutting down (SIGTERM)"); Ok(()) }
        r = &mut smtp_task => flatten("smtp", r),
        r = http_task => flatten("ops http", r),
        r = &mut portal_task => flatten("portal", r),
    };
    // Stop accepting new SMTP and portal connections; sessions already
    // running keep going while open SMTP transactions and hold releases
    // drain (bounded), then the background workers are told to stop.
    smtp_task.abort();
    portal_task.abort();
    if let Some(t) = &outbound_task {
        t.abort();
    }
    let inflight = secmail::shutdown::global();
    if inflight.count() > 0 {
        eprintln!(
            "waiting up to {:?} for {} in-flight transaction(s)",
            secmail::shutdown::DRAIN_TIMEOUT,
            inflight.count()
        );
        if !inflight.wait_idle(secmail::shutdown::DRAIN_TIMEOUT).await {
            eprintln!(
                "shutdown: {} transaction(s) still in flight; exiting",
                inflight.count()
            );
        }
    }
    let _ = shutdown_tx.send(true);
    // Give the queue consumer a moment to finish an in-flight verdict.
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Notices being sent (a held mail's review link goes out in one) and
    // queued webhook events, within one bound.
    let t = std::time::Instant::now();
    let max = secmail::shutdown::NOTICE_TIMEOUT;
    verdicts.flush_notices();
    let notices = secmail::shutdown::notices();
    if !notices.wait_idle(max).await {
        eprintln!(
            "shutdown: {} notice(s) still being sent are given up",
            notices.count()
        );
    }
    if let Some(w) = &webhook {
        let left = w.close(max.saturating_sub(t.elapsed())).await;
        if left > 0 {
            eprintln!("shutdown: {left} webhook event(s) still being delivered are given up");
        }
    }
    res
}

fn flatten(
    name: &str,
    r: Result<std::io::Result<()>, tokio::task::JoinError>,
) -> Result<(), String> {
    match r {
        Ok(Ok(())) => Err(format!("{name} listener stopped")),
        Ok(Err(e)) => Err(format!("{name}: {e}")),
        Err(e) => Err(format!("{name}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_password_is_percent_encoded() {
        let r = config::Redis {
            addr: "redis:6379".into(),
            password: "p@ss:w/rd#?".into(),
            db: 2,
            ..Default::default()
        };
        assert_eq!(redis_url(&r), "redis://:p%40ss%3Aw%2Frd%23%3F@redis:6379/2");
        let r = config::Redis {
            addr: "redis:6379".into(),
            ..Default::default()
        };
        assert_eq!(redis_url(&r), "redis://redis:6379/0");
    }
}
