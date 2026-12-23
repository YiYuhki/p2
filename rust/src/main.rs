//! Command secmail runs the secure mail gateway.
//!
//! ```text
//! secmail -config config.yaml                          all components
//! secmail -config config.yaml -components smtp         SMTP proxy only
//! secmail -config config.yaml -components portal,api,worker
//! secmail dkim-keygen -out dkim.key                    print DNS record
//! secmail validate-config -config config.yaml          check config, exit
//! ```

use std::sync::Arc;
use std::time::Duration;

use secmail::arc::Sealer;
use secmail::config::{self, Config};
use secmail::dns::Resolver;
use secmail::flags::{self, Flag};
use secmail::gateway::{Backend, BackendOptions};
use secmail::http::{ops_router, AppState};
use secmail::logging::nanos;
use secmail::metrics::Metrics;
use secmail::processor::{AuthOptions, InboundProcessor, Options as ProcOptions};
use secmail::smtpclient::Options as SmtpOptions;
use secmail::startup::{listen, serving_cert, wait_ready, READY_TIMEOUT};

fn main() {
    // The parsers of DLP run in children of this program.
    secmail::dlp::run_child();
    let args: Vec<String> = std::env::args().collect();
    let command = match args.get(1).map(String::as_str) {
        Some("dkim-keygen") => Some(dkim_keygen as fn(&[String]) -> Result<(), String>),
        Some("validate-config") => Some(validate_config as fn(&[String]) -> Result<(), String>),
        _ => None,
    };
    if let Some(run) = command {
        if let Err(e) = run(&args[2..]) {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }

    let flags = [
        config_flag(),
        Flag::new(
            "components",
            "all",
            "comma list of smtp,portal,api,worker or all",
        ),
    ];
    let program = args.first().map_or("secmail", String::as_str);
    let v = flags::parse(program, args.get(1..).unwrap_or_default(), &flags);
    secmail::logging::init();
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let components = Components::parse(v.get("components"));
    if let Err(e) = rt.block_on(run(v.get("config"), components)) {
        tracing::error!(err = %e, "fatal");
        std::process::exit(1);
    }
}

fn config_flag() -> Flag {
    Flag::new("config", "config.yaml", "path to YAML config")
}

/// What this process runs.
#[derive(Debug, Default, PartialEq)]
struct Components {
    smtp: bool,
    portal: bool,
    api: bool,
    worker: bool,
}

impl Components {
    fn parse(list: &str) -> Self {
        let mut c = Components::default();
        for name in list.split(',').map(str::trim) {
            match name {
                "smtp" => c.smtp = true,
                "portal" => c.portal = true,
                "api" => c.api = true,
                "worker" => c.worker = true,
                "all" => {
                    (c.smtp, c.portal, c.api, c.worker) = (true, true, true, true);
                }
                "" => {}
                _ => tracing::warn!(name, "unknown component ignored"),
            }
        }
        c
    }
}

/// Loads and checks a config file without starting anything (a check before a
/// deployment). `${VAR}` references are read from the environment as at start.
fn validate_config(args: &[String]) -> Result<(), String> {
    let v = flags::parse("validate-config", args, &[config_flag()]);
    let path = v.get("config");
    let cfg = config::load(path).map_err(|e| format!("invalid config: {e}"))?;
    if cfg.database.kind == "postgres" {
        secmail::store::postgres::Postgres::check_dsn(&cfg.database.dsn)
            .map_err(|e| format!("invalid config: {e}"))?;
    }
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

/// Writes a new signing key and prints its DNS record.
fn dkim_keygen(args: &[String]) -> Result<(), String> {
    let flags = [
        Flag::new("out", "dkim.key", "private key output path"),
        Flag::new("bits", "2048", "RSA key size"),
        Flag::new(
            "selector",
            "secmail",
            "DKIM selector (for the printed DNS record)",
        ),
        Flag::new(
            "domain",
            "example.com",
            "signing domain (for the printed DNS record)",
        ),
    ];
    let v = flags::parse("dkim-keygen", args, &flags);
    let bits: u32 = v.get("bits").parse().unwrap_or_else(|_| {
        let e = format!(
            "invalid value {:?} for flag -bits: parse error",
            v.get("bits")
        );
        flags::fail("dkim-keygen", &flags, &e)
    });
    let (pem, public) = secmail::dkim::generate_key(bits)?;
    let out = v.get("out");
    write_private(out, pem.as_bytes()).map_err(|e| format!("open {out}: {e}"))?;
    println!(
        "private key written to {out}\n\nPublish this TXT record:\n{}._domainkey.{}. IN TXT \"v=DKIM1; k=rsa; p={public}\"",
        v.get("selector"),
        v.get("domain")
    );
    Ok(())
}

/// Writes a file only its owner can read.
fn write_private(path: &str, data: &[u8]) -> std::io::Result<()> {
    let mut o = std::fs::File::options();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(path)?, data)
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
    // 0 is no limit, which the backend would take for its defaults.
    const FOREVER: Duration = Duration::from_secs(10 * 365 * 86400);
    let time = |d: Duration| if d.is_zero() { FOREVER } else { d };
    let max = |v: i32| match n(v) {
        0 => tokio::sync::Semaphore::MAX_PERMITS,
        v => v,
    };
    BackendOptions {
        read_timeout: time(cfg.smtp.read_timeout),
        write_timeout: time(cfg.smtp.write_timeout),
        max_connections: max(cfg.smtp.max_connections),
        max_connections_per_ip: max(cfg.smtp.max_connections_per_ip),
        max_recipients: max(cfg.smtp.max_recipients),
        max_line_length: max(cfg.smtp.max_line_length),
        session_timeout: time(cfg.smtp.session_timeout),
        data_timeout: time(cfg.smtp.data_timeout),
        max_concurrent_data: n(cfg.smtp.max_concurrent_data),
        max_data_per_ip: n(cfg.smtp.max_data_per_ip),
        inflight: Some(budget.clone()),
        ..Default::default()
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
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
                tracing::error!(err = %e, "config reload failed; keeping current policy");
                continue;
            }
        };
        log_warnings(&new, &cfg_path);
        service.set_blocked_extensions(&new.rewrite.blocked_extensions);
        if let Some(o) = &outbound {
            o.reload_policy(secmail::outbound::Policy::from_config(&new.dlp));
        }
        let changed = config::restart_needed(&running, &new);
        if !changed.is_empty() {
            tracing::warn!(settings = ?changed, "changed settings need a restart to take effect");
        }
        tracing::info!(path = %cfg_path, "config reloaded (dynamic DLP policy)");
    }
}

fn log_warnings(cfg: &Config, path: &str) {
    for w in &cfg.warnings {
        tracing::warn!(path, "config: {w}");
    }
}

/// Set to true by SIGINT or SIGTERM. (From here on they do not end the process
/// by themselves.)
fn stop_signal() -> Result<tokio::sync::watch::Receiver<bool>, String> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let on = |k| signal(k).map_err(|e| format!("signal handler: {e}"));
        let mut int = on(SignalKind::interrupt())?;
        let mut term = on(SignalKind::terminate())?;
        tokio::spawn(async move {
            tokio::select! {
                _ = int.recv() => {}
                _ = term.recv() => {}
            }
            let _ = tx.send(true);
            // (The receivers must not see the sender gone before it is read.)
            tx.closed().await;
        });
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(true);
        tx.closed().await;
    });
    Ok(rx)
}

/// `listen` with the listener's name in the error.
async fn listen_for(name: &str, addr: &str) -> Result<Vec<tokio::net::TcpListener>, String> {
    let l = listen(addr).await;
    l.map_err(|e| format!("{name}: listen tcp {addr}: {e}"))
}

async fn run(cfg_path: &str, enabled: Components) -> Result<(), String> {
    // From here on a SIGHUP does not end the process; one that arrives while
    // it starts is handled once it runs.
    #[cfg(unix)]
    let hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("signal handler: {e}"))?;
    let cfg: Config = config::load(cfg_path)?;
    log_warnings(&cfg, cfg_path);
    let mut stop = stop_signal()?;
    let metrics = Arc::new(Metrics::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let upstream = smtp_opts(&cfg.upstream, &cfg.smtp.hostname);

    // ---- persistence ----
    let store: Arc<dyn secmail::store::Store> = if cfg.database.kind == "postgres" {
        use secmail::store::postgres::{PoolOptions, Postgres};
        let dsn = &cfg.database.dsn;
        // (Waiting does not mend a mistake in it.)
        Postgres::check_dsn(dsn)?;
        let opts = PoolOptions {
            max_conns: cfg.database.max_conns.max(0) as usize,
            min_conns: cfg.database.min_conns.max(0) as usize,
            max_lifetime: Some(cfg.database.conn_max_lifetime),
        };
        let connect = || Postgres::connect_with(dsn, opts.clone());
        Arc::new(wait_ready("postgres", READY_TIMEOUT, &mut stop, connect).await?)
    } else {
        tracing::warn!(
            "using in-memory database: data is lost on restart and not shared between processes"
        );
        Arc::new(secmail::store::Memory::new())
    };
    let open = || async {
        let s = secmail::storage::open(&cfg.storage).await;
        s.map_err(|e| e.to_string())
    };
    let mut storage = wait_ready("storage", READY_TIMEOUT, &mut stop, open).await?;
    if !cfg.storage.encryption_key.is_empty() {
        let key = hex_decode(&cfg.storage.encryption_key)
            .map_err(|e| format!("storage.encryption_key: {e}"))?;
        storage =
            Arc::new(secmail::storage::Encrypted::new(storage, &key).map_err(|e| e.to_string())?);
        tracing::info!("attachment at-rest encryption enabled (AES-256-GCM)");
    }

    // ---- security event webhook (MALICIOUS verdicts, DLP decisions) ----
    let webhook = secmail::webhook::from_config(&cfg.webhook)
        .map(|n| Arc::new(n.with_dropped_counter(metrics.webhook_dropped.clone())));
    if webhook.is_some() {
        // The path/query may carry a token: only scheme and host are logged.
        let url = secmail::webhook::redacted_url(&cfg.webhook.url);
        tracing::info!(url = %url, "webhook enabled");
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
    // The queue, and what the portal's instances share: download tickets and
    // login codes.
    let limits_otp = secmail::portal::codes::Limits::new(
        cfg.portal.auth.otp_lockout_failures,
        cfg.portal.auth.otp_lockout_window,
    );
    let prefix = &cfg.queue.key_prefix;
    let queue: Arc<dyn secmail::queue::Queue>;
    let tickets: Arc<dyn secmail::portal::tickets::Tickets>;
    let codes: Arc<dyn secmail::portal::codes::CodeStore>;
    if cfg.queue.kind == "redis" {
        let r = &cfg.redis;
        let url = secmail::redisq::url(&r.addr, &r.password, r.db);
        let size = usize::try_from(cfg.redis.pool_size).unwrap_or(0);
        let connect = || secmail::redisq::Pool::connect(&url, size);
        let pool = wait_ready("redis", READY_TIMEOUT, &mut stop, connect).await?;
        let rq = Arc::new(secmail::redisq::RedisQueue::new(pool.clone(), prefix));
        if enabled.worker {
            let (c, h, sd) = (rq.clone(), verdicts.clone(), shutdown_rx.clone());
            tokio::spawn(async move { c.consume_results(h.as_ref(), sd).await });
            tracing::info!("verdict consumer started");
        }
        queue = rq;
        tickets = Arc::new(secmail::portal::tickets::RedisTickets::new(
            pool.clone(),
            prefix,
        ));
        codes = Arc::new(secmail::portal::codes::RedisCodes::new(
            pool, prefix, limits_otp,
        ));
    } else {
        tracing::warn!("using in-memory queue: jobs are not visible to an external analyzer");
        queue = Arc::new(secmail::queue::Memory::new());
        tickets = Arc::new(secmail::portal::tickets::MemoryTickets::new());
        codes = Arc::new(secmail::portal::codes::MemoryCodes::new(limits_otp));
    }

    // ---- background janitor ----
    let audit_retention = Some(cfg.analysis.audit_retention).filter(|d| !d.is_zero());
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
    if enabled.worker {
        let janitor = secmail::janitor::Janitor {
            store: store.clone(),
            storage: storage.clone(),
            queue: queue.clone(),
            analysis_timeout: cfg.analysis.timeout,
            max_attempts: cfg.analysis.max_attempts,
            audit_retention,
            advertise_url: cfg.internal_api.advertise_url.clone(),
            hold_notifier: notifier.clone(),
            metrics: Some(metrics.clone()),
        };
        let interval = cfg.analysis.janitor_interval;
        tracing::info!(interval = nanos(interval), "janitor started");
        tokio::spawn(janitor.run(interval, shutdown_rx.clone()));
    }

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
        .with_timezone(tz.clone())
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
        tracing::info!(domain = %cfg.arc.domain, selector = %cfg.arc.selector, "arc sealing enabled");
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
        let (delay, expiry) = (nanos(cfg.greylist.delay), nanos(cfg.greylist.expiry));
        tracing::info!(delay, expiry, "greylisting enabled");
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
        tracing::info!(
            rps = cfg.smtp.rate_limit_per_ip_rps,
            burst = cfg.smtp.rate_limit_per_ip_burst,
            "inbound per-IP rate limit enabled"
        );
    }
    let mut conn_gate: Option<Arc<dyn secmail::gateway::ConnGate>> = None;
    if let Some(c) =
        secmail::dnsbl::AsyncChecker::new(&cfg.dnsbl.zones, resolver.clone(), cfg.dnsbl.timeout)
    {
        conn_gate = Some(Arc::new(c));
        tracing::info!(zones = ?cfg.dnsbl.zones, "dnsbl enabled");
    }
    let smtp_tls = if cfg.smtp.tls_cert_file.is_empty() || !enabled.smtp {
        None
    } else {
        let (cert, key) = (&cfg.smtp.tls_cert_file, &cfg.smtp.tls_key_file);
        let check = secmail::tls::CERT_RELOAD_CHECK;
        let tls = serving_cert(&metrics, "smtp", cert, key, check);
        Some(tls.map_err(|e| format!("smtp tls: {e}"))?)
    };
    // The listeners' tasks; the first to end ends the process.
    let mut tasks: tokio::task::JoinSet<Result<(), String>> = tokio::task::JoinSet::new();
    let mut serve_smtp = |name: &'static str,
                          b: &Arc<Backend>,
                          listeners: Vec<tokio::net::TcpListener>,
                          addr: &str,
                          (max_conns, max_conns_per_ip): (i32, i32)| {
        tracing::info!(addr, max_conns, max_conns_per_ip, "{name} listening");
        for l in listeners {
            let served = b.clone().serve(l);
            tasks.spawn(async move { served.await.map_err(|e| format!("{name}: {e}")) });
        }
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
        if enabled.smtp {
            let (name, addr) = ("outbound DLP listener", cfg.outbound.listen.as_str());
            let l = listen_for(name, addr).await?;
            serve_smtp(name, &obe, l, addr, (cfg.smtp.max_connections, 0));
        }
    }
    if enabled.smtp {
        let (name, addr) = ("inbound smtp proxy", cfg.smtp.listen.as_str());
        let l = listen_for(name, addr).await?;
        let caps = (cfg.smtp.max_connections, cfg.smtp.max_connections_per_ip);
        serve_smtp(name, &backend, l, addr, caps);
    }

    // ---- held-mail digest: a regular reminder of what waits for a decision ----
    if enabled.worker && cfg.dlp.digest.enabled {
        let interval = match cfg.dlp.digest.interval {
            d if d.is_zero() => Duration::from_secs(24 * 3600),
            d => d,
        };
        match secmail::notify::Digest::smtp(
            store.clone(),
            upstream.clone(),
            &cfg.dlp.notify_from,
            &cfg.dlp.digest.recipients,
            &cfg.dlp.admins,
            tz.clone(),
        ) {
            Some(d) => {
                let recipients = match cfg.dlp.digest.recipients.len() {
                    0 => cfg.dlp.admins.len(),
                    n => n,
                };
                tracing::info!(
                    interval = nanos(interval),
                    recipients,
                    "held-mail digest enabled"
                );
                tokio::spawn(d.run(interval, shutdown_rx.clone()));
            }
            None => tracing::warn!(
                "dlp.digest.enabled set but no notify_from/recipients; digest disabled"
            ),
        }
    }
    if enabled.worker && cfg.analyzer.enabled {
        tracing::warn!(
            "analyzer.enabled is set but secmail has no in-process analyzer; ignoring (use the external worker)"
        );
    }

    // ---- HTTP servers: once told to stop they finish what they are sending ----
    let (http_stop, http_stop_rx) = tokio::sync::watch::channel(false);
    let mut http: tokio::task::JoinSet<Result<(), String>> = tokio::task::JoinSet::new();
    let mut serve_http = |name: &'static str,
                          listeners: Vec<tokio::net::TcpListener>,
                          app: axum::Router,
                          tls: Option<Arc<rustls::ServerConfig>>,
                          max_per_ip: usize,
                          per_ip_exempt: Vec<secmail::portal::Net>| {
        let addr = listeners.first().and_then(|l| l.local_addr().ok());
        let addr = addr.map_or(String::new(), |a| a.to_string());
        tracing::info!(max_conns_per_ip = max_per_ip, "{name} connection cap");
        tracing::info!(addr = %addr, tls = tls.is_some(), "{name} listening");
        let opts = secmail::http::ServeOptions {
            max_per_ip,
            per_ip_exempt,
            stop: Some(http_stop_rx.clone()),
        };
        let served = secmail::http::serve_with(listeners, app, tls, opts);
        http.spawn(async move { served.await.map_err(|e| format!("{name}: {e}")) });
    };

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
                ticket_ttl: cfg.portal.ticket_ttl,
                public_base_url: cfg.portal.public_base_url.clone(),
                tz,
                rate_limit_rps: cfg.portal.rate_limit_rps,
                rate_limit_burst: cfg.portal.rate_limit_burst as i64,
                enum_per_ip_burst: cfg.portal.enum_per_ip_burst,
                enum_global_rps: cfg.portal.enum_global_rps,
                trust_proxy_headers: cfg.portal.trust_proxy_headers,
            })
            .with_trusted_proxies(&cfg.portal.trusted_proxies)?
            .with_tickets(tickets)
            .with_codes(codes);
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
    if enabled.portal {
        tracing::info!(mode = %cfg.portal.auth.mode, "portal recipient authentication");
        let tls = if cfg.portal.tls_cert_file.is_empty() {
            None
        } else {
            let (cert, key) = (&cfg.portal.tls_cert_file, &cfg.portal.tls_key_file);
            let check = secmail::tls::CERT_RELOAD_CHECK;
            let tls = serving_cert(&metrics, "portal", cert, key, check);
            Some(tls.map_err(|e| format!("portal tls: {e}"))?)
        };
        let l = listen_for("portal", &cfg.portal.listen).await?;
        // Trusted reverse proxies carry many clients' connections: no per-IP cap.
        let exempt = secmail::portal::parse_nets(&cfg.portal.trusted_proxies)?;
        let cap = cfg.portal.max_connections_per_ip;
        serve_http(
            "portal",
            l,
            secmail::portal::router(portal),
            tls,
            cap,
            exempt,
        );
    }

    // ---- ops / internal API (metrics, health, analyzer verdicts, DLP admin) ----
    if enabled.api && !cfg.internal_api.listen.is_empty() {
        let mut app = ops_router(AppState {
            metrics: metrics.clone(),
            ready: Some(secmail::http::Readiness {
                store: store.clone(),
                storage: storage.clone(),
            }),
        });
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
            let holds = hold_reviewer(&store, &storage, &next_hop, &notifier, &metrics);
            api = api.with_outbound(s.clone()).with_holds(holds);
        }
        app = app.merge(secmail::internalapi::router(api));
        let l = listen_for("internal-api", &cfg.internal_api.listen).await?;
        // Token-authenticated callers, often behind a mesh / SNAT: no per-IP
        // cap unless configured.
        let cap = cfg.internal_api.max_connections_per_ip;
        serve_http("internal-api", l, app, None, cap, Vec::new());
    }

    #[cfg(unix)]
    tokio::spawn(reload_on_hangup(
        hup,
        cfg_path.to_string(),
        cfg,
        service,
        outbound_svc,
    ));

    // Run until told to stop or a listener fails.
    let res = tokio::select! {
        _ = stop.wait_for(|s| *s) => {
            tracing::info!("shutting down");
            Ok(())
        }
        Some(r) = tasks.join_next() => ended(r),
        Some(r) = http.join_next() => ended(r),
    };
    // Accept nothing new; SMTP transactions, hold releases and downloads
    // already running are finished, within one bound. Then the background
    // workers are told to stop.
    tasks.abort_all();
    let _ = http_stop.send(true);
    let inflight = secmail::shutdown::global();
    let max = secmail::shutdown::DRAIN_TIMEOUT;
    let downloads = async {
        let all = async { while http.join_next().await.is_some() {} };
        tokio::time::timeout(max, all).await.is_ok()
    };
    let (mail, downloads) = tokio::join!(inflight.wait_idle(max), downloads);
    if !mail || !downloads {
        tracing::warn!(
            waited = nanos(max),
            transactions = inflight.count(),
            "shutdown: transactions or downloads still running are given up"
        );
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
        let waited = nanos(max);
        tracing::warn!(waited, "shutdown: notices still being sent are given up");
    }
    if let Some(w) = &webhook {
        let left = w.close(max.saturating_sub(t.elapsed())).await;
        if left > 0 {
            tracing::warn!(
                events = left,
                "shutdown: webhook events still being delivered are given up"
            );
        }
    }
    res
}

/// Why a listener's task ended, which none should.
fn ended(r: Result<Result<(), String>, tokio::task::JoinError>) -> Result<(), String> {
    match r {
        Ok(Ok(())) => Err("a listener stopped".into()),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(format!("listener: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn components_named() {
        let all = Components::parse("all");
        assert!(all.smtp && all.portal && all.api && all.worker);
        assert_eq!(Components::parse("worker, all"), all);
        let some = Components {
            portal: true,
            worker: true,
            ..Default::default()
        };
        assert_eq!(Components::parse(" portal ,worker,typo"), some);
        assert_eq!(Components::parse(""), Components::default());
    }

    /// 0 lifts the SMTP limits, as in Go.
    #[test]
    fn zero_is_no_limit() {
        let mut cfg = Config::default();
        let budget = secmail::gateway::ByteBudget::new(1);
        assert_eq!(limits(&cfg, &budget).max_connections, 1024);
        let s = &mut cfg.smtp;
        (s.max_connections, s.max_connections_per_ip) = (0, 0);
        (s.max_recipients, s.max_line_length) = (0, 0);
        (s.read_timeout, s.session_timeout) = (Duration::ZERO, Duration::ZERO);
        let l = limits(&cfg, &budget);
        for n in [
            l.max_connections,
            l.max_connections_per_ip,
            l.max_recipients,
            l.max_line_length,
        ] {
            assert!(n > 1 << 40);
        }
        let year = Duration::from_secs(365 * 86400);
        assert!(l.read_timeout > year && l.session_timeout > year);
        // (Big enough for no arithmetic to overflow: a backend can be made.)
        let _ = tokio::sync::Semaphore::new(l.max_connections);
    }
}
