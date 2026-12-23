//! Reads `database.dsn` as Go's pgx does: a URL or `key=value` pairs, the PG*
//! environment variables and the password file for what it leaves out, server
//! settings (`search_path=...`) and pool settings among the parameters, and
//! TLS by `sslmode`, `sslrootcert`, `sslcert` and `sslkey`.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::config::SslMode;
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};

use crate::cacerts::{provider, Verifier};

type Settings = BTreeMap<String, String>;

pub struct Dsn {
    pub config: tokio_postgres::Config,
    /// None: `sslmode=disable`.
    pub tls: Option<PgTls>,
    /// `sslmode=prefer`: without TLS when it cannot be set up.
    pub plain_fallback: bool,
    pub pool_max_conns: Option<usize>,
    pub pool_min_conns: Option<usize>,
}

/// Never shows the DSN in an error: it has the password.
pub fn parse(dsn: &str) -> Result<Dsn, String> {
    let env = |k: &str| std::env::var(k).ok();
    parse_with(dsn, env)
}

/// Environment variables and what they set.
const ENV: &[(&str, &str)] = &[
    ("PGHOST", "host"),
    ("PGPORT", "port"),
    ("PGDATABASE", "dbname"),
    ("PGUSER", "user"),
    ("PGPASSWORD", "password"),
    ("PGPASSFILE", "passfile"),
    ("PGAPPNAME", "application_name"),
    ("PGCONNECT_TIMEOUT", "connect_timeout"),
    ("PGSSLMODE", "sslmode"),
    ("PGSSLKEY", "sslkey"),
    ("PGSSLCERT", "sslcert"),
    ("PGSSLSNI", "sslsni"),
    ("PGSSLROOTCERT", "sslrootcert"),
    ("PGSSLPASSWORD", "sslpassword"),
    ("PGSSLNEGOTIATION", "sslnegotiation"),
    ("PGTARGETSESSIONATTRS", "target_session_attrs"),
    ("PGSERVICE", "service"),
    ("PGTZ", "timezone"),
    ("PGOPTIONS", "options"),
    ("PGCHANNELBINDING", "channel_binding"),
];

/// What tokio-postgres reads itself.
const NATIVE: &[&str] = &[
    "user",
    "password",
    "dbname",
    "options",
    "application_name",
    "sslnegotiation",
    "host",
    "hostaddr",
    "port",
    "connect_timeout",
    "tcp_user_timeout",
    "keepalives",
    "keepalives_idle",
    "keepalives_interval",
    "keepalives_retries",
    "target_session_attrs",
    "channel_binding",
    "load_balance_hosts",
];

/// Settings of pgx, its pool or libpq that have no effect here.
const IGNORED: &[&str] = &[
    "sslsni",
    "sslcompression",
    "krbspn",
    "krbsrvname",
    "servicefile",
    "min_protocol_version",
    "max_protocol_version",
    "require_auth",
    "pool_min_idle_conns",
    "pool_max_conn_lifetime",
    "pool_max_conn_idle_time",
    "pool_health_check_period",
    "pool_max_conn_lifetime_jitter",
    "pool_ping_timeout",
    "statement_cache_capacity",
    "description_cache_capacity",
    "default_query_exec_mode",
];

fn parse_with(dsn: &str, env: impl Fn(&str) -> Option<String>) -> Result<Dsn, String> {
    let mut s: Settings = ENV
        .iter()
        .filter_map(|(var, key)| Some((key.to_string(), env(var).filter(|v| !v.is_empty())?)))
        .collect();
    let given = match ["postgres://", "postgresql://"]
        .iter()
        .find_map(|p| dsn.trim().strip_prefix(p))
    {
        Some(rest) => url(rest)?,
        None => pairs(dsn)?,
    };
    s.extend(given);
    let mut take = |k: &str| s.remove(k).filter(|v| !v.is_empty());

    if take("service").is_some() {
        return Err("service files are not supported".into());
    }
    let host = take("host").unwrap_or_else(|| {
        let dirs = ["/var/run/postgresql", "/private/tmp", "/tmp"];
        let sock = |d: &&&str| std::path::Path::new(d).join(".s.PGSQL.5432").exists();
        let found = dirs.iter().find(sock);
        found.unwrap_or(&"localhost").to_string()
    });
    // One port may go with several hosts.
    let port = take("port").unwrap_or_else(|| "5432".into());
    let port: Vec<&str> = port
        .split(',')
        .map(|p| if p.is_empty() { "5432" } else { p })
        .collect();
    let port = port.join(",");
    let mode = take("sslmode").unwrap_or_else(|| "prefer".into());
    let root = take("sslrootcert");
    let (cert, key) = (take("sslcert"), take("sslkey"));
    if take("sslpassword").is_some() {
        return Err("sslpassword: encrypted keys are not supported".into());
    }
    let tls = tls_config(&mode, root.as_deref(), cert.as_deref(), key.as_deref())?;
    let count = |k: &str, v: Option<String>| match v {
        None => Ok(None),
        Some(v) => v
            .parse::<usize>()
            .map(Some)
            .map_err(|_| format!("cannot parse {k}")),
    };
    let pool_max_conns = count("pool_max_conns", take("pool_max_conns"))?;
    let pool_min_conns = count("pool_min_conns", take("pool_min_conns"))?;
    let passfile = take("passfile").or_else(|| Some(format!("{}/.pgpass", env("HOME")?)));
    let target = take("target_session_attrs");
    for k in IGNORED {
        s.remove(*k);
    }
    let target = match target.as_deref() {
        None | Some("any" | "prefer-standby") => "any",
        Some("primary" | "read-write") => "read-write",
        Some("standby" | "read-only") => "read-only",
        Some(v) => return Err(format!("unknown target_session_attrs value: {v}")),
    };

    if !s.contains_key("password") {
        let field = |k: &str| s.get(k).cloned().unwrap_or_default();
        let first = |v: &str| v.split(',').next().unwrap_or("").to_string();
        let (user, mut db) = (field("user"), field("dbname"));
        if db.is_empty() {
            db.clone_from(&user);
        }
        let host = match first(&host) {
            h if h.starts_with('/') => "localhost".into(),
            h => h,
        };
        let text = passfile.and_then(|f| std::fs::read_to_string(f).ok());
        let found = text.and_then(|t| pgpass(&t, &[&host, &first(&port), &db, &user]));
        if let Some(p) = found {
            s.insert("password".into(), p);
        }
    }

    // Everything else is a setting of the session.
    let mut options = s.remove("options").unwrap_or_default();
    let others: Vec<String> = s
        .keys()
        .filter(|k| !NATIVE.contains(&k.as_str()))
        .cloned()
        .collect();
    for k in others {
        let v = s.remove(&k).unwrap_or_default();
        let v = v.replace('\\', "\\\\").replace(' ', "\\ ");
        options.push_str(&format!(" -c {k}={v}"));
    }
    if !options.trim().is_empty() {
        s.insert("options".into(), options.trim_start().into());
    }
    s.insert("host".into(), host);
    s.insert("port".into(), port);
    s.insert("target_session_attrs".into(), target.into());
    let native: Vec<String> = s
        .iter()
        .map(|(k, v)| format!("{k}='{}'", v.replace('\\', "\\\\").replace('\'', "\\'")))
        .collect();
    let mut config: tokio_postgres::Config = native
        .join(" ")
        .parse()
        .map_err(|e: tokio_postgres::Error| e.to_string())?;
    let plain_fallback =
        matches!(mode.as_str(), "prefer" | "allow") && root.as_deref() != Some("system");
    config.ssl_mode(match (&tls, plain_fallback) {
        (None, _) => SslMode::Disable,
        (_, true) => SslMode::Prefer,
        _ => SslMode::Require,
    });
    Ok(Dsn {
        config,
        tls,
        plain_fallback,
        pool_max_conns,
        pool_min_conns,
    })
}

/// `user:password@host:port,host/dbname?key=value`, percent-encoded.
fn url(rest: &str) -> Result<Settings, String> {
    let dec = |v: &str| crate::httpclient::pct(v);
    let mut s = Settings::new();
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (auth, db) = rest.split_once('/').unwrap_or((rest, ""));
    let hosts = match auth.rsplit_once('@') {
        None => auth,
        Some((cred, hosts)) => {
            let (user, password) = match cred.split_once(':') {
                Some((u, p)) => (u, Some(p)),
                None => (cred, None),
            };
            s.insert("user".into(), dec(user));
            if let Some(p) = password {
                s.insert("password".into(), dec(p));
            }
            hosts
        }
    };
    let (mut names, mut ports) = (Vec::new(), Vec::new());
    for h in hosts.split(',').filter(|h| !h.is_empty()) {
        let (name, port) = match h.strip_prefix('[') {
            Some(v6) => match v6.split_once(']') {
                Some((ip, rest)) => (ip, rest.strip_prefix(':').unwrap_or("")),
                None => return Err("invalid host".into()),
            },
            None => h.rsplit_once(':').unwrap_or((h, "")),
        };
        names.push(dec(name));
        ports.push(port.to_string());
    }
    if names.iter().any(|n| !n.is_empty()) {
        s.insert("host".into(), names.join(","));
    }
    if ports.iter().any(|p| !p.is_empty()) {
        s.insert("port".into(), ports.join(","));
    }
    if !db.is_empty() {
        s.insert("dbname".into(), dec(db));
    }
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        s.insert(name_of(&dec(k)), dec(v));
    }
    Ok(s)
}

fn name_of(k: &str) -> String {
    match k {
        "database" => "dbname".into(),
        k => k.into(),
    }
}

/// `key = value 'quoted value' ...`; a backslash before any character.
fn pairs(dsn: &str) -> Result<Settings, String> {
    let mut s = Settings::new();
    let mut c = dsn.chars().peekable();
    loop {
        while c.next_if(|c| c.is_whitespace()).is_some() {}
        if c.peek().is_none() {
            return Ok(s);
        }
        let mut key = String::new();
        loop {
            match c.next() {
                Some('=') => break,
                Some(ch) => key.push(ch),
                // (The text may be a stray part of the password.)
                None => return Err("invalid keyword/value".into()),
            }
        }
        let key = key.trim().to_string();
        if key.is_empty() || key.contains(char::is_whitespace) {
            return Err("invalid keyword/value".into());
        }
        while c.next_if(|c| c.is_whitespace()).is_some() {}
        let quoted = c.next_if_eq(&'\'').is_some();
        let mut v = String::new();
        loop {
            match c.next() {
                Some('\\') => v.extend(c.next()),
                Some('\'') if quoted => break,
                Some(ch) if !quoted && ch.is_whitespace() => break,
                Some(ch) => v.push(ch),
                None if quoted => return Err("unterminated quoted string".into()),
                None => break,
            }
        }
        s.insert(name_of(&key), v);
    }
}

/// The password of the first line of a password file that `want` (host, port,
/// database, user) matches.
fn pgpass(text: &str, want: &[&str; 4]) -> Option<String> {
    text.lines().filter(|l| !l.starts_with('#')).find_map(|l| {
        let mut fields = vec![String::new()];
        let mut c = l.chars();
        while let Some(ch) = c.next() {
            match ch {
                '\\' => fields.last_mut()?.extend(c.next()),
                ':' if fields.len() < 5 => fields.push(String::new()),
                ch => fields.last_mut()?.push(ch),
            }
        }
        let ok = fields.len() == 5 && fields.iter().zip(want).all(|(f, w)| f == "*" || f == w);
        ok.then(|| fields.remove(4))
    })
}

// ---- TLS ----

fn tls_config(
    mode: &str,
    root: Option<&str>,
    cert: Option<&str>,
    key: Option<&str>,
) -> Result<Option<PgTls>, String> {
    #[derive(PartialEq)]
    enum Check {
        Nothing,
        Chain,
        Full,
    }
    let check = match (mode, root) {
        ("disable", r) if r != Some("system") => return Ok(None),
        (_, Some("system")) | ("verify-full", _) => Check::Full,
        ("verify-ca", _) | ("require", Some(_)) => Check::Chain,
        ("allow" | "prefer" | "require", _) => Check::Nothing,
        _ => return Err("sslmode is invalid".into()),
    };
    let verifier: Arc<dyn ServerCertVerifier> = if check == Check::Nothing {
        Arc::new(NoCheck(provider()))
    } else {
        let roots = match root {
            None | Some("system") => crate::cacerts::system(),
            Some(f) => crate::cacerts::from_file(f)?,
        };
        Arc::new(Verifier::new(roots, check == Check::Full)?)
    };
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = match (cert, key) {
        (None, None) => builder.with_no_client_auth(),
        (Some(cert), Some(key)) => {
            let read = |f: &str| std::fs::read(f).map_err(|e| format!("{f}: {e}"));
            let certs: Vec<_> = CertificateDer::pem_slice_iter(&read(cert)?)
                .filter_map(Result::ok)
                .collect();
            let key =
                PrivateKeyDer::from_pem_slice(&read(key)?).map_err(|e| format!("sslkey: {e}"))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("sslcert: {e}"))?
        }
        _ => return Err("both sslcert and sslkey are required".into()),
    };
    // (Asked for by sslnegotiation=direct, harmless otherwise.)
    cfg.alpn_protocols = vec![b"postgresql".to_vec()];
    Ok(Some(PgTls(Arc::new(cfg))))
}

/// Takes any certificate (`require`).
#[derive(Debug)]
struct NoCheck(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoCheck {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.0.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// TLS for tokio-postgres.
#[derive(Clone)]
pub struct PgTls(Arc<ClientConfig>);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl<S> MakeTlsConnect<S> for PgTls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = Stream<S>;
    type TlsConnect = Connect;
    type Error = BoxError;
    fn make_tls_connect(&mut self, host: &str) -> Result<Connect, BoxError> {
        Ok(Connect {
            cfg: self.0.clone(),
            host: ServerName::try_from(host.to_string())?,
        })
    }
}

pub struct Connect {
    cfg: Arc<ClientConfig>,
    host: ServerName<'static>,
}

impl<S> TlsConnect<S> for Connect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = Stream<S>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Stream<S>, BoxError>> + Send>>;
    fn connect(self, io: S) -> Self::Future {
        Box::pin(async move {
            let c = tokio_rustls::TlsConnector::from(self.cfg);
            Ok(Stream(c.connect(self.host, io).await?))
        })
    }
}

pub struct Stream<S>(tokio_rustls::client::TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for Stream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Opens the pool's connections.
pub struct Opener {
    pub tls: Option<PgTls>,
    pub plain_fallback: bool,
}

type Opened = (tokio_postgres::Client, tokio::task::JoinHandle<()>);

impl deadpool_postgres::Connect for Opener {
    fn connect(
        &self,
        cfg: &tokio_postgres::Config,
    ) -> Pin<Box<dyn Future<Output = Result<Opened, tokio_postgres::Error>> + Send + '_>> {
        let cfg = cfg.clone();
        Box::pin(async move {
            let Some(tls) = &self.tls else {
                let (c, conn) = cfg.connect(tokio_postgres::NoTls).await?;
                return Ok((c, tokio::spawn(run(conn))));
            };
            match cfg.connect(tls.clone()).await {
                Ok((c, conn)) => Ok((c, tokio::spawn(run(conn)))),
                // (An answer of the server, e.g. a wrong password, stands.)
                Err(e) if self.plain_fallback && e.as_db_error().is_none() => {
                    let mut plain = cfg;
                    plain.ssl_mode(SslMode::Disable);
                    let (c, conn) = plain.connect(tokio_postgres::NoTls).await.map_err(|_| e)?;
                    Ok((c, tokio::spawn(run(conn))))
                }
                Err(e) => Err(e),
            }
        })
    }
}

async fn run(conn: impl Future<Output = Result<(), tokio_postgres::Error>>) {
    if let Err(e) = conn.await {
        tracing::warn!(err = %e, "postgres: connection failed");
    }
}

#[cfg(test)]
mod tests;
