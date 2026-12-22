//! TLS plumbing (tokio-rustls with the aws-lc-rs provider; post-quantum
//! X25519MLKEM768 key exchange preferred): server configuration for the
//! inbound STARTTLS listener and client configuration for upstream STARTTLS,
//! plus the boxed duplex stream type the SMTP code upgrades in place.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Utc};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};

/// A duplex byte stream (plain TCP or TLS).
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Boxed stream so a connection can be swapped from TCP to TLS mid-session.
pub type BoxIo = Box<dyn Io>;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Loads a PEM certificate chain and private key into a server config.
pub fn server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, String> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("tls: parse certificate: {e}"))?;
    if certs.is_empty() {
        return Err("tls: no certificate found".into());
    }
    let key: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| format!("tls: parse key: {e}"))?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls: {e}"))?;
    Ok(Arc::new(cfg))
}

/// Loads cert/key files into a server config.
pub fn server_config(cert_file: &str, key_file: &str) -> Result<Arc<ServerConfig>, String> {
    let c = std::fs::read(cert_file).map_err(|e| format!("tls: {cert_file}: {e}"))?;
    let k = std::fs::read(key_file).map_err(|e| format!("tls: {key_file}: {e}"))?;
    server_config_from_pem(&c, &k)
}

/// Called with the served certificate's NotAfter (when it can be read)
/// each time a certificate is loaded, e.g. to export the expiry metric.
pub type OnCertLoad = Arc<dyn Fn(Option<DateTime<Utc>>) + Send + Sync>;

/// How often [`ReloadingCert`] checks the files for a change.
pub const CERT_RELOAD_CHECK: Duration = Duration::from_secs(60);

/// A server certificate resolver that reloads the cert/key files when
/// either file's modification time or size changes: checked on handshakes at
/// most every `check` interval, and in the background
/// ([`ReloadingCert::watch`]), so the expiry metric follows a renewal while
/// nobody connects. A new pair that fails to load (bad PEM, key not matching
/// the certificate, half-written renewal) is logged, the previous certificate
/// keeps being served and the next check tries again.
pub struct ReloadingCert {
    cert_file: String,
    key_file: String,
    check: Duration,
    on_load: Option<OnCertLoad>,
    state: Mutex<CertState>,
}

struct CertState {
    key: Arc<CertifiedKey>,
    /// Of the files the served certificate was loaded from.
    stamps: [Stamp; 2],
    checked: Instant,
}

impl std::fmt::Debug for ReloadingCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadingCert")
            .field("cert_file", &self.cert_file)
            .finish_non_exhaustive()
    }
}

/// What tells whether a file changed: modification time and size.
type Stamp = (SystemTime, u64);

fn stamp(path: &str) -> std::io::Result<Stamp> {
    let m = std::fs::metadata(path)?;
    Ok((m.modified()?, m.len()))
}

fn stamps(cert_file: &str, key_file: &str) -> Result<[Stamp; 2], String> {
    let one = |f: &str| stamp(f).map_err(|e| format!("tls: {f}: {e}"));
    Ok([one(cert_file)?, one(key_file)?])
}

fn load_certified_key(cert_file: &str, key_file: &str) -> Result<CertifiedKey, String> {
    use rustls::pki_types::pem::PemObject;
    let c = std::fs::read(cert_file).map_err(|e| format!("tls: {cert_file}: {e}"))?;
    let k = std::fs::read(key_file).map_err(|e| format!("tls: {key_file}: {e}"))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&c)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("tls: parse certificate: {e}"))?;
    if certs.is_empty() {
        return Err("tls: no certificate found".into());
    }
    let key = PrivateKeyDer::from_pem_slice(&k).map_err(|e| format!("tls: parse key: {e}"))?;
    CertifiedKey::from_der(certs, key, &provider()).map_err(|e| format!("tls: {e}"))
}

impl ReloadingCert {
    /// Loads the pair now (an error here is a startup error).
    pub fn new(
        cert_file: &str,
        key_file: &str,
        check: Duration,
        on_load: Option<OnCertLoad>,
    ) -> Result<Self, String> {
        let stamps = stamps(cert_file, key_file)?;
        let key = Arc::new(load_certified_key(cert_file, key_file)?);
        if let Some(f) = &on_load {
            f(cert_not_after(&key.cert[0]));
        }
        Ok(ReloadingCert {
            cert_file: cert_file.into(),
            key_file: key_file.into(),
            check,
            on_load,
            state: Mutex::new(CertState {
                key,
                stamps,
                checked: Instant::now(),
            }),
        })
    }

    /// The certificate to serve now, reloading it first if due and changed.
    pub fn current(&self) -> Arc<CertifiedKey> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.checked.elapsed() >= self.check {
            self.reload(&mut st);
        }
        st.key.clone()
    }

    fn reload(&self, st: &mut CertState) {
        st.checked = Instant::now();
        let file = self.cert_file.as_str();
        let new = match stamps(&self.cert_file, &self.key_file) {
            Ok(s) if s == st.stamps => return,
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(
                    file,
                    err,
                    "tls certificate reload: stat failed, keeping the current certificate"
                );
                return;
            }
        };
        match load_certified_key(&self.cert_file, &self.key_file) {
            Ok(k) => {
                let not_after = cert_not_after(&k.cert[0]);
                st.key = Arc::new(k);
                st.stamps = new;
                tracing::info!(
                    file,
                    not_after = not_after.map(|t| t.to_rfc3339()),
                    "tls certificate reloaded"
                );
                if let Some(f) = &self.on_load {
                    f(not_after);
                }
            }
            // The stamps stay those of the served pair: tried again at the
            // next check, whatever made it fail.
            Err(err) => tracing::warn!(
                file,
                err,
                "tls certificate reload failed, keeping the current certificate"
            ),
        }
    }

    /// Checks the files every `check` interval for as long as the
    /// certificate is in use.
    async fn watch(this: std::sync::Weak<Self>, check: Duration) {
        loop {
            tokio::time::sleep(check).await;
            let Some(cert) = this.upgrade() else { return };
            let _ = tokio::task::spawn_blocking(move || {
                let mut st = cert.state.lock().unwrap_or_else(|e| e.into_inner());
                cert.reload(&mut st);
            })
            .await;
        }
    }
}

impl ResolvesServerCert for ReloadingCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// A server config serving `cert_file`/`key_file`, reloaded on change
/// (see [`ReloadingCert`]), also in the background when called within a
/// Tokio runtime.
pub fn reloading_server_config(
    cert_file: &str,
    key_file: &str,
    on_load: Option<OnCertLoad>,
) -> Result<Arc<ServerConfig>, String> {
    let r = Arc::new(ReloadingCert::new(
        cert_file,
        key_file,
        CERT_RELOAD_CHECK,
        on_load,
    )?);
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(ReloadingCert::watch(Arc::downgrade(&r), CERT_RELOAD_CHECK));
    }
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(r);
    Ok(Arc::new(cfg))
}

/// The NotAfter of a DER X.509 certificate, or None if unreadable.
pub fn cert_not_after(der: &[u8]) -> Option<DateTime<Utc>> {
    cert_validity(der).map(|v| v.1)
}

/// NotBefore and NotAfter of a DER X.509 certificate (minimal DER walk:
/// Certificate -> tbsCertificate -> validity), or None if unreadable.
fn cert_validity(der: &[u8]) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    /// Splits one TLV off `b`: (tag, contents, rest).
    fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, b) = b.split_first()?;
        let (&l0, mut b) = b.split_first()?;
        let len = if l0 < 0x80 {
            l0 as usize
        } else {
            let n = (l0 & 0x7f) as usize;
            if n == 0 || n > 4 || b.len() < n {
                return None;
            }
            let v = b[..n].iter().fold(0usize, |a, &x| (a << 8) | x as usize);
            b = &b[n..];
            v
        };
        if b.len() < len {
            return None;
        }
        Some((tag, &b[..len], &b[len..]))
    }
    let (_, cert, _) = tlv(der).filter(|t| t.0 == 0x30)?;
    let (_, tbs, _) = tlv(cert).filter(|t| t.0 == 0x30)?;
    let mut rest = tbs;
    let (tag, _, r) = tlv(rest)?;
    if tag == 0xa0 {
        rest = r; // explicit version
    }
    // serialNumber, signature, issuer
    for _ in 0..3 {
        rest = tlv(rest)?.2;
    }
    let (_, validity, _) = tlv(rest).filter(|t| t.0 == 0x30)?;
    let (tag, t, after) = tlv(validity)?;
    let from = asn1_time(tag, t)?;
    let (tag, t, _) = tlv(after)?;
    Some((from, asn1_time(tag, t)?))
}

/// A UTCTime or GeneralizedTime value.
fn asn1_time(tag: u8, t: &[u8]) -> Option<DateTime<Utc>> {
    let t = std::str::from_utf8(t).ok()?;
    let full = match tag {
        // UTCTime YYMMDDHHMMSSZ: 50..99 -> 19xx (RFC 5280 4.1.2.5.1).
        0x17 => {
            let yy: u32 = t.get(..2)?.parse().ok()?;
            format!("{}{t}", if yy >= 50 { "19" } else { "20" })
        }
        0x18 => t.to_string(),
        _ => return None,
    };
    let naive =
        chrono::NaiveDateTime::parse_from_str(full.strip_suffix('Z')?, "%Y%m%d%H%M%S").ok()?;
    Some(naive.and_utc())
}

/// Where the system's CA certificates are (the places Go's crypto/x509 looks
/// on Linux): the first bundle that can be read, and every file in the
/// directories.
const CA_FILES: [&str; 6] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
const CA_DIRS: [&str; 2] = ["/etc/ssl/certs", "/etc/pki/tls/certs"];

/// The CA certificates of the first readable file of `files` and of all
/// files in `dirs`, each once.
fn read_ca_certs(files: &[String], dirs: &[String]) -> Vec<CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut add = |pem: &[u8]| {
        for c in CertificateDer::pem_slice_iter(pem).flatten() {
            if seen.insert(c.clone()) {
                out.push(c);
            }
        }
    };
    if let Some(pem) = files.iter().find_map(|f| std::fs::read(f).ok()) {
        add(&pem);
    }
    for d in dirs {
        let Ok(entries) = std::fs::read_dir(d) else {
            continue;
        };
        for e in entries.flatten() {
            if let Ok(pem) = std::fs::read(e.path()) {
                add(&pem);
            }
        }
    }
    out
}

/// The CA certificates peers are verified against: the system's, with
/// `SSL_CERT_FILE` / `SSL_CERT_DIR` in place of its file / directories.
/// Empty when the system has none and neither is set (the roots compiled in
/// are used then, so a minimal container works).
fn system_ca_certs() -> (Vec<CertificateDer<'static>>, bool) {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (file, dir) = (var("SSL_CERT_FILE"), var("SSL_CERT_DIR"));
    let set = file.is_some() || dir.is_some();
    let files = match file {
        Some(f) => vec![f],
        None => CA_FILES.map(String::from).to_vec(),
    };
    let dirs = match dir {
        Some(d) => d.split(':').map(String::from).collect(),
        None => CA_DIRS.map(String::from).to_vec(),
    };
    (read_ca_certs(&files, &dirs), set)
}

/// Verifies peers against `cas`.
fn verifying_config(cas: &[CertificateDer<'static>], builtin: bool) -> ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(cas.iter().cloned());
    if added == 0 && builtin {
        tracing::warn!("no system CA certificates found; using the compiled-in ones");
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else if ignored > 0 {
        tracing::warn!(ignored, "CA certificates that cannot be used");
    }
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions");
    let roots = Arc::new(roots);
    match rustls::client::WebPkiServerVerifier::builder_with_provider(roots.clone(), provider())
        .build()
    {
        Ok(inner) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SystemVerifier {
                inner,
                trusted: cas.iter().cloned().collect(),
            }))
            .with_no_client_auth(),
        // Without a single root nothing can be verified: every handshake
        // fails.
        Err(_) => builder.with_root_certificates(roots).with_no_client_auth(),
    }
}

/// The web PKI verifier, except that a server certificate that is itself one
/// of the trusted certificates is accepted (for the names it holds, while it
/// is valid): a self-signed one made by `openssl req -x509` is a CA
/// certificate, which web PKI refuses as a server's even when it is trusted.
#[derive(Debug)]
struct SystemVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    trusted: std::collections::HashSet<CertificateDer<'static>>,
}

impl ServerCertVerifier for SystemVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let r = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        if r.is_ok() || !self.trusted.contains(end_entity) {
            return r;
        }
        let bad = |e| Err(rustls::Error::InvalidCertificate(e));
        let secs = now.as_secs() as i64;
        match cert_validity(end_entity) {
            Some((from, _)) if secs < from.timestamp() => {
                return bad(rustls::CertificateError::NotValidYet)
            }
            Some((_, to)) if secs > to.timestamp() => {
                return bad(rustls::CertificateError::Expired)
            }
            Some(_) => {}
            None => return bad(rustls::CertificateError::BadEncoding),
        }
        let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_name(&cert, server_name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Client config verifying against the system's CA certificates (see
/// [`system_ca_certs`]), or (when `insecure`) accepting any certificate.
pub fn client_config(insecure: bool) -> Arc<ClientConfig> {
    static VERIFIED: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static INSECURE: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if insecure {
        INSECURE
            .get_or_init(|| {
                let p = provider();
                let cfg = ClientConfig::builder_with_provider(p.clone())
                    .with_safe_default_protocol_versions()
                    .expect("tls versions")
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoVerify(p)))
                    .with_no_client_auth();
                Arc::new(cfg)
            })
            .clone()
    } else {
        VERIFIED
            .get_or_init(|| {
                let (cas, chosen) = system_ca_certs();
                Arc::new(verifying_config(&cas, !chosen))
            })
            .clone()
    }
}

/// Upgrades `io` to TLS as a client for `host`.
pub async fn connect(io: BoxIo, host: &str, insecure: bool) -> Result<BoxIo, String> {
    let name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("tls: server name {host:?}: {e}"))?;
    let tls = tokio_rustls::TlsConnector::from(client_config(insecure))
        .connect(name, io)
        .await
        .map_err(|e| format!("tls handshake: {e}"))?;
    Ok(Box::new(tls))
}

/// Upgrades `io` to TLS as a server.
pub async fn accept(io: BoxIo, cfg: Arc<ServerConfig>) -> std::io::Result<BoxIo> {
    let tls = tokio_rustls::TlsAcceptor::from(cfg).accept(io).await?;
    Ok(Box::new(tls))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_mtime(path: &std::path::Path, secs: u64) {
        let f = std::fs::File::options().write(true).open(path).unwrap();
        f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }

    #[test]
    fn not_after_parsed() {
        use rustls::pki_types::pem::PemObject;
        let der = |pem: &[u8]| CertificateDer::pem_slice_iter(pem).next().unwrap().unwrap();
        let a = cert_not_after(&der(include_bytes!("../testdata/tls-cert.pem"))).unwrap();
        assert_eq!(a.to_rfc3339(), "2126-11-01T22:38:04+00:00");
        let b = cert_not_after(&der(include_bytes!("../testdata/tls-cert2.pem"))).unwrap();
        assert_eq!(b.format("%Y").to_string(), "2036");
        assert!(cert_not_after(b"\x30\x03junk").is_none());
    }

    #[test]
    fn reloads_on_mtime_change_and_keeps_old_on_bad_pair() {
        let dir = std::env::temp_dir().join(format!("secmail-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cf, kf) = (dir.join("cert.pem"), dir.join("key.pem"));
        let write = |c: &[u8], k: &[u8], t: u64| {
            std::fs::write(&cf, c).unwrap();
            std::fs::write(&kf, k).unwrap();
            set_mtime(&cf, t);
            set_mtime(&kf, t);
        };
        let (c1, k1): (&[u8], &[u8]) = (
            include_bytes!("../testdata/tls-cert.pem"),
            include_bytes!("../testdata/tls-key.pem"),
        );
        let (c2, k2): (&[u8], &[u8]) = (
            include_bytes!("../testdata/tls-cert2.pem"),
            include_bytes!("../testdata/tls-key2.pem"),
        );
        write(c1, k1, 1_000);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let hook: OnCertLoad = Arc::new(move |t| s2.lock().unwrap().push(t.unwrap()));
        let r = ReloadingCert::new(
            cf.to_str().unwrap(),
            kf.to_str().unwrap(),
            Duration::ZERO,
            Some(hook),
        )
        .unwrap();
        let first = r.current();
        assert!(Arc::ptr_eq(&first, &r.current()), "unchanged: no reload");

        // A renewal is picked up and the metric hook sees the new expiry.
        write(c2, k2, 2_000);
        let second = r.current();
        assert_ne!(second.cert[0], first.cert[0]);
        let years: Vec<String> = seen
            .lock()
            .unwrap()
            .iter()
            .map(|t| t.format("%Y").to_string())
            .collect();
        assert_eq!(years, ["2126", "2036"]);

        // A mismatched or garbage pair keeps the current certificate.
        write(c1, k2, 3_000);
        assert_eq!(r.current().cert[0], second.cert[0]);
        write(b"garbage", b"garbage", 4_000);
        assert_eq!(r.current().cert[0], second.cert[0]);
        assert_eq!(seen.lock().unwrap().len(), 2);
        // What failed is tried again without the files' stamps moving on.
        write(c1, k2, 4_500);
        assert_eq!(r.current().cert[0], second.cert[0]);
        std::fs::write(&kf, k1).unwrap();
        set_mtime(&kf, 4_500);
        assert_eq!(r.current().cert[0], first.cert[0]);
        // A file missing for a moment is no change.
        std::fs::remove_file(&kf).unwrap();
        assert_eq!(r.current().cert[0], first.cert[0]);
        write(b"garbage", b"garbage", 4_600);

        // The check interval bounds how often files are looked at.
        let slow = ReloadingCert::new(
            cf.to_str().unwrap(),
            kf.to_str().unwrap(),
            Duration::from_secs(3600),
            None,
        );
        assert!(slow.is_err(), "garbage on disk: startup load fails");
        write(c1, k1, 5_000);
        let slow = ReloadingCert::new(
            cf.to_str().unwrap(),
            kf.to_str().unwrap(),
            Duration::from_secs(3600),
            None,
        )
        .unwrap();
        let before = slow.current();
        write(c2, k2, 6_000);
        assert!(Arc::ptr_eq(&before, &slow.current()), "not checked yet");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A renewal is picked up while nobody connects.
    #[tokio::test]
    async fn reloads_in_the_background() {
        let dir = std::env::temp_dir().join(format!("secmail-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cf, kf) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cf, include_bytes!("../testdata/tls-cert.pem")).unwrap();
        std::fs::write(&kf, include_bytes!("../testdata/tls-key.pem")).unwrap();
        let loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let l2 = loads.clone();
        let hook: OnCertLoad = Arc::new(move |_| {
            l2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        let (c, k) = (cf.to_str().unwrap(), kf.to_str().unwrap());
        let r = Arc::new(ReloadingCert::new(c, k, CERT_RELOAD_CHECK, Some(hook)).unwrap());
        let every = Duration::from_millis(20);
        let task = tokio::spawn(ReloadingCert::watch(Arc::downgrade(&r), every));
        std::fs::write(&kf, include_bytes!("../testdata/tls-key2.pem")).unwrap();
        std::fs::write(&cf, include_bytes!("../testdata/tls-cert2.pem")).unwrap();
        for _ in 0..200 {
            if loads.load(std::sync::atomic::Ordering::SeqCst) == 2 {
                break;
            }
            tokio::time::sleep(every).await;
        }
        assert_eq!(loads.load(std::sync::atomic::Ordering::SeqCst), 2);
        drop(r);
        let ended = tokio::time::timeout(Duration::from_secs(5), task).await;
        assert!(ended.is_ok(), "ends with the certificate's use");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Peers are verified against the CA certificates of the files and
    /// directories given.
    #[tokio::test]
    async fn peers_verified_against_the_ca_store() {
        async fn shake(
            cert: &[u8],
            key: &[u8],
            cas: &[CertificateDer<'static>],
            name: &str,
        ) -> bool {
            let srv = server_config_from_pem(cert, key).unwrap();
            let (a, b) = tokio::io::duplex(64 << 10);
            let srv = tokio::spawn(accept(Box::new(a), srv));
            let name = ServerName::try_from(name.to_string()).unwrap();
            let cfg = Arc::new(verifying_config(cas, false));
            let ok = tokio_rustls::TlsConnector::from(cfg)
                .connect(name, b)
                .await
                .is_ok();
            let _ = srv.await;
            ok
        }
        let dir = std::env::temp_dir().join(format!("secmail-ca-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca: &[u8] = include_bytes!("../testdata/tls-ca.pem");
        std::fs::write(dir.join("a.pem"), ca).unwrap();
        std::fs::write(dir.join("again.pem"), ca).unwrap();
        std::fs::write(dir.join("junk"), b"no certificate").unwrap();
        let path = |f: &str| dir.join(f).to_str().unwrap().to_string();
        let none = path("missing");
        let by_dir = read_ca_certs(std::slice::from_ref(&none), &[none.clone(), path("")]);
        let by_file = read_ca_certs(&[none, path("a.pem"), path("junk")], &[]);
        assert_eq!((by_dir.len(), &by_dir), (1, &by_file));
        let (cert, key): (&[u8], &[u8]) = (
            include_bytes!("../testdata/tls-signed.pem"),
            include_bytes!("../testdata/tls-signed-key.pem"),
        );
        assert!(shake(cert, key, &by_file, "mail.test").await);
        assert!(shake(cert, key, &by_file, "127.0.0.1").await);
        assert!(!shake(cert, key, &by_file, "other.test").await);
        assert!(!shake(cert, key, &[], "mail.test").await, "no roots");
        // A self-signed CA certificate served by the host itself is trusted
        // when it is in the store, for its names only.
        let (own, own_key): (&[u8], &[u8]) = (
            include_bytes!("../testdata/tls-cert.pem"),
            include_bytes!("../testdata/tls-key.pem"),
        );
        std::fs::write(dir.join("own.pem"), own).unwrap();
        let trusted = read_ca_certs(&[path("own.pem")], &[]);
        assert!(shake(own, own_key, &trusted, "localhost").await);
        assert!(!shake(own, own_key, &trusted, "mail.test").await);
        assert!(!shake(own, own_key, &by_file, "localhost").await);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A STARTTLS handshake against a reloading config serves the cert.
    #[tokio::test]
    async fn reloading_config_handshakes() {
        let dir = std::env::temp_dir().join(format!("secmail-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cf, kf) = (dir.join("cert.pem"), dir.join("key.pem"));
        std::fs::write(&cf, include_bytes!("../testdata/tls-cert2.pem")).unwrap();
        std::fs::write(&kf, include_bytes!("../testdata/tls-key2.pem")).unwrap();
        let cfg =
            reloading_server_config(cf.to_str().unwrap(), kf.to_str().unwrap(), None).unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(accept(Box::new(a), cfg));
        let cli = connect(Box::new(b), "localhost", true).await;
        assert!(cli.is_ok(), "{:?}", cli.err());
        assert!(srv.await.unwrap().is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
