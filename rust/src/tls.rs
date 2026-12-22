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

/// How often [`ReloadingCert`] checks the files' modification times.
pub const CERT_RELOAD_CHECK: Duration = Duration::from_secs(60);

/// A server certificate resolver that reloads the cert/key files when
/// either file's modification time changes (checked at most every
/// `check` interval, on handshakes). A new pair that fails to load (bad
/// PEM, key not matching the certificate, half-written renewal) is
/// logged and the previous certificate keeps being served.
pub struct ReloadingCert {
    cert_file: String,
    key_file: String,
    check: Duration,
    on_load: Option<OnCertLoad>,
    state: Mutex<CertState>,
}

struct CertState {
    key: Arc<CertifiedKey>,
    mtimes: (Option<SystemTime>, Option<SystemTime>),
    checked: Instant,
}

impl std::fmt::Debug for ReloadingCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadingCert")
            .field("cert_file", &self.cert_file)
            .finish_non_exhaustive()
    }
}

fn mtime(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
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
        let mtimes = (mtime(cert_file), mtime(key_file));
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
                mtimes,
                checked: Instant::now(),
            }),
        })
    }

    /// The certificate to serve now, reloading it first if due and changed.
    pub fn current(&self) -> Arc<CertifiedKey> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.checked.elapsed() >= self.check {
            st.checked = Instant::now();
            let mtimes = (mtime(&self.cert_file), mtime(&self.key_file));
            if mtimes != st.mtimes {
                // Recorded even when loading fails: retried once either
                // file changes again (e.g. the key lands after the cert).
                st.mtimes = mtimes;
                match load_certified_key(&self.cert_file, &self.key_file) {
                    Ok(k) => {
                        eprintln!("tls: reloaded certificate {}", self.cert_file);
                        st.key = Arc::new(k);
                        if let Some(f) = &self.on_load {
                            f(cert_not_after(&st.key.cert[0]));
                        }
                    }
                    Err(e) => eprintln!(
                        "tls: reloading {} failed, keeping the current certificate: {e}",
                        self.cert_file
                    ),
                }
            }
        }
        st.key.clone()
    }
}

impl ResolvesServerCert for ReloadingCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// A server config serving `cert_file`/`key_file`, reloaded on change
/// (see [`ReloadingCert`]).
pub fn reloading_server_config(
    cert_file: &str,
    key_file: &str,
    on_load: Option<OnCertLoad>,
) -> Result<Arc<ServerConfig>, String> {
    let r = ReloadingCert::new(cert_file, key_file, CERT_RELOAD_CHECK, on_load)?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(r));
    Ok(Arc::new(cfg))
}

/// The NotAfter of a DER X.509 certificate (minimal DER walk:
/// Certificate -> tbsCertificate -> validity), or None if unreadable.
pub fn cert_not_after(der: &[u8]) -> Option<DateTime<Utc>> {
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
    let (_, _, after) = tlv(validity)?;
    let (tag, t, _) = tlv(after)?;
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

/// Client config verifying against the Mozilla root set, or (when `insecure`)
/// accepting any certificate — for internal upstreams with private CAs.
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
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let cfg = ClientConfig::builder_with_provider(provider())
                    .with_safe_default_protocol_versions()
                    .expect("tls versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                Arc::new(cfg)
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
