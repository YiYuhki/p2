//! The CA certificates outgoing TLS connections (object store, database) are
//! checked against: those of the system, as in Go, so that a private CA
//! installed on it is accepted.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};

use crate::tls::BoxIo;

/// Certificates that are trusted.
#[derive(Clone, Debug)]
pub struct Roots {
    anchors: RootCertStore,
    /// As they are in the files (none for the built-in set).
    certs: Vec<CertificateDer<'static>>,
}

impl Roots {
    fn empty() -> Self {
        Roots {
            anchors: RootCertStore::empty(),
            certs: Vec::new(),
        }
    }

    /// Adds the certificates of a PEM text, each once (a system's bundle and
    /// directories hold the same ones); ones that cannot be used are skipped.
    fn add_pem(&mut self, pem: &[u8]) {
        for c in CertificateDer::pem_slice_iter(pem).filter_map(Result::ok) {
            if !self.certs.contains(&c) && self.anchors.add(c.clone()).is_ok() {
                self.certs.push(c);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }
}

/// Checks a server's certificate as Go's crypto/x509 does: also one that is
/// itself among the trusted certificates (self-signed) is accepted, which the
/// verifier of rustls refuses when it says it is a CA.
#[derive(Debug)]
pub struct Verifier {
    webpki: Arc<WebPkiServerVerifier>,
    trusted: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
    /// Whether it must be for the name connected to.
    name: bool,
}

impl Verifier {
    pub fn new(roots: Roots, name: bool) -> Result<Self, String> {
        let provider = provider();
        let webpki =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots.anchors), provider.clone())
                .build()
                .map_err(|e| format!("tls: CA certificates: {e}"))?;
        Ok(Verifier {
            webpki,
            trusted: roots.certs,
            provider,
            name,
        })
    }

    fn is_for(
        &self,
        cert: &CertificateDer<'_>,
        name: &ServerName<'_>,
    ) -> Result<(), rustls::Error> {
        if !self.name {
            return Ok(());
        }
        rustls::client::verify_server_name(&ParsedCertificate::try_from(cert)?, name)
    }
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.trusted.iter().any(|t| t == cert) {
            let end = crate::tls::cert_not_after(cert).map(|t| t.timestamp());
            if end.map_or(true, |t| t < now.as_secs() as i64) {
                return Err(CertificateError::Expired.into());
            }
            self.is_for(cert, name)?;
            return Ok(ServerCertVerified::assertion());
        }
        let r = (self.webpki).verify_server_cert(cert, intermediates, name, ocsp, now);
        match r {
            // (Looked at after the chain.)
            Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) if !self.name => Ok(ServerCertVerified::assertion()),
            r => r,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.provider.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

/// Where systems keep their CA certificates (as Go's crypto/x509 looks for
/// them): the first file that exists and every file of the directories.
const FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
const DIRS: &[&str] = &["/etc/ssl/certs", "/etc/pki/tls/certs"];

/// The CA certificates of a PEM file.
pub fn from_file(path: &str) -> Result<Roots, String> {
    let pem = std::fs::read(path).map_err(|e| format!("tls: {path}: {e}"))?;
    let mut roots = Roots::empty();
    roots.add_pem(&pem);
    if roots.is_empty() {
        return Err(format!("tls: {path}: no usable CA certificate"));
    }
    Ok(roots)
}

/// The CA certificates this system trusts: `SSL_CERT_FILE` / `SSL_CERT_DIR` or
/// the usual places; the Mozilla set built into the program when there are none.
pub fn system() -> Roots {
    of(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
}

fn of(var: impl Fn(&str) -> Option<String>) -> Roots {
    let mut roots = Roots::empty();
    let files = match var("SSL_CERT_FILE") {
        Some(f) => vec![f],
        None => FILES.iter().map(|f| f.to_string()).collect(),
    };
    if let Some(pem) = files.iter().find_map(|f| std::fs::read(f).ok()) {
        roots.add_pem(&pem);
    }
    // As in Go also with SSL_CERT_FILE set: a private CA named there is an
    // addition to the directories' ones, not the only one.
    let dirs: Vec<String> = match var("SSL_CERT_DIR") {
        Some(d) => d.split(':').map(str::to_string).collect(),
        None => DIRS.iter().map(|d| d.to_string()).collect(),
    };
    let entries = dirs.iter().filter_map(|d| std::fs::read_dir(d).ok());
    for entry in entries.flatten().flatten() {
        if let Ok(pem) = std::fs::read(entry.path()) {
            roots.add_pem(&pem);
        }
    }
    if roots.is_empty() {
        roots
            .anchors
            .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    roots
}

/// A client config checking servers against `roots`.
pub fn client_config(roots: Roots) -> Arc<ClientConfig> {
    // (Without any certificate nothing is trusted, but `system` never is.)
    let verifier = Verifier::new(roots, true).expect("CA certificates");
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Arc::new(cfg)
}

/// [`client_config`] with the certificates of the system.
pub fn system_client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| client_config(system())).clone()
}

/// Upgrades `io` to TLS as a client for `host`.
pub async fn connect(io: BoxIo, host: &str, cfg: Arc<ClientConfig>) -> Result<BoxIo, String> {
    let name = ServerName::try_from(host.to_string())
        .map_err(|e| format!("tls: server name {host:?}: {e}"))?;
    let tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(name, io)
        .await
        .map_err(|e| format!("tls handshake: {e}"))?;
    Ok(Box::new(tls))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificates_of_the_system() {
        let dir = std::env::temp_dir().join(format!("secmail-ca-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("ca.pem");
        std::fs::write(&file, include_bytes!("../testdata/tls-cert2.pem")).unwrap();
        let (f, d) = (file.to_str().unwrap(), dir.to_str().unwrap());
        let count = |k: &str, v: &str| of(|n| (n == k).then(|| v.to_string())).len();
        assert_eq!(
            of(|k| match k {
                "SSL_CERT_FILE" => Some(f.to_string()),
                _ => Some("/nonexistent".to_string()),
            })
            .len(),
            1
        );
        assert!(count("SSL_CERT_FILE", f) >= 1);
        assert!(count("SSL_CERT_DIR", d) >= 1);
        let both = |k: &str| match k {
            "SSL_CERT_FILE" => Some(f.to_string()),
            _ => Some(d.to_string()),
        };
        assert_eq!(of(both).len(), 1, "each once");
        // A file that is not there: whatever else there is, never nothing.
        assert!(count("SSL_CERT_FILE", "/nonexistent") > 1);
        assert_eq!(from_file(f).unwrap().len(), 1);
        assert!(from_file("/nonexistent").is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Servers are accepted by a CA in the store, or when they are in it
    /// themselves, for their own names.
    #[tokio::test]
    async fn servers_verified_against_the_roots() {
        async fn shake(cert: &[u8], key: &[u8], ca: &[u8], name: &str) -> bool {
            let srv = crate::tls::server_config_from_pem(cert, key).unwrap();
            let (a, b) = tokio::io::duplex(64 << 10);
            let srv = tokio::spawn(crate::tls::accept(Box::new(a), srv));
            let mut roots = Roots::empty();
            roots.add_pem(ca);
            let ok = connect(Box::new(b), name, client_config(roots))
                .await
                .is_ok();
            let _ = srv.await;
            ok
        }
        let ca: &[u8] = include_bytes!("../testdata/tls-ca.pem");
        let (cert, key): (&[u8], &[u8]) = (
            include_bytes!("../testdata/tls-signed.pem"),
            include_bytes!("../testdata/tls-signed-key.pem"),
        );
        assert!(shake(cert, key, ca, "mail.test").await);
        assert!(shake(cert, key, ca, "127.0.0.1").await);
        assert!(!shake(cert, key, ca, "other.test").await);
        let (own, own_key): (&[u8], &[u8]) = (
            include_bytes!("../testdata/tls-cert.pem"),
            include_bytes!("../testdata/tls-key.pem"),
        );
        assert!(shake(own, own_key, own, "localhost").await);
        assert!(!shake(own, own_key, own, "mail.test").await);
        assert!(!shake(own, own_key, ca, "localhost").await);
    }

    #[test]
    fn a_trusted_certificate_of_the_server_itself() {
        // (Self-signed, for localhost and 127.0.0.1, marked as a CA.)
        let own = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tls-cert.pem");
        let other = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tls-cert2.pem");
        let cert = CertificateDer::from_pem_file(own).unwrap();
        let ok = |file: &str, by_name: bool, name: &str, at: u64| {
            let v = Verifier::new(from_file(file).unwrap(), by_name).unwrap();
            let name = ServerName::try_from(name.to_string()).unwrap();
            let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(at));
            v.verify_server_cert(&cert, &[], &name, &[], at).is_ok()
        };
        let now = UnixTime::now().as_secs();
        assert!(ok(own, true, "localhost", now));
        assert!(ok(own, true, "127.0.0.1", now));
        assert!(!ok(own, true, "db.test", now));
        assert!(ok(own, false, "db.test", now));
        assert!(!ok(own, true, "localhost", now + 200 * 365 * 86400));
        assert!(!ok(other, true, "localhost", now));
        assert!(!ok(other, false, "localhost", now));
    }
}
