//! The CA certificates outgoing TLS connections (object store, database) are
//! checked against: those of the system, as in Go, so that a private CA
//! installed on it is accepted.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::tls::BoxIo;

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

/// Adds the certificates of a PEM text, each once; ones that cannot be used are
/// skipped.
fn add_pem(roots: &mut RootCertStore, pem: &[u8]) {
    for cert in CertificateDer::pem_slice_iter(pem).filter_map(Result::ok) {
        let mut one = RootCertStore::empty();
        if one.add(cert).is_ok() && !roots.roots.contains(&one.roots[0]) {
            roots.roots.append(&mut one.roots);
        }
    }
}

/// The CA certificates of a PEM file.
pub fn from_file(path: &str) -> Result<RootCertStore, String> {
    let pem = std::fs::read(path).map_err(|e| format!("tls: {path}: {e}"))?;
    let mut roots = RootCertStore::empty();
    add_pem(&mut roots, &pem);
    if roots.is_empty() {
        return Err(format!("tls: {path}: no usable CA certificate"));
    }
    Ok(roots)
}

/// The CA certificates this system trusts: `SSL_CERT_FILE` / `SSL_CERT_DIR` or
/// the usual places; the Mozilla set built into the program when there are none.
pub fn system() -> RootCertStore {
    of(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
}

fn of(var: impl Fn(&str) -> Option<String>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let files = match var("SSL_CERT_FILE") {
        Some(f) => vec![f],
        None => FILES.iter().map(|f| f.to_string()).collect(),
    };
    if let Some(pem) = files.iter().find_map(|f| std::fs::read(f).ok()) {
        add_pem(&mut roots, &pem);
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
            add_pem(&mut roots, &pem);
        }
    }
    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    roots
}

/// A client config checking servers against `roots`.
pub fn client_config(roots: RootCertStore) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("tls versions");
    let roots = Arc::new(roots);
    let cfg = match WebPkiServerVerifier::builder_with_provider(roots.clone(), provider).build() {
        Ok(inner) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SystemVerifier { inner, roots }))
            .with_no_client_auth(),
        // Without a single root nothing can be verified: every handshake
        // fails.
        Err(_) => builder.with_root_certificates(roots).with_no_client_auth(),
    };
    Arc::new(cfg)
}

/// The web PKI verifier, except that a server certificate that is itself one
/// of the trusted certificates is accepted (for the names it holds, while it
/// is valid): a self-signed one made by `openssl req -x509` is a CA
/// certificate, which web PKI refuses as a server's even when it is trusted.
#[derive(Debug)]
struct SystemVerifier {
    inner: Arc<WebPkiServerVerifier>,
    roots: Arc<RootCertStore>,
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
        let mut own = RootCertStore::empty();
        let trusted = r.is_err()
            && own.add(end_entity.clone().into_owned()).is_ok()
            && self.roots.roots.contains(&own.roots[0]);
        if !trusted {
            return r;
        }
        let bad = |e| Err(rustls::Error::InvalidCertificate(e));
        let secs = now.as_secs() as i64;
        match crate::tls::cert_validity(end_entity) {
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
            let mut roots = RootCertStore::empty();
            add_pem(&mut roots, ca);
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
        assert!(!shake(cert, key, b"", "mail.test").await, "no roots");
        let (own, own_key): (&[u8], &[u8]) = (
            include_bytes!("../testdata/tls-cert.pem"),
            include_bytes!("../testdata/tls-key.pem"),
        );
        assert!(shake(own, own_key, own, "localhost").await);
        assert!(!shake(own, own_key, own, "mail.test").await);
        assert!(!shake(own, own_key, ca, "localhost").await);
    }
}
