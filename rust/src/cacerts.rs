//! The CA certificates servers we connect to (upstream STARTTLS, webhooks) are
//! verified against: the system's, as Go's crypto/x509 finds them, with
//! `SSL_CERT_FILE` and `SSL_CERT_DIR` honoured.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};

use crate::tls;

/// Client config verifying against the system's CA certificates, read once.
pub fn system_client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let (cas, chosen) = system_ca_certs();
            Arc::new(verifying_config(&cas, !chosen))
        })
        .clone()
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
    let builder = ClientConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions");
    let roots = Arc::new(roots);
    match rustls::client::WebPkiServerVerifier::builder_with_provider(
        roots.clone(),
        tls::provider(),
    )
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
        match tls::cert_validity(end_entity) {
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

#[cfg(test)]
mod tests {
    use super::*;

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
            let srv = tls::server_config_from_pem(cert, key).unwrap();
            let (a, b) = tokio::io::duplex(64 << 10);
            let srv = tokio::spawn(tls::accept(Box::new(a), srv));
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
}
