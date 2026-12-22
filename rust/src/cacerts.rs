//! The CA certificates outgoing TLS connections (object store, database) are
//! checked against: those of the system, as in Go, so that a private CA
//! installed on it is accepted.

use std::sync::{Arc, OnceLock};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};

use crate::tls::BoxIo;

/// Where systems keep their CA certificates (as Go's crypto/x509 looks for
/// them): the first file that exists, else every file of the directories.
const FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];
const DIRS: &[&str] = &["/etc/ssl/certs", "/etc/pki/tls/certs"];

/// Adds the certificates of a PEM text; ones that cannot be used are skipped.
fn add_pem(roots: &mut RootCertStore, pem: &[u8]) {
    let certs = CertificateDer::pem_slice_iter(pem).filter_map(Result::ok);
    roots.add_parsable_certificates(certs);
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
    let own_dirs = var("SSL_CERT_DIR");
    if roots.is_empty() || own_dirs.is_some() {
        let dirs: Vec<String> = match own_dirs {
            Some(d) => d.split(':').map(str::to_string).collect(),
            None => DIRS.iter().map(|d| d.to_string()).collect(),
        };
        let entries = dirs.iter().filter_map(|d| std::fs::read_dir(d).ok());
        for entry in entries.flatten().flatten() {
            if let Ok(pem) = std::fs::read(entry.path()) {
                add_pem(&mut roots, &pem);
            }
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
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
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
        assert_eq!(count("SSL_CERT_FILE", f), 1);
        assert!(count("SSL_CERT_DIR", d) >= 1);
        // A file that is not there: whatever else there is, never nothing.
        assert!(count("SSL_CERT_FILE", "/nonexistent") > 1);
        assert_eq!(from_file(f).unwrap().len(), 1);
        assert!(from_file("/nonexistent").is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
