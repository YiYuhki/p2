//! Starting up: waiting for what the gateway depends on, and its listeners.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::metrics::Metrics;
use crate::tls;

/// How long the process waits for a dependency (database, storage, Redis) to
/// become reachable, so that services may start in any order.
pub const READY_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs `connect` until it succeeds, pausing 1 s to 5 s in between; its last
/// error once `timeout` is over, or an error as soon as `stop` is set.
pub async fn wait_ready<T, F, Fut>(
    name: &str,
    timeout: Duration,
    stop: &mut watch::Receiver<bool>,
    mut connect: F,
) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, String>>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = Duration::from_secs(1);
    let mut stopped = Box::pin(async move {
        let _ = stop.wait_for(|s| *s).await;
    });
    for attempt in 1.. {
        let r = tokio::select! {
            r = connect() => r,
            _ = &mut stopped => break,
        };
        let e = match r {
            Ok(v) => {
                if attempt > 1 {
                    tracing::info!(name, attempts = attempt, "dependency ready");
                }
                return Ok(v);
            }
            Err(e) => e,
        };
        if tokio::time::Instant::now() > deadline {
            return Err(format!("{name} not ready after {timeout:?}: {e}"));
        }
        tracing::warn!(name, attempt, err = %e, "dependency not ready, retrying");
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = &mut stopped => break,
        }
        if delay < Duration::from_secs(5) {
            delay *= 2;
        }
    }
    Err("interrupted".into())
}

/// Listens on `addr`. As in Go, one without an address (`:25`) or with an
/// unspecified one stands for all addresses of the machine, IPv4 and IPv6:
/// two listeners, unless there is no IPv6.
pub async fn listen(addr: &str) -> std::io::Result<Vec<TcpListener>> {
    let port = match addr.rsplit_once(':') {
        Some(("" | "0.0.0.0" | "[::]", port)) => port.parse::<u16>().ok(),
        _ => None,
    };
    let Some(port) = port else {
        return Ok(vec![TcpListener::bind(addr).await?]);
    };
    let v4 = TcpListener::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await;
    // (The same one for port 0.)
    let port = match &v4 {
        Ok(l) => l.local_addr()?.port(),
        Err(_) => port,
    };
    let v6 = listen_v6(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)));
    match (v4, v6) {
        (Ok(a), Ok(b)) => Ok(vec![a, b]),
        // No IPv4, or no IPv6, on this machine.
        (Ok(l), Err(e)) | (Err(e), Ok(l)) if e.kind() != std::io::ErrorKind::AddrInUse => {
            Ok(vec![l])
        }
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

/// For IPv6 only, whatever the default of the system.
fn listen_v6(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::STREAM, None)?;
    s.set_only_v6(true)?;
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(1024)?;
    TcpListener::from_std(s.into())
}

/// A server config for the certificate of `component`, reloaded when its files
/// change; the metric has the expiry of the one served. Looked at regularly, so
/// that a renewal shows even while nobody connects.
pub fn serving_cert(
    metrics: &Arc<Metrics>,
    component: &'static str,
    cert_file: &str,
    key_file: &str,
    check: Duration,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let m = metrics.clone();
    let on_load: tls::OnCertLoad = Arc::new(move |not_after| match not_after {
        Some(t) => m.set_cert_expiry(component, t),
        None => tracing::warn!(component, "tls: could not read the certificate's expiry"),
    });
    let cert = Arc::new(tls::ReloadingCert::new(
        cert_file,
        key_file,
        check,
        Some(on_load),
    )?);
    let watched = Arc::downgrade(&cert);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(check).await;
            let Some(c) = watched.upgrade() else {
                return;
            };
            let _ = tokio::task::spawn_blocking(move || c.current()).await;
        }
    });
    let cfg = rustls::ServerConfig::builder_with_provider(crate::cacerts::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(cert);
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Go's TestWaitReady.
    #[tokio::test(start_paused = true)]
    async fn wait_ready_retries_until_the_deadline() {
        let (tx, mut stop) = watch::channel(false);
        let n = AtomicU32::new(0);
        let failing = |until: u32| {
            let k = n.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                match k < until {
                    true => Err(format!("down {k}")),
                    false => Ok(k),
                }
            }
        };
        // Ready at the third attempt, after 1 s and 2 s.
        let t0 = tokio::time::Instant::now();
        let r = wait_ready("db", READY_TIMEOUT, &mut stop, || failing(3)).await;
        assert_eq!(r, Ok(3));
        assert_eq!(t0.elapsed().as_secs(), 3);
        // Never: the last error, once the time is over.
        n.store(0, Ordering::SeqCst);
        let t0 = tokio::time::Instant::now();
        let e = wait_ready("db", READY_TIMEOUT, &mut stop, || failing(u32::MAX)).await;
        let e = e.unwrap_err();
        assert!(e.starts_with("db not ready after 30s: down "), "{e}");
        assert!((30..45).contains(&t0.elapsed().as_secs()));
        // Told to stop while waiting, or while an attempt hangs.
        let t0 = tokio::time::Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            tx.send(true).unwrap();
            std::future::pending::<()>().await;
        });
        let mut other = stop.clone();
        let hang = || std::future::pending::<Result<(), String>>();
        let (a, b) = tokio::join!(
            wait_ready("db", READY_TIMEOUT, &mut stop, || failing(u32::MAX)),
            wait_ready("db", READY_TIMEOUT, &mut other, hang),
        );
        assert_eq!(a.unwrap_err(), "interrupted");
        assert_eq!(b.unwrap_err(), "interrupted");
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_port_alone_is_ipv4_and_ipv6() {
        use tokio::net::TcpStream;
        let l = listen(":0").await.unwrap();
        let port = l[0].local_addr().unwrap().port();
        assert!(l.iter().all(|l| l.local_addr().unwrap().port() == port));
        TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let v6 = std::net::TcpListener::bind("[::1]:0").is_ok();
        assert_eq!(l.len(), 1 + usize::from(v6));
        if v6 {
            TcpStream::connect(("::1", port)).await.unwrap();
        }
        // Taken.
        assert!(listen(&format!(":{port}")).await.is_err());
        assert!(listen(&format!("0.0.0.0:{port}")).await.is_err());
        let l = listen("127.0.0.1:0").await.unwrap();
        assert_eq!(l.len(), 1);
    }

    /// Go's TestCertReloaderPublishesServedExpiry, and a renewal without any
    /// handshake.
    #[tokio::test]
    async fn the_expiry_of_the_served_certificate_is_published() {
        let dir = std::env::temp_dir().join(format!("secmail-cert-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let data = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata");
        let file = |n: &str| dir.join(n).to_str().unwrap().to_string();
        let install = |suffix: &str| {
            for (from, to) in [("tls-cert", "cert.pem"), ("tls-key", "key.pem")] {
                std::fs::copy(format!("{data}/{from}{suffix}.pem"), file(to)).unwrap();
            }
        };
        let expiry = |suffix: &str| {
            use rustls::pki_types::pem::PemObject;
            let pem = format!("{data}/tls-cert{suffix}.pem");
            let der = rustls::pki_types::CertificateDer::from_pem_file(pem).unwrap();
            tls::cert_not_after(&der).unwrap().timestamp()
        };
        let metrics = Arc::new(Metrics::new());
        let shown = || {
            let text = metrics.render();
            let l = text
                .lines()
                .find(|l| l.contains(r#"component="test-component"} "#));
            let v = l.unwrap_or("").rsplit(' ').next().unwrap();
            v.parse::<f64>().unwrap_or(0.0) as i64
        };
        install("");
        let check = Duration::from_millis(50);
        let (cert, key) = (file("cert.pem"), file("key.pem"));
        let _cfg = serving_cert(&metrics, "test-component", &cert, &key, check).unwrap();
        assert_eq!(shown(), expiry(""));
        assert_ne!(expiry(""), expiry("2"));
        install("2");
        for f in [&cert, &key] {
            let f = std::fs::File::options().write(true).open(f).unwrap();
            let later = std::time::SystemTime::now() + Duration::from_secs(5);
            f.set_modified(later).unwrap();
        }
        let t0 = std::time::Instant::now();
        while shown() != expiry("2") {
            assert!(t0.elapsed() < Duration::from_secs(10), "{}", shown());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(serving_cert(&metrics, "x", &file("missing.pem"), &key, check).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
