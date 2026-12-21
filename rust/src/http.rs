//! Lightweight HTTP surface: the Prometheus metrics endpoint and health check.
//! The download portal, DLP review/admin pages and the internal analyzer API
//! are ported on top of this as further handlers.

use std::sync::Arc;

use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::get, Router};

use crate::metrics::Metrics;

/// Shared HTTP state.
#[derive(Clone)]
pub struct AppState {
    pub metrics: Arc<Metrics>,
    /// Dependencies `/readyz` checks (None: always ready).
    pub ready: Option<Readiness>,
}

/// The dependencies the gateway cannot work without.
#[derive(Clone)]
pub struct Readiness {
    pub store: Arc<dyn crate::store::Store>,
    pub storage: Arc<dyn crate::storage::Storage>,
    pub queue: Arc<dyn crate::queue::Queue>,
}

/// Limit on each readiness check.
const READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Builds the ops router: `/metrics` (Prometheus text), `/healthz`
/// (liveness: the process serves HTTP) and `/readyz` (readiness: the store,
/// object storage and queue answer; 503 with the failing ones otherwise).
pub fn ops_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(ready_handler))
        .with_state(state)
}

async fn ready_handler(State(state): State<AppState>) -> impl IntoResponse {
    use std::future::Future;
    async fn check<F, E>(f: F) -> &'static str
    where
        F: Future<Output = Result<(), E>>,
    {
        match tokio::time::timeout(READY_TIMEOUT, f).await {
            Ok(Ok(())) => "ok",
            _ => "fail",
        }
    }
    let mut checks = serde_json::Map::new();
    if let Some(r) = &state.ready {
        let (db, st, q) = tokio::join!(
            check(r.store.ping()),
            check(r.storage.ping()),
            check(r.queue.ping())
        );
        checks.insert("database".into(), db.into());
        checks.insert("storage".into(), st.into());
        checks.insert("queue".into(), q.into());
    }
    let ok = checks.values().all(|v| v == "ok");
    (
        if ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        [("content-type", "application/json")],
        serde_json::Value::Object(checks).to_string(),
    )
}

async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        state.metrics.render(),
    )
}

/// Concurrent HTTP connections (TLS handshakes included) per listener.
pub const MAX_HTTP_CONNECTIONS: usize = 4096;
/// Time a client has to send a request's headers (slowloris defence; also
/// bounds idle keep-alive).
pub const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// Hard limit on one connection (long downloads included).
pub const MAX_CONNECTION_AGE: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// TLS handshake limit.
const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Serves `router` over plain HTTP until the listener fails.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    serve_inner(listener, router, None).await
}

/// Serves `router` over HTTPS.
pub async fn serve_tls(
    listener: tokio::net::TcpListener,
    router: Router,
    cfg: std::sync::Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    serve_inner(listener, router, Some(tokio_rustls::TlsAcceptor::from(cfg))).await
}

/// Accept loop shared by HTTP and HTTPS: bounded connection count, TLS
/// handshakes in their own tasks (under the same cap), header-read timeout
/// and a maximum connection age. The client address is exposed to handlers
/// as `ConnectInfo<SocketAddr>` (per-IP limits).
async fn serve_inner(
    listener: tokio::net::TcpListener,
    router: Router,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> std::io::Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_HTTP_CONNECTIONS));
    loop {
        let (sock, addr) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(sock); // over capacity: shed load
            continue;
        };
        let app = router.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match tls {
                None => serve_conn(sock, addr, app).await,
                Some(acc) => {
                    if let Ok(Ok(s)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(sock)).await
                    {
                        serve_conn(s, addr, app).await;
                    }
                }
            }
        });
    }
}

async fn serve_conn<I>(io: I, addr: std::net::SocketAddr, app: Router)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tower_service::Service;
    let svc = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
        let mut app = app.clone();
        async move { app.call(req.map(axum::body::Body::new)).await }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(hyper_util::rt::TokioIo::new(io), svc);
    let _ = tokio::time::timeout(MAX_CONNECTION_AGE, conn).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn healthz_and_metrics() {
        let metrics = Arc::new(Metrics::new());
        metrics
            .inbound_messages
            .with_label_values(&["relayed"])
            .inc();
        let app = ops_router(AppState {
            metrics,
            ready: None,
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve(l, app).await;
        });

        let body = get_path(&addr.to_string(), "/healthz").await;
        assert!(body.contains("ok"));
        let m = get_path(&addr.to_string(), "/metrics").await;
        assert!(m.contains("secmail_inbound_messages_total"));
    }

    struct DownQueue;
    #[async_trait::async_trait]
    impl crate::queue::Queue for DownQueue {
        async fn enqueue(
            &self,
            _j: crate::model::Job,
            _p: crate::queue::Priority,
        ) -> Result<(), String> {
            Err("down".into())
        }
        async fn ping(&self) -> Result<(), String> {
            Err("down".into())
        }
    }

    #[tokio::test]
    async fn readyz_checks_dependencies_healthz_does_not() {
        let dir = std::env::temp_dir().join(format!("secmail-ready-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn crate::storage::Storage> = Arc::new(
            crate::storage::Fs::new(dir.to_str().unwrap())
                .await
                .unwrap(),
        );
        let store: Arc<dyn crate::store::Store> = Arc::new(crate::store::Memory::new());
        let start = |queue: Arc<dyn crate::queue::Queue>| {
            let app = ops_router(AppState {
                metrics: Arc::new(Metrics::new()),
                ready: Some(Readiness {
                    store: store.clone(),
                    storage: storage.clone(),
                    queue,
                }),
            });
            async move {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = l.local_addr().unwrap().to_string();
                tokio::spawn(async move {
                    let _ = serve(l, app).await;
                });
                addr
            }
        };
        let addr = start(Arc::new(crate::queue::Memory::new())).await;
        let r = get_path(&addr, "/readyz").await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(
            r.contains(r#""database":"ok""#) && r.contains(r#""queue":"ok""#),
            "{r}"
        );

        let addr = start(Arc::new(DownQueue)).await;
        let r = get_path(&addr, "/readyz").await;
        assert!(r.starts_with("HTTP/1.1 503"), "{r}");
        assert!(
            r.contains(r#""queue":"fail""#) && r.contains(r#""storage":"ok""#),
            "{r}"
        );
        // Liveness is independent of dependencies.
        assert!(get_path(&addr, "/healthz")
            .await
            .starts_with("HTTP/1.1 200"));
    }

    async fn get_path(addr: &str, path: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn https_serves_with_client_addr() {
        use axum::extract::ConnectInfo;
        use axum::routing::get;
        let cfg = crate::tls::server_config_from_pem(
            include_bytes!("../testdata/tls-cert.pem"),
            include_bytes!("../testdata/tls-key.pem"),
        )
        .unwrap();
        let app =
            Router::new().route(
                "/ip",
                get(
                    |ConnectInfo(a): ConnectInfo<std::net::SocketAddr>| async move {
                        a.ip().to_string()
                    },
                ),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve_tls(l, app, cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut s = crate::tls::connect(Box::new(tcp), "localhost", true)
            .await
            .unwrap();
        s.write_all(b"GET /ip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 200"), "{out}");
        assert!(out.ends_with("127.0.0.1"), "{out}");
    }

    #[tokio::test]
    async fn slow_headers_are_cut_off() {
        let app = Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, app));
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").await.unwrap(); // never finishes
        let mut buf = Vec::new();
        let r = tokio::time::timeout(
            HEADER_READ_TIMEOUT + std::time::Duration::from_secs(10),
            s.read_to_end(&mut buf),
        )
        .await;
        assert!(r.is_ok(), "connection still open after the header timeout");
    }
}
