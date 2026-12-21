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
}

/// Builds the ops router: `/metrics` (Prometheus text) and `/healthz`.
pub fn ops_router(state: AppState) -> Router {
    Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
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
        let app = ops_router(AppState { metrics });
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
