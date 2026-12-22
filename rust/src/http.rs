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
/// Default cap on concurrent connections from one client address (IPv4
/// address, or IPv6 /64), counted inside [`MAX_HTTP_CONNECTIONS`], so one
/// host cannot take every slot. See [`ServeOptions`].
pub const MAX_HTTP_CONNECTIONS_PER_IP: usize = 64;
/// Time a client has to send a request's headers (slowloris defence). hyper
/// starts this timer as soon as it waits for the next request's head, so it
/// also bounds how long an idle keep-alive connection holds its slot.
pub const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// Time a client has to send a whole request body (bodies are small: form
/// posts and JSON, at most a few hundred KiB). See [`buffer_body`].
pub const BODY_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// Hard limit on one connection (long downloads included).
pub const MAX_CONNECTION_AGE: std::time::Duration = std::time::Duration::from_secs(30 * 60);
/// TLS handshake limit.
const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Middleware (`axum::middleware::from_fn_with_state(limit, buffer_body)`)
/// that reads the whole request body, at most `limit` bytes, within
/// [`BODY_READ_TIMEOUT`] before the handler (and its authentication and
/// rate limiting) runs: a client that announces a body and never sends it
/// gets 408 instead of pinning a connection slot, an oversized one 413.
pub async fn buffer_body(
    State(limit): State<usize>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let (parts, body) = req.into_parts();
    let declared = parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit as u64) {
        return close(StatusCode::PAYLOAD_TOO_LARGE);
    }
    match tokio::time::timeout(BODY_READ_TIMEOUT, axum::body::to_bytes(body, limit)).await {
        Err(_) => close(StatusCode::REQUEST_TIMEOUT),
        Ok(Err(_)) => close(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(Ok(b)) => {
            next.run(axum::extract::Request::from_parts(
                parts,
                axum::body::Body::from(b),
            ))
            .await
        }
    }
}

/// An error response that also ends the connection (the unread rest of the
/// body makes it unusable for another request).
fn close(code: StatusCode) -> axum::response::Response {
    (code, [(axum::http::header::CONNECTION, "close")]).into_response()
}

/// Connection limits of one listener.
#[derive(Clone, Debug)]
pub struct ServeOptions {
    /// Concurrent connections per client address (IPv6: per /64); 0 =
    /// unlimited.
    pub max_per_ip: usize,
    /// Peers not subject to `max_per_ip` (trusted reverse proxies, which
    /// carry many clients' connections).
    pub per_ip_exempt: Vec<crate::portal::Net>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        ServeOptions {
            max_per_ip: MAX_HTTP_CONNECTIONS_PER_IP,
            per_ip_exempt: Vec::new(),
        }
    }
}

/// Serves `router` over plain HTTP until the listener fails.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    serve_with(listener, router, None, ServeOptions::default()).await
}

/// Serves `router` over HTTPS.
pub async fn serve_tls(
    listener: tokio::net::TcpListener,
    router: Router,
    cfg: std::sync::Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    serve_with(listener, router, Some(cfg), ServeOptions::default()).await
}

/// The per-IP accounting key: IPv4 address, or the /64 of an IPv6 one.
fn ip_key(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip.to_canonical() {
        std::net::IpAddr::V6(v6) => {
            std::net::IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into())
        }
        v4 => v4,
    }
}

type PerIp = Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>;

/// One connection's share of its address's count; released on drop.
struct IpSlot {
    map: PerIp,
    key: std::net::IpAddr,
}

impl IpSlot {
    fn acquire(map: &PerIp, key: std::net::IpAddr, max: usize) -> Option<IpSlot> {
        let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
        let n = m.entry(key).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(IpSlot {
            map: map.clone(),
            key,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// Accept loop shared by HTTP and HTTPS: bounded connection count overall
/// and per client address, TLS handshakes in their own tasks (under the
/// same caps), header-read timeout and a maximum connection age. The client
/// address is exposed to handlers as `ConnectInfo<SocketAddr>` (per-IP
/// limits).
pub async fn serve_with(
    listener: tokio::net::TcpListener,
    router: Router,
    tls: Option<std::sync::Arc<rustls::ServerConfig>>,
    opts: ServeOptions,
) -> std::io::Result<()> {
    let tls = tls.map(tokio_rustls::TlsAcceptor::from);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_HTTP_CONNECTIONS));
    let per_ip: PerIp = Arc::default();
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
        let ip_slot =
            if opts.max_per_ip == 0 || opts.per_ip_exempt.iter().any(|n| n.contains(addr.ip())) {
                None
            } else {
                match IpSlot::acquire(&per_ip, ip_key(addr.ip()), opts.max_per_ip) {
                    Some(s) => Some(s),
                    None => {
                        drop(sock); // this address already holds its share
                        continue;
                    }
                }
            };
        let app = router.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_slot = ip_slot;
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

    /// Sends `head` and returns everything the server writes until it
    /// closes the connection (bounded by `limit`), with the virtual time
    /// that took.
    async fn exchange(
        addr: std::net::SocketAddr,
        head: &[u8],
        limit: std::time::Duration,
    ) -> (String, std::time::Duration) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(head).await.unwrap();
        let t0 = tokio::time::Instant::now();
        let mut buf = Vec::new();
        tokio::time::timeout(limit, s.read_to_end(&mut buf))
            .await
            .expect("connection still open")
            .unwrap();
        (String::from_utf8_lossy(&buf).into_owned(), t0.elapsed())
    }

    fn echo_app(limit: usize) -> Router {
        Router::new()
            .route(
                "/",
                axum::routing::post(
                    |b: axum::body::Bytes| async move { format!("got {}", b.len()) },
                ),
            )
            .layer(axum::middleware::from_fn_with_state(limit, buffer_body))
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_body_gets_408_within_deadline() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, echo_app(1024)));
        // Headers announce 10 bytes; only 3 ever arrive.
        let (out, took) = exchange(
            addr,
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc",
            std::time::Duration::from_secs(60),
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 408"), "{out}");
        assert!(
            took >= BODY_READ_TIMEOUT
                && took < BODY_READ_TIMEOUT + std::time::Duration::from_secs(2),
            "{took:?}"
        );
        // A complete body passes through to the handler; an oversized one is 413.
        let (out, _) = exchange(
            addr,
            b"POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello",
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(
            out.starts_with("HTTP/1.1 200") && out.ends_with("got 5"),
            "{out}"
        );
        let (out, _) = exchange(
            addr,
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4096\r\n\r\n",
            std::time::Duration::from_secs(5),
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 413"), "{out}");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_keep_alive_is_closed_after_header_timeout() {
        let app = Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, app));
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = s.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        // Keep-alive: the connection now idles. It must not hold its slot for
        // MAX_CONNECTION_AGE, only until the next request's header deadline.
        let t0 = tokio::time::Instant::now();
        let n = tokio::time::timeout(
            HEADER_READ_TIMEOUT + std::time::Duration::from_secs(5),
            s.read(&mut buf),
        )
        .await
        .expect("idle keep-alive connection still open")
        .unwrap_or(0);
        assert!(n == 0 || String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 408"));
        assert!(t0.elapsed() >= HEADER_READ_TIMEOUT, "{:?}", t0.elapsed());
    }

    async fn connect_from(src: &str, addr: std::net::SocketAddr) -> tokio::net::TcpStream {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(format!("{src}:0").parse().unwrap()).unwrap();
        sock.connect(addr).await.unwrap()
    }

    /// Reports whether the server dropped the connection without answering.
    async fn refused(mut s: tokio::net::TcpStream) -> bool {
        let _ = s
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut buf))
            .await
            .expect("no answer");
        !String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200")
    }

    #[tokio::test]
    async fn per_ip_connection_cap() {
        let app = Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(serve(l, app.clone()));
        let mut held = Vec::new();
        for _ in 0..MAX_HTTP_CONNECTIONS_PER_IP {
            held.push(connect_from("127.0.0.1", addr).await);
        }
        // Make sure the server has accepted (and counted) all of them: one
        // complete request on the last proves the accept loop got that far.
        let mut last = held.pop().unwrap();
        last.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = last.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        held.push(last);

        // The 65th from the same address is dropped ...
        assert!(refused(connect_from("127.0.0.1", addr).await).await);
        // ... while another address is still served.
        assert!(!refused(connect_from("127.0.0.2", addr).await).await);
        // Closing one frees its share.
        drop(held.pop());
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!refused(connect_from("127.0.0.1", addr).await).await);

        // Exempt peers (trusted proxies) are not capped.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let opts = ServeOptions {
            max_per_ip: 1,
            per_ip_exempt: crate::portal::parse_nets(&["127.0.0.1".into()]).unwrap(),
        };
        tokio::spawn(serve_with(l, app, None, opts));
        let _a = connect_from("127.0.0.1", addr).await;
        let _b = connect_from("127.0.0.2", addr).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!refused(connect_from("127.0.0.1", addr).await).await);
        assert!(refused(connect_from("127.0.0.2", addr).await).await);
    }

    /// `max_per_ip: 0` (the ops / internal API default) is unlimited: one
    /// address (a mesh sidecar, SNAT) may hold more than the portal's cap.
    #[tokio::test]
    async fn per_ip_connection_cap_zero_is_unlimited() {
        let app = Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let opts = ServeOptions {
            max_per_ip: 0,
            per_ip_exempt: Vec::new(),
        };
        tokio::spawn(serve_with(l, app, None, opts));
        let mut held = Vec::new();
        for _ in 0..MAX_HTTP_CONNECTIONS_PER_IP + 8 {
            held.push(connect_from("127.0.0.1", addr).await);
        }
        for (i, s) in held.into_iter().enumerate() {
            assert!(!refused(s).await, "connection {} refused", i + 1);
        }
    }

    #[test]
    fn ip_key_groups_v6_by_64() {
        let k = |s: &str| ip_key(s.parse().unwrap()).to_string();
        assert_eq!(k("2001:db8:1:2:aaaa::1"), "2001:db8:1:2::");
        assert_eq!(k("2001:db8:1:2:bbbb::9"), "2001:db8:1:2::");
        assert_ne!(k("2001:db8:1:3::1"), "2001:db8:1:2::");
        assert_eq!(k("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(k("192.0.2.7"), "192.0.2.7");
    }
}
