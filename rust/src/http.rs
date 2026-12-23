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
}

/// Limit on each readiness check.
const READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Builds the ops router: `/metrics` (Prometheus text), `/healthz`
/// (liveness: the process serves HTTP) and `/readyz` (readiness: the store and
/// the object storage answer; 503 with the failing ones otherwise). Not the
/// queue: mail is accepted without it, and analyzed once it is back.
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
        let (db, st) = tokio::join!(check(r.store.ping()), check(r.storage.ping()));
        checks.insert("database".into(), db.into());
        checks.insert("storage".into(), st.into());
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
/// How long a client may take none of a response it is being sent. A download
/// that makes progress has no limit.
pub const WRITE_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10 * 60);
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
    /// Once true, no connection is accepted any more, idle ones are closed
    /// and requests being answered (downloads) are finished.
    pub stop: Option<tokio::sync::watch::Receiver<bool>>,
}

impl Default for ServeOptions {
    fn default() -> Self {
        ServeOptions {
            max_per_ip: MAX_HTTP_CONNECTIONS_PER_IP,
            per_ip_exempt: Vec::new(),
            stop: None,
        }
    }
}

/// Serves `router` over plain HTTP until the listener fails.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    serve_with(vec![listener], router, None, ServeOptions::default()).await
}

/// Serves `router` over HTTPS.
pub async fn serve_tls(
    listener: tokio::net::TcpListener,
    router: Router,
    cfg: std::sync::Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    serve_with(vec![listener], router, Some(cfg), ServeOptions::default()).await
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

/// The next connection of any of `listeners`, and which it was.
async fn accept(
    listeners: &[tokio::net::TcpListener],
) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
    std::future::poll_fn(|cx| {
        for l in listeners {
            if let std::task::Poll::Ready(r) = l.poll_accept(cx) {
                return std::task::Poll::Ready(r);
            }
        }
        std::task::Poll::Pending
    })
    .await
}

/// Accept loop shared by HTTP and HTTPS: bounded connection count overall
/// and per client address, TLS handshakes in their own tasks (under the
/// same caps), header-read timeout and a limit on stalled responses. The
/// client address is exposed to handlers as `ConnectInfo<SocketAddr>`
/// (per-IP limits). Returns once told to stop and the last connection ended.
pub async fn serve_with(
    listeners: Vec<tokio::net::TcpListener>,
    router: Router,
    tls: Option<std::sync::Arc<rustls::ServerConfig>>,
    opts: ServeOptions,
) -> std::io::Result<()> {
    let tls = tls.map(tokio_rustls::TlsAcceptor::from);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_HTTP_CONNECTIONS));
    let per_ip: PerIp = Arc::default();
    let (never, stop) = tokio::sync::watch::channel(false);
    let mut stop = opts.stop.clone().unwrap_or(stop);
    loop {
        let conn = tokio::select! {
            c = accept(&listeners) => c,
            _ = stop.wait_for(|s| *s) => break,
        };
        let (sock, addr) = match conn {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(err = %e, "http: accept");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let rejected = |reason: &str| {
            tracing::warn!(reason, remote = %addr, "connection rejected: limit reached");
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(sock); // over capacity: shed load
            rejected("max_connections");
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
                        rejected("max_connections_per_ip");
                        continue;
                    }
                }
            };
        // (A small answer on a kept connection would wait for an ACK.)
        let _ = sock.set_nodelay(true);
        let app = router.clone();
        let tls = tls.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_slot = ip_slot;
            match tls {
                None => serve_conn(sock, addr, app, stop).await,
                Some(acc) => {
                    if let Ok(Ok(s)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(sock)).await
                    {
                        serve_conn(s, addr, app, stop).await;
                    }
                }
            }
        });
    }
    drop((listeners, never));
    let all = MAX_HTTP_CONNECTIONS as u32;
    let _ = slots.acquire_many(all).await;
    Ok(())
}

/// Fails once the client has taken nothing for [`WRITE_STALL_TIMEOUT`].
struct StallLimit<I> {
    io: I,
    stalled: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<I> StallLimit<I> {
    fn check<T>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        r: std::task::Poll<std::io::Result<T>>,
    ) -> std::task::Poll<std::io::Result<T>> {
        use std::future::Future;
        if r.is_ready() {
            self.stalled = None;
            return r;
        }
        let limit = || Box::pin(tokio::time::sleep(WRITE_STALL_TIMEOUT));
        let timer = self.stalled.get_or_insert_with(limit);
        timer
            .as_mut()
            .poll(cx)
            .map(|()| Err(std::io::ErrorKind::TimedOut.into()))
    }
}

impl<I: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for StallLimit<I> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<I: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for StallLimit<I> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.io).poll_write(cx, buf);
        self.check(cx, r)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let r = std::pin::Pin::new(&mut self.io).poll_flush(cx);
        self.check(cx, r)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let r = std::pin::Pin::new(&mut self.io).poll_shutdown(cx);
        self.check(cx, r)
    }
}

async fn serve_conn<I>(
    io: I,
    addr: std::net::SocketAddr,
    app: Router,
    mut stop: tokio::sync::watch::Receiver<bool>,
) where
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
        .serve_connection(
            hyper_util::rt::TokioIo::new(StallLimit { io, stalled: None }),
            svc,
        );
    let mut conn = std::pin::pin!(conn);
    tokio::select! {
        _ = &mut conn => return,
        _ = stop.wait_for(|s| *s) => {}
    }
    conn.as_mut().graceful_shutdown();
    let _ = conn.await;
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

    #[tokio::test]
    async fn readyz_checks_dependencies_healthz_does_not() {
        let dir = std::env::temp_dir().join(format!("secmail-ready-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn crate::storage::Storage> = Arc::new(
            crate::storage::Fs::new(dir.to_str().unwrap())
                .await
                .unwrap(),
        );
        let gone = dir.with_extension("gone");
        let down = crate::storage::Fs::new(gone.to_str().unwrap()).await;
        let down: Arc<dyn crate::storage::Storage> = Arc::new(down.unwrap());
        std::fs::remove_dir_all(&gone).unwrap();
        let store: Arc<dyn crate::store::Store> = Arc::new(crate::store::Memory::new());
        let start = |storage: Arc<dyn crate::storage::Storage>| {
            let app = ops_router(AppState {
                metrics: Arc::new(Metrics::new()),
                ready: Some(Readiness {
                    store: store.clone(),
                    storage,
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
        let addr = start(storage).await;
        let r = get_path(&addr, "/readyz").await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.ends_with(r#"{"database":"ok","storage":"ok"}"#), "{r}");

        let addr = start(down).await;
        let r = get_path(&addr, "/readyz").await;
        assert!(r.starts_with("HTTP/1.1 503"), "{r}");
        assert!(r.ends_with(r#"{"database":"ok","storage":"fail"}"#), "{r}");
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
        // ever, only until the next request's header deadline.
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
            stop: None,
        };
        tokio::spawn(serve_with(vec![l], app, None, opts));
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
            ..Default::default()
        };
        tokio::spawn(serve_with(vec![l], app, None, opts));
        let mut held = Vec::new();
        for _ in 0..MAX_HTTP_CONNECTIONS_PER_IP + 8 {
            held.push(connect_from("127.0.0.1", addr).await);
        }
        for (i, s) in held.into_iter().enumerate() {
            assert!(!refused(s).await, "connection {} refused", i + 1);
        }
    }

    /// Told to stop, the server closes idle connections, takes no new ones,
    /// and finishes the response it is sending before it returns.
    #[tokio::test]
    async fn stops_after_the_responses_being_sent() {
        let part = || async { Ok::<_, std::io::Error>(vec![b'x'; 1 << 20]) };
        let slow = move || async move {
            use futures_util::StreamExt;
            let s = futures_util::stream::iter(0..32).then(move |_| async move {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                part().await
            });
            axum::body::Body::from_stream(s)
        };
        let app = Router::new()
            .route("/slow", get(slow))
            .route("/", get(|| async { "ok" }));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let opts = ServeOptions {
            stop: Some(rx),
            ..Default::default()
        };
        let server = tokio::spawn(serve_with(vec![l], app, None, opts));
        let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
        idle.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut b = [0u8; 1024];
        assert!(idle.read(&mut b).await.unwrap() > 0);
        let mut busy = tokio::net::TcpStream::connect(addr).await.unwrap();
        busy.write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert!(busy.read(&mut b[..1]).await.unwrap() > 0);
        tx.send(true).unwrap();
        assert_eq!(idle.read(&mut b).await.unwrap(), 0, "closed");
        assert!(!server.is_finished());
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        let mut all = Vec::new();
        busy.read_to_end(&mut all).await.unwrap();
        let body = all.iter().filter(|c| **c == b'x').count();
        assert!(body >= 32 << 20, "{body}");
        assert!(all.ends_with(b"0\r\n\r\n"));
        server.await.unwrap().unwrap();
    }

    /// A client that reads nothing any more is given up, one that goes on
    /// reading (slower than any limit on the whole) is not.
    #[tokio::test(start_paused = true)]
    async fn only_stalled_responses_are_cut_off() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut io = StallLimit {
            io: server,
            stalled: None,
        };
        let write = tokio::spawn(async move {
            let t0 = tokio::time::Instant::now();
            let r = io.write_all(&[0u8; 10 * 1024]).await;
            (r.map_err(|e| e.kind()), t0.elapsed())
        });
        let mut b = [0u8; 1024];
        for _ in 0..5 {
            tokio::time::sleep(WRITE_STALL_TIMEOUT / 2 + WRITE_STALL_TIMEOUT / 4).await;
            client.read_exact(&mut b).await.unwrap();
        }
        let (r, took) = write.await.unwrap();
        assert_eq!(r, Err(std::io::ErrorKind::TimedOut));
        assert!(took > WRITE_STALL_TIMEOUT * 4, "{took:?}");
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
