//! A small HTTP/1.1 client (hyper, rustls) for the object store: keeps
//! connections open between requests, streams response bodies, and honours
//! `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` as Go's client does.

use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper::{header, HeaderMap, Method, Request, Response, Uri};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::tls::BoxIo;

/// Time to connect, TLS handshake included.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle connections older than this are not used again (servers close them).
const IDLE_MAX: Duration = Duration::from_secs(50);
/// Idle connections kept.
const IDLE_CONNS: usize = 16;

/// `scheme://host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub tls: bool,
    /// A name or an address (IPv6 without brackets).
    pub host: String,
    pub port: u16,
}

impl Origin {
    /// The value of the Host header: without the default port.
    pub fn authority(&self) -> String {
        let host = bracketed(&self.host);
        if self.port == (if self.tls { 443 } else { 80 }) {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Reads `host[:port]`, with the default port of the scheme.
    pub fn parse(tls: bool, s: &str) -> Result<Origin, String> {
        let bad = || format!("{s:?} is not a host[:port]");
        if s.is_empty() || s.contains(['/', '@', '?', '#', ' ']) {
            return Err(bad());
        }
        let (host, port) = match s.strip_prefix('[') {
            Some(v6) => {
                let (h, rest) = v6.split_once(']').ok_or_else(bad)?;
                h.parse::<std::net::Ipv6Addr>().map_err(|_| bad())?;
                match rest.strip_prefix(':') {
                    Some(p) => (h, Some(p)),
                    None if rest.is_empty() => (h, None),
                    None => return Err(bad()),
                }
            }
            None => match s.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (s, None),
            },
        };
        if host.is_empty() {
            return Err(bad());
        }
        let port = match port {
            Some(p) => p.parse().map_err(|_| bad())?,
            None if tls => 443,
            None => 80,
        };
        Ok(Origin {
            tls,
            host: host.to_string(),
            port,
        })
    }

    /// Splits `http(s)://host[:port][/path][?query]` into origin and target.
    pub fn parse_url(url: &str) -> Result<(Origin, String), String> {
        let (tls, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
            (Some(r), _) => (true, r),
            (_, Some(r)) => (false, r),
            _ => return Err(format!("{url:?} is not an http(s) URL")),
        };
        let at = rest.find(['/', '?']).unwrap_or(rest.len());
        let target = match &rest[at..] {
            t if t.starts_with('/') => t.to_string(),
            t => format!("/{t}"),
        };
        Ok((Origin::parse(tls, &rest[..at])?, target))
    }
}

fn bracketed(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

// ---- proxies ----

/// A proxy named by the environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proxy {
    pub origin: Origin,
    /// The value of the Proxy-Authorization header.
    pub auth: Option<String>,
    /// A SOCKS 5 proxy, with the user name and password for it.
    pub socks: Option<Socks>,
}

type Socks = Option<(String, String)>;

/// The proxy variables of the environment (read once).
#[derive(Clone, Debug, Default)]
struct ProxyEnv {
    http: Option<Proxy>,
    https: Option<Proxy>,
    no: Vec<String>,
    /// Variables that could not be used (logged once).
    bad: Vec<String>,
}

impl ProxyEnv {
    fn read(var: impl Fn(&str) -> Option<String>) -> Self {
        let get = |a: &str| {
            var(a)
                .filter(|v| !v.is_empty())
                .or_else(|| var(&a.to_ascii_lowercase()))
                .filter(|v| !v.is_empty())
        };
        let mut e = ProxyEnv::default();
        let mut proxy = |name: &str| {
            let v = get(name)?;
            let p = parse_proxy(&v);
            if p.is_none() {
                e.bad.push(name.to_string()); // (its value may hold a password)
            }
            p
        };
        // As in Go: in a CGI environment HTTP_PROXY is a request header.
        let cgi = var("REQUEST_METHOD").is_some_and(|v| !v.is_empty());
        let http = if cgi { None } else { proxy("HTTP_PROXY") };
        let https = proxy("HTTPS_PROXY");
        e.http = http;
        e.https = https;
        e.no = get("NO_PROXY")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        e
    }

    fn proxy_for(&self, o: &Origin) -> Option<&Proxy> {
        let p = if o.tls { &self.https } else { &self.http }.as_ref()?;
        (!self.bypass(&o.host.to_ascii_lowercase(), o.port)).then_some(p)
    }

    /// Go httpproxy's rules for NO_PROXY; loopback is never proxied.
    fn bypass(&self, host: &str, port: u16) -> bool {
        let host = host.trim_end_matches('.');
        let ip: Option<IpAddr> = host.parse().ok();
        if host == "localhost" || ip.is_some_and(|ip| ip.is_loopback()) {
            return true;
        }
        self.no.iter().any(|rule| {
            if rule == "*" {
                return true;
            }
            if rule.contains('/') {
                return ip.is_some_and(|ip| {
                    crate::portal::parse_nets(std::slice::from_ref(rule))
                        .is_ok_and(|n| n.iter().any(|n| n.contains(ip)))
                });
            }
            let (name, want) = match rule.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') || h.ends_with(']') => match p.parse::<u16>() {
                    Ok(p) => (h, Some(p)),
                    Err(_) => return false,
                },
                _ => (rule.as_str(), None),
            };
            if want.is_some_and(|p| p != port) {
                return false;
            }
            let name = name.trim_start_matches('[').trim_end_matches(']');
            if let Ok(rule_ip) = name.parse::<IpAddr>() {
                return ip == Some(rule_ip);
            }
            match name.strip_prefix("*.").or_else(|| name.strip_prefix('.')) {
                // Only names below the domain.
                Some(d) => host.strip_suffix(d).is_some_and(|h| h.ends_with('.')),
                None => host == name || host.strip_suffix(name).is_some_and(|h| h.ends_with('.')),
            }
        })
    }
}

/// `[http(s)://][user:password@]host[:port][/]`, or `socks5(h)://`: either way
/// the proxy looks up the name.
fn parse_proxy(v: &str) -> Option<Proxy> {
    let (tls, socks, rest) = match v.split_once("://") {
        Some(("http", r)) => (false, false, r),
        Some(("https", r)) => (true, false, r),
        Some(("socks5" | "socks5h", r)) => (false, true, r),
        Some(_) => return None,
        None => (false, false, v),
    };
    let rest = rest.split(['/', '?', '#']).next()?;
    let (auth, host) = match rest.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, rest),
    };
    let auth = auth.map(|a| {
        let (u, p) = a.split_once(':').unwrap_or((a, ""));
        (pct(u), pct(p))
    });
    if socks {
        let mut origin = Origin::parse(false, host).ok()?;
        // (The port when there is none.)
        let named = host
            .rsplit_once(':')
            .is_some_and(|(_, p)| !p.ends_with(']'));
        if !named {
            origin.port = 1080;
        }
        return Some(Proxy {
            origin,
            auth: None,
            socks: Some(auth),
        });
    }
    use base64::Engine;
    let auth = auth.map(|(u, p)| {
        let plain = format!("{u}:{p}");
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(plain)
        )
    });
    Some(Proxy {
        origin: Origin::parse(tls, host).ok()?,
        auth,
        socks: None,
    })
}

/// Percent-decodes `s`.
pub(crate) fn pct(s: &str) -> String {
    let mut out = Vec::new();
    let mut b = s.as_bytes();
    while let Some((&c, rest)) = b.split_first() {
        let hex = (c == b'%')
            .then(|| rest.get(..2).and_then(|h| std::str::from_utf8(h).ok()))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(v) => {
                out.push(v);
                b = &rest[2..];
            }
            None => {
                out.push(c);
                b = rest;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The proxy to reach `o` through, by the environment.
pub fn proxy_for(o: &Origin) -> Option<&'static Proxy> {
    static ENV: OnceLock<ProxyEnv> = OnceLock::new();
    ENV.get_or_init(|| {
        let e = ProxyEnv::read(|k| std::env::var(k).ok());
        for name in &e.bad {
            tracing::warn!(variable = %name, "proxy setting not usable, ignored");
        }
        e
    })
    .proxy_for(o)
}

/// The CONNECT request that opens a tunnel to `o` through `p`.
pub(crate) fn connect_request(o: &Origin, p: &Proxy) -> String {
    let target = format!("{}:{}", bracketed(&o.host), o.port);
    let auth = p
        .auth
        .as_ref()
        .map_or(String::new(), |a| format!("Proxy-Authorization: {a}\r\n"));
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n")
}

// ---- client ----

/// Why a request got no response.
#[derive(Debug)]
pub struct Error {
    pub message: String,
    /// The request was not sent: the connection kept from an earlier one had
    /// been closed.
    pub stale: bool,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn fail(e: impl std::fmt::Display) -> Error {
    Error {
        message: e.to_string(),
        stale: false,
    }
}

type Conn = SendRequest<Full<Bytes>>;

struct Idle {
    origin: Origin,
    conn: Conn,
    since: Instant,
}

/// See the module documentation.
pub struct Client {
    tls: std::sync::Arc<rustls::ClientConfig>,
    idle: Mutex<Vec<Idle>>,
}

impl Default for Client {
    fn default() -> Self {
        Client::new(crate::cacerts::system_client_config())
    }
}

impl Client {
    pub fn new(tls: std::sync::Arc<rustls::ClientConfig>) -> Self {
        Client {
            tls,
            idle: Mutex::new(Vec::new()),
        }
    }

    /// Sends one request (`target`: path and query) and returns the response
    /// once its headers are here. The caller limits the time.
    pub async fn send(
        &self,
        origin: &Origin,
        method: Method,
        target: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Response<Incoming>, Error> {
        let proxy = proxy_for(origin);
        // To an HTTP proxy a plain http request names the whole URL.
        let uri = match proxy {
            Some(p) if p.socks.is_none() && !origin.tls => {
                format!("http://{}{target}", origin.authority())
            }
            _ => target.to_string(),
        };
        let mut req = Request::new(Full::new(body));
        *req.method_mut() = method;
        *req.uri_mut() = uri.parse::<Uri>().map_err(fail)?;
        *req.headers_mut() = headers;
        let h = req.headers_mut();
        h.entry(header::HOST)
            .or_insert(origin.authority().parse().map_err(fail)?);
        if let Some(a) = proxy.filter(|_| !origin.tls).and_then(|p| p.auth.as_ref()) {
            h.insert(header::PROXY_AUTHORIZATION, a.parse().map_err(fail)?);
        }
        let (mut conn, reused) = match self.take(origin) {
            Some(c) => (c, true),
            None => (self.connect(origin, proxy).await?, false),
        };
        match conn.send_request(req).await {
            Ok(resp) => {
                // Usable again once the body has been read (see `take`).
                let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
                if idle.len() >= IDLE_CONNS {
                    idle.remove(0);
                }
                idle.push(Idle {
                    origin: origin.clone(),
                    conn,
                    since: Instant::now(),
                });
                Ok(resp)
            }
            Err(e) => Err(Error {
                stale: reused && (e.is_canceled() || e.is_closed() || e.is_incomplete_message()),
                message: chain(&e),
            }),
        }
    }

    /// An idle connection to `origin` whose last response was read.
    fn take(&self, origin: &Origin) -> Option<Conn> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.retain(|i| !i.conn.is_closed() && i.since.elapsed() < IDLE_MAX);
        let at = idle
            .iter()
            .rposition(|i| i.origin == *origin && i.conn.is_ready())?;
        Some(idle.remove(at).conn)
    }

    async fn connect(&self, origin: &Origin, proxy: Option<&Proxy>) -> Result<Conn, Error> {
        let io = tokio::time::timeout(CONNECT_TIMEOUT, self.dial(origin, proxy))
            .await
            .map_err(|_| fail(format!("connect to {}: timed out", origin.authority())))?
            .map_err(|e| fail(format!("connect to {}: {e}", origin.authority())))?;
        let (send, conn) = http1::handshake(hyper_util::rt::TokioIo::new(io))
            .await
            .map_err(|e| fail(chain(&e)))?;
        tokio::spawn(async move {
            // An error reaches the caller through the request or the body.
            let _ = conn.await;
        });
        Ok(send)
    }

    async fn dial(&self, origin: &Origin, proxy: Option<&Proxy>) -> Result<BoxIo, String> {
        let first = proxy.map_or(origin, |p| &p.origin);
        let tcp = tokio::net::TcpStream::connect((first.host.as_str(), first.port))
            .await
            .map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        let mut io: BoxIo = Box::new(tcp);
        if let Some(p) = proxy {
            if p.origin.tls {
                io = crate::cacerts::connect(io, &p.origin.host, self.tls.clone()).await?;
            }
            let opened = match &p.socks {
                Some(user) => socks5(&mut io, origin, user.as_ref()).await,
                None if origin.tls => open_tunnel(&mut io, origin, p).await,
                None => Ok(()),
            };
            opened.map_err(|e| format!("proxy {}: {e}", p.origin.authority()))?;
        }
        if origin.tls {
            io = crate::cacerts::connect(io, &origin.host, self.tls.clone()).await?;
        }
        Ok(io)
    }
}

async fn open_tunnel(io: &mut BoxIo, origin: &Origin, p: &Proxy) -> Result<(), String> {
    io.write_all(connect_request(origin, p).as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    io.flush().await.map_err(|e| e.to_string())?;
    // Byte by byte: what follows the header is the tunnel's.
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 << 10 {
            return Err("reply too long".into());
        }
        head.push(io.read_u8().await.map_err(|e| e.to_string())?);
    }
    check_connect_reply(&head)
}

/// Asks a SOCKS 5 proxy for a connection to `o` (RFC 1928, 1929).
async fn socks5(io: &mut BoxIo, o: &Origin, user: Option<&(String, String)>) -> Result<(), String> {
    let text = |e: std::io::Error| e.to_string();
    let len = |s: &str| u8::try_from(s.len()).map_err(|_| "name too long".to_string());
    let method = if user.is_some() { 2 } else { 0 };
    io.write_all(&[5, 1, method]).await.map_err(text)?;
    io.flush().await.map_err(text)?;
    let mut two = [0u8; 2];
    io.read_exact(&mut two).await.map_err(text)?;
    if two != [5, method] {
        return Err("authentication method refused".into());
    }
    if let Some((user, password)) = user {
        let mut req = vec![1, len(user)?];
        req.extend_from_slice(user.as_bytes());
        req.push(len(password)?);
        req.extend_from_slice(password.as_bytes());
        io.write_all(&req).await.map_err(text)?;
        io.flush().await.map_err(text)?;
        io.read_exact(&mut two).await.map_err(text)?;
        if two[1] != 0 {
            return Err("credentials refused".into());
        }
    }
    let mut req = vec![5, 1, 0];
    match o.host.parse() {
        Ok(IpAddr::V4(a)) => {
            req.push(1);
            req.extend_from_slice(&a.octets());
        }
        Ok(IpAddr::V6(a)) => {
            req.push(4);
            req.extend_from_slice(&a.octets());
        }
        Err(_) => {
            req.extend_from_slice(&[3, len(&o.host)?]);
            req.extend_from_slice(o.host.as_bytes());
        }
    }
    req.extend_from_slice(&o.port.to_be_bytes());
    io.write_all(&req).await.map_err(text)?;
    io.flush().await.map_err(text)?;
    let mut head = [0u8; 4];
    io.read_exact(&mut head).await.map_err(text)?;
    if head[1] != 0 {
        return Err(format!("connection refused ({})", head[1]));
    }
    // The address it uses, and the port.
    let rest = match head[3] {
        1 => 4,
        4 => 16,
        _ => usize::from(io.read_u8().await.map_err(text)?),
    };
    let mut skip = vec![0u8; rest + 2];
    io.read_exact(&mut skip).await.map_err(text)?;
    Ok(())
}

/// The proxy's answer to CONNECT is a success (2xx).
pub(crate) fn check_connect_reply(head: &[u8]) -> Result<(), String> {
    let line = head.split(|&b| b == b'\r').next().unwrap_or_default();
    let line = String::from_utf8_lossy(line);
    match line.split(' ').nth(1) {
        Some(code) if code.len() == 3 && code.starts_with('2') => Ok(()),
        _ => Err(format!("refused the tunnel: {line}")),
    }
}

/// An error with its causes (the text of one may name the next already).
pub(crate) fn chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut next = e.source();
    while let Some(e) = next {
        let text = e.to_string();
        if !out.ends_with(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        next = e.source();
    }
    out
}

/// Reads a response body of at most `max` bytes.
pub async fn read_body(resp: Response<Incoming>, max: usize) -> Result<Vec<u8>, Error> {
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(f) = body.frame().await {
        if let Ok(data) = f.map_err(|e| fail(chain(&e)))?.into_data() {
            if out.len() + data.len() > max {
                return Err(fail("response too long"));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(tls: bool, s: &str) -> Origin {
        Origin::parse(tls, s).unwrap()
    }

    #[test]
    fn origins() {
        assert_eq!(origin(false, "minio:9000").authority(), "minio:9000");
        assert_eq!(origin(false, "minio:80").authority(), "minio");
        assert_eq!(
            origin(true, "s3.amazonaws.com").authority(),
            "s3.amazonaws.com"
        );
        assert_eq!(origin(true, "[::1]:9000").authority(), "[::1]:9000");
        for bad in ["", "http://x", "x/y", "x:y", ":80", "[::1", "u@h", "::1"] {
            assert!(Origin::parse(false, bad).is_err(), "{bad}");
        }
        assert_eq!(
            Origin::parse_url("https://h:8443/a?b").unwrap(),
            (origin(true, "h:8443"), "/a?b".into())
        );
        assert_eq!(
            Origin::parse_url("http://h").unwrap(),
            (origin(false, "h"), "/".into())
        );
    }

    #[test]
    fn proxies_of_the_environment() {
        let env = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            ProxyEnv::read(move |k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
        };
        let e = env(&[
            ("HTTPS_PROXY", "http://us%40er:p%3Aw@proxy.corp:3128/"),
            ("http_proxy", "plain.corp:8080"),
            (
                "NO_PROXY",
                "internal.corp, .sub.example, 10.0.0.0/8,192.0.2.7,port.example:9000",
            ),
        ]);
        let p = e.proxy_for(&origin(true, "s3.amazonaws.com")).unwrap();
        assert_eq!(p.origin, origin(false, "proxy.corp:3128"));
        assert_eq!(p.auth.as_deref(), Some("Basic dXNAZXI6cDp3"));
        let p = e.proxy_for(&origin(false, "example.com")).unwrap();
        assert_eq!(p.origin, origin(false, "plain.corp:8080"));
        for direct in [
            "internal.corp",
            "a.internal.corp",
            "x.sub.example",
            "10.1.2.3",
            "192.0.2.7",
            "localhost",
            "127.0.0.1",
            "[::1]",
            "port.example:9000",
        ] {
            assert!(e.proxy_for(&origin(true, direct)).is_none(), "{direct}");
        }
        for proxied in [
            "xinternal.corp",
            "sub.example",
            "11.1.2.3",
            "port.example:9001",
        ] {
            assert!(e.proxy_for(&origin(true, proxied)).is_some(), "{proxied}");
        }
        assert!(env(&[]).proxy_for(&origin(true, "a.b")).is_none());
        let e = env(&[("HTTPS_PROXY", "ftp://x:1"), ("NO_PROXY", "*")]);
        assert_eq!(e.bad, ["HTTPS_PROXY"]);
        for (v, port) in [("socks5://a:p%40@x", 1080), ("socks5h://a:p%40@x:80", 80)] {
            let p = parse_proxy(v).unwrap();
            assert_eq!(p.origin, origin(false, &format!("x:{port}")));
            assert_eq!(p.socks, Some(Some(("a".into(), "p@".into()))));
        }
        assert_eq!(parse_proxy("socks5://[::1]").unwrap().origin.port, 1080);
    }

    #[tokio::test]
    async fn a_socks_proxy() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut got = Vec::new();
            for (n, reply) in [
                (3, &b"\x05\x02"[..]),
                (5, b"\x01\x00"),
                (17, b"\x05\x00\x00\x03\x02ab\x00\x50"),
            ] {
                let mut b = vec![0; n];
                c.read_exact(&mut b).await.unwrap();
                got.extend(b);
                c.write_all(reply).await.unwrap();
            }
            let mut b = [0; 1024];
            let n = c.read(&mut b).await.unwrap();
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            (got, String::from_utf8_lossy(&b[..n]).into_owned())
        });
        let client = Client::default();
        let p = parse_proxy(&format!("socks5://u:p@{at}")).unwrap();
        let mut c = client
            .connect(&origin(false, "s3.example"), Some(&p))
            .await
            .unwrap();
        let req = Request::get("/k").body(Full::new(Bytes::new())).unwrap();
        let resp = c.send_request(req).await.unwrap();
        assert_eq!(read_body(resp, 10).await.unwrap(), b"ok");
        let (got, http) = server.await.unwrap();
        assert_eq!(
            got,
            b"\x05\x01\x02\x01\x01u\x01p\x05\x01\x00\x03\x0as3.example\x00\x50"
        );
        assert!(http.starts_with("GET /k HTTP/1.1\r\n"), "{http}");
    }

    #[test]
    fn tunnels() {
        let p = parse_proxy("http://u:p@proxy:3128").unwrap();
        assert_eq!(
            connect_request(&origin(true, "s3.example"), &p),
            "CONNECT s3.example:443 HTTP/1.1\r\nHost: s3.example:443\r\n\
             Proxy-Authorization: Basic dTpw\r\n\r\n"
        );
        assert!(check_connect_reply(b"HTTP/1.1 200 OK\r\n\r\n").is_ok());
        assert!(check_connect_reply(b"HTTP/1.1 407 Auth\r\n\r\n").is_err());
    }
}
