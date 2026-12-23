//! Against a server in this process that checks every signature (the signing
//! itself is checked against AWS's published examples in `sigv4`) and, with
//! `SECMAIL_TEST_S3=http://access:secret@host:port`, against a real one.

use super::*;
use crate::storage::{collect_stream, Encrypted};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::IntoResponse;
use futures_util::StreamExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// What the server does with the next requests instead of serving them.
#[derive(Clone, Copy, Debug)]
enum Fault {
    Status(u16, &'static str),
    /// Reads the request and closes the connection.
    Reset,
    /// Answers never.
    Hang,
    /// Half the object under the length of the whole one.
    Truncate,
}

#[derive(Default)]
struct Server {
    region: Mutex<String>,
    buckets: Mutex<HashMap<String, HashMap<String, Bytes>>>,
    faults: Mutex<Vec<Fault>>,
    log: Mutex<Vec<String>>,
}

impl Server {
    fn fault(&self, f: &[Fault]) {
        *self.faults.lock().unwrap() = f.iter().rev().copied().collect();
    }
    fn log(&self) -> Vec<String> {
        std::mem::take(&mut self.log.lock().unwrap())
    }
}

fn error(status: u16, code: &str) -> axum::response::Response {
    let body = format!(
        "<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>m &amp; m</Message></Error>"
    );
    (StatusCode::from_u16(status).unwrap(), body).into_response()
}

async fn serve(State(s): State<Arc<Server>>, req: Request) -> axum::response::Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let entry = format!("{} {path}", parts.method);
    s.log.lock().unwrap().push(entry);
    let fault = s.faults.lock().unwrap().pop();
    match fault {
        Some(Fault::Status(n, code)) => return error(n, code),
        Some(Fault::Reset) => panic!("closes the connection"),
        Some(Fault::Hang) => tokio::time::sleep(Duration::from_secs(3600)).await,
        Some(Fault::Truncate) | None => {}
    }

    // The signature, over the headers it names.
    let h = |k: &str| {
        let v = parts.headers.get(k).and_then(|v| v.to_str().ok());
        v.unwrap_or("").to_string()
    };
    let auth = h("authorization");
    let signed = auth.split("SignedHeaders=").nth(1).unwrap_or("");
    let signed = signed.split(',').next().unwrap();
    let mut headers = HeaderMap::new();
    for name in signed.split(';') {
        let name = hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap();
        headers.insert(name.clone(), parts.headers[&name].clone());
    }
    let region = s.region.lock().unwrap().clone();
    let used = auth.split('/').nth(2).unwrap_or("").to_string();
    if used != region && query != "location=" {
        let mut r = error(400, "AuthorizationHeaderMalformed");
        let v = region.parse().unwrap();
        r.headers_mut().insert("x-amz-bucket-region", v);
        return r;
    }
    let want = authorization(
        &Credentials {
            access_key: "AK".into(),
            secret_key: "SK".into(),
            token: String::new(),
        },
        &Scope {
            method: parts.method.as_str(),
            path: &path,
            query: &query,
            date: &h("x-amz-date"),
            region: &used,
            service: "s3",
            payload: &h("x-amz-content-sha256"),
        },
        &headers,
    );
    if auth != want {
        return error(403, "SignatureDoesNotMatch");
    }
    if h("x-amz-content-sha256") != crate::storage::sigv4::sha256_hex(&body) {
        return error(400, "XAmzContentSHA256Mismatch");
    }

    let (bucket, key) = path[1..].split_once('/').unwrap();
    let mut buckets = s.buckets.lock().unwrap();
    if key.is_empty() {
        let exists = buckets.contains_key(bucket);
        return match (parts.method.as_str(), exists) {
            ("GET", true) if region == "us-east-1" => {
                "<LocationConstraint xmlns=\"x\"/>".into_response()
            }
            ("GET", true) => {
                format!("<LocationConstraint>{region}</LocationConstraint>").into_response()
            }
            ("HEAD", true) => StatusCode::OK.into_response(),
            ("PUT", _) => {
                if region != "us-east-1" && !String::from_utf8_lossy(&body).contains(&region) {
                    return error(400, "IllegalLocationConstraintException");
                }
                buckets.insert(bucket.into(), HashMap::new());
                StatusCode::OK.into_response()
            }
            _ => error(404, "NoSuchBucket"),
        };
    }
    let Some(objects) = buckets.get_mut(bucket) else {
        return error(404, "NoSuchBucket");
    };
    match parts.method.as_str() {
        "PUT" => {
            objects.insert(key.into(), body);
            StatusCode::OK.into_response()
        }
        "GET" => match objects.get(key) {
            Some(b) if matches!(fault, Some(Fault::Truncate)) => {
                let half = b.slice(..b.len() / 2);
                let cut = futures_util::stream::once(async { Ok(half) }).chain(
                    futures_util::stream::once(async {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Err(std::io::Error::other("cut"))
                    }),
                );
                let body = Body::from_stream(cut);
                ([("content-length", b.len().to_string())], body).into_response()
            }
            Some(b) => b.clone().into_response(),
            None => error(404, "NoSuchKey"),
        },
        "DELETE" => {
            objects.remove(key);
            StatusCode::NO_CONTENT.into_response()
        }
        m => error(405, m),
    }
}

async fn server(region: &str) -> (Arc<Server>, Options) {
    let s = Arc::new(Server::default());
    *s.region.lock().unwrap() = region.into();
    let app = axum::Router::new().fallback(serve).with_state(s.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = l.local_addr().unwrap().to_string();
    tokio::spawn(async move { axum::serve(l, app).await });
    (s, options(&endpoint))
}

fn options(endpoint: &str) -> Options {
    Options {
        endpoint: endpoint.into(),
        bucket: "secmail-attachments".into(),
        access_key: "AK".into(),
        secret_key: "SK".into(),
        ..Default::default()
    }
}

/// What every S3-compatible server must do.
async fn conformance(s3: Arc<dyn Storage>) {
    let prefix = format!("test/{}", uuid::Uuid::new_v4());
    // Keys as the gateway makes them, and one that needs encoding.
    let key = format!("{prefix}/2026/01/02/{}", uuid::Uuid::new_v4());
    let odd = format!("{prefix}/a b+c=한글~$&@.eml");
    let big: Vec<u8> = (0..20 << 20).map(|i: u32| (i * 7 / 5) as u8).collect();
    s3.ping().await.unwrap();
    for (key, data) in [(&key, &big[..]), (&odd, b"x"), (&odd, b"")] {
        s3.put(key, data).await.unwrap();
        assert!(s3.get(key).await.unwrap() == data, "{key}");
    }
    // Read in pieces, and given up in the middle.
    let mut st = s3.get_stream(&key).await.unwrap();
    let first = st.next().await.unwrap().unwrap();
    assert!(!first.is_empty() && first.len() < big.len() / 4);
    drop(st);

    let none = s3.get(&format!("{prefix}/none")).await;
    assert_eq!(none, Err(StorageError::NotFound));
    let bad = s3.get("a/../b").await;
    assert!(matches!(bad, Err(StorageError::Invalid(_))));

    let enc = Encrypted::new(s3.clone(), &[7; 32]).unwrap();
    let plain = &big[..200_000];
    enc.put(&odd, plain).await.unwrap();
    assert!(s3.get(&odd).await.unwrap() != plain);
    let got = collect_stream(enc.get_stream(&odd).await.unwrap()).await;
    assert!(got.unwrap() == plain);

    for key in [&key, &odd] {
        s3.delete(key).await.unwrap();
        assert_eq!(s3.get(key).await, Err(StorageError::NotFound));
        s3.delete(key).await.unwrap(); // gone already
    }
}

#[tokio::test]
async fn conforms_against_the_checking_server() {
    for region in ["us-east-1", "ap-northeast-2"] {
        let (srv, o) = server(region).await;
        // Region configured, and asked for.
        let named = Options {
            region: region.into(),
            ..o.clone()
        };
        S3::open(named).await.unwrap();
        let exists = srv.buckets.lock().unwrap().contains_key(&o.bucket);
        assert!(exists);
        let s3 = S3::open(o.clone()).await.unwrap();
        assert_eq!(s3.region(), region);
        assert_eq!((s3.kind(), s3.bucket()), ("s3", "secmail-attachments"));
        conformance(Arc::new(s3)).await;
        let wrong = Options {
            secret_key: "wrong".into(),
            ..o
        };
        let e = S3::open(wrong).await.err().unwrap().to_string();
        assert!(e.contains("403") && !e.contains("wrong"), "{e}");
    }
}

/// Port of Go TestS3Conformance.
#[tokio::test]
async fn real_server() {
    let Ok(url) = std::env::var("SECMAIL_TEST_S3") else {
        return;
    };
    let (cred, origin) = url.split_once('@').unwrap();
    let tls = cred.starts_with("https://");
    let (ak, sk) = cred.split_once("://").unwrap().1.split_once(':').unwrap();
    let o = Options {
        bucket: format!("secmail-{}", uuid::Uuid::new_v4()),
        access_key: ak.into(),
        secret_key: sk.into(),
        use_ssl: tls,
        ..options(origin)
    };
    let s3 = S3::open(o.clone()).await.unwrap();
    conformance(Arc::new(S3::open(o.clone()).await.unwrap())).await; // exists now
    let wrong = Options {
        secret_key: "wrong".into(),
        ..o
    };
    assert!(S3::open(wrong).await.is_err());
    s3.run(Op::new(Method::DELETE, None)).await.unwrap();
}

#[tokio::test]
async fn retries_what_can_succeed() {
    use Fault::*;
    let (srv, o) = server("us-east-1").await;
    let s3 = S3::open(o).await.unwrap();
    srv.log();
    // Temporary trouble, a lost connection: the object is stored in the end.
    srv.fault(&[Status(503, "SlowDown"), Reset, Status(500, "InternalError")]);
    s3.put("k", b"data").await.unwrap();
    assert_eq!(srv.log().len(), 4);
    srv.fault(&[Status(502, ""), Reset]);
    assert_eq!(s3.get("k").await.unwrap(), b"data");
    // A refusal is final, and tells why.
    srv.log();
    srv.fault(&[Status(403, "AccessDenied")]);
    let e = s3.put("k", b"other").await.unwrap_err().to_string();
    assert!(e.contains("403 AccessDenied m & m"), "{e}");
    assert_eq!(srv.log().len(), 1);
    assert_eq!(s3.get("k").await.unwrap(), b"data");
    // Not "not found": the caller must not take the object for deleted.
    srv.fault(&[Status(404, "NoSuchBucket")]);
    assert!(matches!(s3.get("k").await, Err(StorageError::Io(_))));
}

#[tokio::test]
async fn gives_up_in_time_and_reports_cut_objects() {
    let (srv, o) = server("us-east-1").await;
    let mut s3 = S3::open(o).await.unwrap();
    s3.put("k", &[7; 100_000]).await.unwrap();
    srv.fault(&[Fault::Truncate]);
    let e = s3.get("k").await.map(|_| ()).unwrap_err().to_string();
    assert!(e.contains("read object"), "{e}");
    s3.op_timeout = Duration::from_millis(700);
    srv.fault(&[Fault::Hang; 20]);
    let t = Instant::now();
    assert!(s3.put("k2", b"x").await.is_err());
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    srv.fault(&[Fault::Status(503, "SlowDown"); 1000]);
    assert!(s3.ping().await.is_err());
    let t = Instant::now();
    assert!(s3.put("k2", b"x").await.is_err());
    assert!(t.elapsed() < Duration::from_secs(3));
    srv.fault(&[]);
    assert_eq!(s3.get("k2").await, Err(StorageError::NotFound));
}

/// Connections are kept between requests, and one the server closed in the
/// meantime is not an error.
#[tokio::test]
async fn reuses_connections() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = l.local_addr().unwrap().to_string();
    let conns = Arc::new(AtomicUsize::new(0));
    let n = conns.clone();
    // Answers two requests per connection, then closes it.
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            n.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                for _ in 0..2 {
                    let mut buf = Vec::new();
                    while !buf.ends_with(b"\r\n\r\n") {
                        match c.read_u8().await {
                            Ok(b) => buf.push(b),
                            Err(_) => return,
                        }
                    }
                    let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                    c.write_all(ok).await.unwrap();
                }
            });
        }
    });
    let s3 = S3::new(options(&endpoint), Client::default()).unwrap();
    s3.set_region("us-east-1");
    for _ in 0..6 {
        s3.ping().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(conns.load(Ordering::SeqCst), 3);
}

/// HTTPS: a server certificate that is not trusted is refused.
#[tokio::test]
async fn over_tls() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/");
    let srv = Arc::new(Server::default());
    *srv.region.lock().unwrap() = "us-east-1".into();
    let app = axum::Router::new().fallback(serve).with_state(srv.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (cert, key) = (format!("{dir}tls-cert2.pem"), format!("{dir}tls-key2.pem"));
    let cfg = crate::tls::server_config(&cert, &key).unwrap();
    let conn = crate::http::ServeOptions::default();
    tokio::spawn(crate::http::serve_with(vec![l], app, Some(cfg), conn));
    let o = Options {
        use_ssl: true,
        ..options(&format!("localhost:{port}"))
    };
    let strict = S3::new(o.clone(), Client::default()).unwrap();
    let e = strict.ping().await.unwrap_err().to_string();
    assert!(e.contains("certificate"), "{e}");
    let http = Client::new(crate::tls::client_config(true));
    let s3 = S3::new(o, http).unwrap();
    s3.ensure_bucket().await.unwrap();
    s3.put("k", b"secret").await.unwrap();
    assert_eq!(s3.get("k").await.unwrap(), b"secret");
}

#[test]
fn addresses() {
    for (endpoint, region, bucket, tls, want) in [
        ("minio:9000", "", "buck", false, "minio:9000/buck/a/b%20c "),
        (
            "s3.amazonaws.com",
            "us-east-1",
            "buck",
            true,
            "buck.s3.amazonaws.com/a/b%20c us-east-1",
        ),
        (
            "s3.amazonaws.com",
            "eu-west-1",
            "buck",
            true,
            "buck.s3.eu-west-1.amazonaws.com/a/b%20c eu-west-1",
        ),
        (
            "s3.ap-northeast-2.amazonaws.com",
            "",
            "buck",
            true,
            "buck.s3.ap-northeast-2.amazonaws.com/a/b%20c ap-northeast-2",
        ),
        (
            "s3.eu-west-1.amazonaws.com",
            "",
            "with.dots",
            true,
            "s3.eu-west-1.amazonaws.com/with.dots/a/b%20c eu-west-1",
        ),
        (
            "s3.dualstack.eu-west-1.amazonaws.com",
            "",
            "buck",
            true,
            "buck.s3.dualstack.eu-west-1.amazonaws.com/a/b%20c eu-west-1",
        ),
    ] {
        let o = Options {
            region: region.into(),
            bucket: bucket.into(),
            use_ssl: tls,
            ..options(endpoint)
        };
        let s = S3::new(o, Client::default()).unwrap();
        let (o, p) = s.address(Some("a/b c"), &s.region());
        assert_eq!(format!("{}{p} {}", o.authority(), s.region()), want);
    }
    for (endpoint, bucket) in [("http://minio:9000", "buck"), ("", "buck"), ("m:9", "b/c")] {
        let o = Options {
            bucket: bucket.into(),
            ..options(endpoint)
        };
        assert!(S3::new(o, Client::default()).is_err(), "{endpoint}");
    }
}

#[test]
fn xml() {
    let x = "<E><Codec>no</Codec><Code>A&lt;&amp;lt;</Code><Region/><M a='b'>c</M></E>";
    assert_eq!(xml_text(x, "Code").as_deref(), Some("A<&lt;"));
    assert_eq!(xml_text(x, "Region").as_deref(), Some(""));
    assert_eq!(xml_text(x, "M").as_deref(), Some("c"));
    assert_eq!(xml_text(x, "None"), None);
}
