//! S3 / MinIO object storage: the S3 backend of the Go `internal/storage` on a
//! small signed HTTP client (see [`super::sigv4`]). Objects are the same as the
//! Go version's: same bucket, keys and bytes.

use std::sync::RwLock;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use base64::Engine;
use futures_util::stream;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::{HeaderMap, Method, Response, StatusCode};
use sha2::{Digest, Sha256};

use super::creds::Source;
use super::sigv4::{authorization, hex, uri_encode, Credentials, Scope};
use super::{ByteStream, Result, Storage, StorageError};
use crate::httpclient::{read_body, Client, Origin};

/// Attempts of one operation, and the pause after the first (doubled each
/// time up to the cap), as in minio-go.
const MAX_ATTEMPTS: u32 = 10;
const BACKOFF: Duration = Duration::from_millis(200);
const BACKOFF_CAP: Duration = Duration::from_secs(1);
/// Longest wait for the answer to one request, plus the time to send its body
/// at [`SLOWEST`] bytes per second.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);
const SLOWEST: u64 = 1 << 20;
/// Longest time for one operation, attempts and pauses together. Mail is
/// answered 451 when it is over: the sender still waits then (RFC 5321 gives
/// the reply to DATA ten minutes) and sends it again.
const OP_TIMEOUT: Duration = Duration::from_secs(100);
/// The same for deleting (a message waits for the clean-up before its 451) and
/// for the health check.
const SHORT_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest wait for the next piece of an object being read.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Largest object of a single PUT.
const MAX_OBJECT: usize = 5 << 30;

/// Connection to a bucket (`storage.s3`).
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// `host[:port]`.
    pub endpoint: String,
    /// Empty: taken from the endpoint, or asked for.
    pub region: String,
    pub bucket: String,
    /// Empty: the credentials of the platform (see [`super::creds`]).
    pub access_key: String,
    pub secret_key: String,
    pub use_ssl: bool,
}

pub struct S3 {
    http: Client,
    endpoint: Origin,
    bucket: String,
    /// The region of the configuration or endpoint, else the one found out.
    region: RwLock<String>,
    region_fixed: bool,
    creds: Source,
    op_timeout: Duration,
}

/// What a request failed with.
#[derive(Debug)]
struct Failure {
    /// 0 without an answer.
    status: u16,
    code: String,
    message: String,
    /// The bucket's region, when the answer names it.
    region: String,
    /// Nothing was sent: the kept connection was gone.
    stale: bool,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status == 0 {
            return f.write_str(&self.message);
        }
        write!(f, "{}", self.status)?;
        for s in [&self.code, &self.message] {
            if !s.is_empty() {
                write!(f, " {s}")?;
            }
        }
        Ok(())
    }
}

impl Failure {
    fn transport(message: String) -> Self {
        Failure {
            status: 0,
            code: String::new(),
            message,
            region: String::new(),
            stale: false,
        }
    }

    /// minio-go's list.
    fn retryable(&self) -> bool {
        matches!(
            self.status,
            0 | 408 | 429 | 499 | 500 | 502 | 503 | 504 | 520
        ) || matches!(
            self.code.as_str(),
            "RequestError"
                | "RequestTimeout"
                | "Throttling"
                | "ThrottlingException"
                | "RequestLimitExceeded"
                | "RequestThrottled"
                | "InternalError"
                | "ExpiredToken"
                | "ExpiredTokenException"
                | "SlowDown"
                | "SlowDownWrite"
                | "SlowDownRead"
        )
    }
}

/// The text of the first element `tag` of an XML answer.
pub(super) fn xml_text(xml: &str, tag: &str) -> Option<String> {
    let mut rest = xml;
    loop {
        rest = &rest[rest.find(&format!("<{tag}"))? + 1 + tag.len()..];
        if rest.starts_with(['>', ' ', '/', '\t', '\r', '\n']) {
            break;
        }
    }
    let (attrs, rest) = rest.split_once('>')?;
    if attrs.ends_with('/') {
        return Some(String::new());
    }
    let text = rest.split('<').next()?.trim();
    Some(
        text.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#34;", "\"")
            .replace("&apos;", "'")
            .replace("&#39;", "'")
            .replace("&amp;", "&"),
    )
}

/// The region an AWS endpoint names ("s3.eu-west-1.amazonaws.com").
fn region_of(host: &str) -> Option<&str> {
    let h = host
        .strip_suffix(".amazonaws.com")
        .or_else(|| host.strip_suffix(".amazonaws.com.cn"))?;
    let h = h
        .strip_prefix("s3.dualstack.")
        .or_else(|| h.strip_prefix("s3-fips.dualstack."))
        .or_else(|| h.strip_prefix("s3-fips."))
        .or_else(|| h.strip_prefix("s3."))
        .or_else(|| h.strip_prefix("s3-"))
        .or_else(|| h.split_once(".s3.").map(|(_, r)| r))?; // vpce-...
    let h = h.strip_suffix(".vpce").unwrap_or(h);
    (!h.is_empty() && !h.contains('.')).then_some(h)
}

fn is_aws(host: &str) -> bool {
    host.ends_with(".amazonaws.com") || host.ends_with(".amazonaws.com.cn")
}

struct Op<'a> {
    method: Method,
    /// None: the bucket itself.
    key: Option<&'a str>,
    query: &'a str,
    body: Bytes,
    /// Hash of the body.
    sha256: [u8; 32],
    limit: Duration,
}

impl<'a> Op<'a> {
    fn new(method: Method, key: Option<&'a str>) -> Self {
        Op {
            method,
            key,
            query: "",
            body: Bytes::new(),
            sha256: Sha256::digest(b"").into(),
            limit: SHORT_TIMEOUT,
        }
    }
}

impl S3 {
    /// Connects and creates the bucket if it does not exist.
    pub async fn open(o: Options) -> Result<S3> {
        let s = S3::new(o, Client::default())?;
        s.ensure_bucket().await?;
        Ok(s)
    }

    fn new(o: Options, http: Client) -> Result<S3> {
        let invalid = |e: String| StorageError::Io(format!("s3: {e}"));
        let endpoint = Origin::parse(o.use_ssl, &o.endpoint)
            .map_err(|e| invalid(format!("storage.s3.endpoint: {e}")))?;
        if o.bucket.len() < 3
            || o.bucket.len() > 63
            || !o
                .bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        {
            return Err(invalid(format!("not a bucket name: {:?}", o.bucket)));
        }
        let region = if o.region.is_empty() {
            region_of(&endpoint.host).unwrap_or_default().to_string()
        } else {
            o.region
        };
        Ok(S3 {
            http,
            endpoint,
            bucket: o.bucket,
            region_fixed: !region.is_empty(),
            region: RwLock::new(region),
            creds: if o.access_key.is_empty() {
                Source::Platform(Box::default())
            } else {
                Source::Static(Credentials {
                    access_key: o.access_key,
                    secret_key: o.secret_key,
                    token: String::new(),
                })
            },
            op_timeout: OP_TIMEOUT,
        })
    }

    fn region(&self) -> String {
        self.region
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn set_region(&self, r: &str) {
        *self.region.write().unwrap_or_else(|e| e.into_inner()) = r.to_string();
    }

    async fn ensure_bucket(&self) -> Result<()> {
        if self.region().is_empty() {
            self.find_region().await;
        }
        match self.run(Op::new(Method::HEAD, None)).await {
            Ok(_) => return Ok(()),
            Err(f) if f.status == 404 => {}
            Err(f) => return Err(self.error("check bucket", None, f)),
        }
        let region = self.region();
        let mut op = Op::new(Method::PUT, None);
        if region != "us-east-1" {
            op.body = format!(
                "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                 <LocationConstraint>{region}</LocationConstraint></CreateBucketConfiguration>"
            )
            .into();
            op.sha256 = Sha256::digest(&op.body).into();
        }
        match self.run(op).await {
            Ok(_) => Ok(()),
            // Another instance was faster.
            Err(f) if f.code == "BucketAlreadyOwnedByYou" => Ok(()),
            Err(f) => Err(self.error("create bucket", None, f)),
        }
    }

    /// Asks for the region of the bucket; the default one when the answer
    /// does not tell (the requests that follow report what is wrong).
    async fn find_region(&self) {
        self.set_region("us-east-1");
        let mut op = Op::new(Method::GET, None);
        op.query = "location=";
        let found = match self.run(op).await {
            Ok(resp) => match read_body(resp, 64 << 10).await {
                Ok(b) => xml_text(&String::from_utf8_lossy(&b), "LocationConstraint"),
                Err(_) => None,
            },
            Err(_) => None, // (a region in the error was noted by `run`)
        };
        match found.as_deref() {
            None | Some("") => {}
            Some("EU") => self.set_region("eu-west-1"),
            Some(r) => self.set_region(r),
        }
    }

    fn error(&self, what: &str, key: Option<&str>, f: Failure) -> StorageError {
        let object = key.map_or(String::new(), |k| format!("/{k}"));
        StorageError::Io(format!("s3: {what} {}{object}: {f}", self.bucket))
    }

    /// Where the bucket is: AWS and the like name it in the host, others in
    /// the path (as minio-go decides).
    fn address(&self, key: Option<&str>, region: &str) -> (Origin, String) {
        let mut o = self.endpoint.clone();
        if o.host == "s3.amazonaws.com" && region != "us-east-1" {
            o.host = if region.starts_with("cn-") {
                format!("s3.{region}.amazonaws.com.cn")
            } else {
                format!("s3.{region}.amazonaws.com")
            };
        }
        let key = key.map_or(String::new(), |k| uri_encode(k, false));
        let by_host = is_aws(&o.host)
            || o.host == "storage.googleapis.com"
            || o.host.ends_with(".aliyuncs.com");
        // (The certificate of *.host does not cover a bucket with dots.)
        if by_host && !(o.tls && self.bucket.contains('.')) {
            o.host = format!("{}.{}", self.bucket, o.host);
            return (o, format!("/{key}"));
        }
        (o, format!("/{}/{key}", self.bucket))
    }

    /// One signed request; an answer other than 2xx is a failure.
    async fn attempt(&self, op: &Op<'_>) -> std::result::Result<Response<Incoming>, Failure> {
        let creds = self
            .creds
            .get(&self.http)
            .await
            .map_err(Failure::transport)?;
        let region = self.region();
        let (origin, path) = self.address(op.key, &region);
        let payload = hex(&op.sha256);
        let date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let mut h = HeaderMap::new();
        let mut put = |k: &'static str, v: &str| {
            v.parse()
                .map(|v| {
                    h.insert(k, v);
                })
                .map_err(|_| Failure::transport(format!("{k}: unusable value")))
        };
        put("host", &origin.authority())?;
        put("x-amz-date", &date)?;
        put("x-amz-content-sha256", &payload)?;
        if !creds.token.is_empty() {
            put("x-amz-security-token", &creds.token)?;
        }
        if op.method == Method::PUT && op.key.is_some() {
            put("content-type", "application/octet-stream")?;
            // Kept with the object; a bucket with object lock requires one.
            let sum = base64::engine::general_purpose::STANDARD.encode(op.sha256);
            put("x-amz-checksum-sha256", &sum)?;
        }
        let scope = Scope {
            method: op.method.as_str(),
            path: &path,
            query: op.query,
            date: &date,
            region: &region,
            service: "s3",
            payload: &payload,
        };
        let auth = authorization(&creds, &scope, &h);
        let auth = auth
            .parse()
            .map_err(|_| Failure::transport("unusable access key".into()))?;
        h.insert("authorization", auth);
        let target = if op.query.is_empty() {
            path
        } else {
            format!("{path}?{}", op.query)
        };
        let resp = self
            .http
            .send(&origin, op.method.clone(), &target, h, op.body.clone())
            .await
            .map_err(|e| Failure {
                stale: e.stale,
                ..Failure::transport(e.message)
            })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let region = resp
            .headers()
            .get("x-amz-bucket-region")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = read_body(resp, 1 << 20).await.unwrap_or_default();
        let body = String::from_utf8_lossy(&body);
        let of = |t| xml_text(&body, t).unwrap_or_default();
        Err(Failure {
            status: status.as_u16(),
            code: of("Code"),
            message: of("Message"),
            region: Some(of("Region"))
                .filter(|r| !r.is_empty())
                .unwrap_or(region),
            stale: false,
        })
    }

    /// Runs an operation until it succeeds, cannot succeed or its time is
    /// over. All of them can be repeated.
    async fn run(&self, op: Op<'_>) -> std::result::Result<Response<Incoming>, Failure> {
        let end = tokio::time::Instant::now() + op.limit;
        let per_attempt = ANSWER_TIMEOUT + Duration::from_secs(op.body.len() as u64 / SLOWEST);
        let mut pause = BACKOFF;
        let mut tries = 0;
        let mut moved = false;
        loop {
            let until = end.min(tokio::time::Instant::now() + per_attempt);
            let r = tokio::time::timeout_at(until, self.attempt(&op)).await;
            let f = match r {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(f)) => f,
                Err(_) => Failure::transport("no answer in time".into()),
            };
            if f.stale {
                continue; // the next attempt opens a connection
            }
            tries += 1;
            if !self.region_fixed && !moved && !f.region.is_empty() && f.region != self.region() {
                moved = true;
                self.set_region(&f.region);
                continue;
            }
            let wait = pause.mul_f64(rand::random::<f64>() / 2.0 + 0.5);
            if !f.retryable() || tries >= MAX_ATTEMPTS || tokio::time::Instant::now() + wait >= end
            {
                return Err(f);
            }
            tokio::time::sleep(wait).await;
            pause = (pause * 2).min(BACKOFF_CAP);
        }
    }

    fn check_key(key: &str) -> Result<()> {
        if key.is_empty() || key.contains("..") || key.starts_with('/') {
            return Err(StorageError::Invalid(key.into()));
        }
        Ok(())
    }
}

#[async_trait]
impl Storage for S3 {
    async fn put_bytes(&self, key: &str, data: Bytes) -> Result<()> {
        Self::check_key(key)?;
        if data.len() > MAX_OBJECT {
            return Err(StorageError::Io("s3: object over 5 GiB".into()));
        }
        // Hashing a large object must not hold up other connections.
        let d = data.clone();
        let sha256 = tokio::task::spawn_blocking(move || Sha256::digest(&d).into())
            .await
            .map_err(|e| StorageError::Io(format!("s3: {e}")))?;
        let op = Op {
            body: data,
            sha256,
            limit: self.op_timeout,
            ..Op::new(Method::PUT, Some(key))
        };
        match self.run(op).await {
            Ok(_) => Ok(()),
            Err(f) => Err(self.error("put", Some(key), f)),
        }
    }

    async fn get(&self, key: &str) -> Result<Vec<u8>> {
        super::collect_stream(self.get_stream(key).await?)
            .await
            .map_err(|e| StorageError::Io(format!("s3: get {}/{key}: {e}", self.bucket)))
    }

    /// Reads the object as it is consumed; an object cut short is an error.
    async fn get_stream(&self, key: &str) -> Result<ByteStream> {
        Self::check_key(key)?;
        let op = Op {
            limit: self.op_timeout,
            ..Op::new(Method::GET, Some(key))
        };
        let resp = match self.run(op).await {
            Ok(r) => r,
            Err(f) if f.status == 404 && f.code != "NoSuchBucket" => {
                return Err(StorageError::NotFound)
            }
            Err(f) => return Err(self.error("get", Some(key), f)),
        };
        if resp.status() != StatusCode::OK {
            let e = format!("s3: get {key}: unexpected status {}", resp.status());
            return Err(StorageError::Io(e));
        }
        let body = resp.into_body();
        Ok(Box::pin(stream::unfold(Some(body), |body| async move {
            let mut body = body?;
            loop {
                let e = match tokio::time::timeout(READ_TIMEOUT, body.frame()).await {
                    Ok(None) => return None,
                    Ok(Some(Ok(f))) => match f.into_data() {
                        Ok(d) => return Some((Ok(d), Some(body))),
                        Err(_) => continue, // trailers
                    },
                    Ok(Some(Err(e))) => std::io::Error::other(format!("s3: read object: {e}")),
                    Err(_) => {
                        let e = "s3: read object: no data in time";
                        std::io::Error::new(std::io::ErrorKind::TimedOut, e)
                    }
                };
                return Some((Err(e), None));
            }
        })))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        Self::check_key(key)?;
        match self.run(Op::new(Method::DELETE, Some(key))).await {
            Ok(_) => Ok(()),
            Err(f) if f.code == "NoSuchKey" => Ok(()),
            Err(f) => Err(self.error("delete", Some(key), f)),
        }
    }

    fn kind(&self) -> &str {
        "s3"
    }

    fn bucket(&self) -> &str {
        &self.bucket
    }

    async fn ping(&self) -> Result<()> {
        // One attempt: the probe comes again.
        let op = Op::new(Method::HEAD, None);
        let r = tokio::time::timeout(Duration::from_secs(5), self.attempt(&op)).await;
        let f = match r {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(f)) if f.stale => match self.run(op).await {
                Ok(_) => return Ok(()),
                Err(f) => f,
            },
            Ok(Err(f)) => f,
            Err(_) => Failure::transport("no answer in time".into()),
        };
        Err(self.error("check bucket", None, f))
    }
}

#[cfg(test)]
mod tests;
