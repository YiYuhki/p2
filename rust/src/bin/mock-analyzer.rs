//! Command mock-analyzer stands in for the external analysis engine. It shows
//! the job and verdict contract (docs/analyzer-contract.md): files containing
//! the EICAR test string are reported MALICIOUS, everything else CLEAN. Do not
//! use it in production.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use secmail::config::dur;
use secmail::flags::{self, Flag};
use secmail::httpclient::{read_body, Client, Origin};
use secmail::model::{Job, Status, Verdict};
use secmail::queue::{JobHandler, Priority};
use secmail::redisq::{Pool, RedisQueue};
use serde_json::json;
use sha2::{Digest, Sha256};

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Larger attachments get an ERROR verdict.
const FETCH_CAP: usize = 200 << 20;
/// Longest one HTTP exchange may take.
const HTTP_TIMEOUT: Duration = Duration::from_secs(300);

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    let flags = [
        Flag::new("redis", "localhost:6379", "redis address"),
        // (Not as the default: the help shows that.)
        Flag::new(
            "redis-password",
            "",
            "redis password (default $SECMAIL_REDIS_PASSWORD)",
        ),
        Flag::new("prefix", "secmail", "queue key prefix"),
        Flag::new(
            "token",
            "",
            "internal API bearer token (default $SECMAIL_INTERNAL_TOKEN)",
        ),
        Flag::new(
            "api-base",
            env("SECMAIL_API_BASE"),
            "secmail internal API base URL; the token is only sent to URLs under it",
        ),
        Flag::new("delay", "2s", "simulated analysis time"),
        Flag::boolean(
            "reply-redis",
            "push verdicts to the Redis results list instead of HTTP",
        ),
    ];
    let program = args.first().map_or("mock-analyzer", String::as_str);
    let v = flags::parse(program, args.get(1..).unwrap_or_default(), &flags);
    let or_env = |flag: &str, var: &str| match v.get(flag) {
        "" => env(var),
        s => s.to_string(),
    };
    let delay = dur::parse(v.get("delay")).unwrap_or_else(|e| {
        let e = format!("invalid value {:?} for flag -delay: {e}", v.get("delay"));
        flags::fail(program, &flags, &e)
    });
    secmail::logging::init();
    let base = v.get("api-base");
    let Ok(base_url) = Origin::parse_url(base.trim_end_matches('/')) else {
        tracing::error!(target: "secmail", value = base, "-api-base (or SECMAIL_API_BASE) must be the internal API's http(s) base URL");
        std::process::exit(2);
    };

    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        interrupted().await;
        let _ = stop.send(true);
        stop.closed().await;
    });
    let password = or_env("redis-password", "SECMAIL_REDIS_PASSWORD");
    let url = secmail::redisq::url(v.get("redis"), &password, 0);
    let mut waiting = stopped.clone();
    let forever = Duration::from_secs(365 * 86400);
    let connect = || Pool::connect(&url, 1);
    let Ok(pool) = secmail::startup::wait_ready("redis", forever, &mut waiting, connect).await
    else {
        return;
    };
    let queue = Arc::new(RedisQueue::new(pool, v.get("prefix")));
    let queues = [
        queue.jobs_key(Priority::High),
        queue.jobs_key(Priority::Normal),
    ];
    tracing::info!(target: "secmail", queues = ?queues, "mock analyzer started");
    let analyzer = Analyzer {
        http: Client::default(),
        base: base_url,
        token: or_env("token", "SECMAIL_INTERNAL_TOKEN"),
        delay,
        results: queue.clone(),
        via_redis: v.is_set("reply-redis"),
    };
    queue.consume_jobs(&analyzer, stopped).await;
}

async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

struct Analyzer {
    http: Client,
    /// The API's origin and path.
    base: (Origin, String),
    token: String,
    delay: Duration,
    results: Arc<RedisQueue>,
    via_redis: bool,
}

/// Why there is no content.
#[derive(Debug)]
enum Fetch {
    /// Worth another try (network, 5xx, 429), or the attachment no longer
    /// takes a verdict (409: decided, 410: expired): no verdict is sent. In
    /// the first case the stale-job sweep queues the job again.
    Nothing,
    Failed(String),
}

impl Analyzer {
    /// Origin and target of `url` if it is on the API's origin and below its
    /// path: only there the token is sent.
    fn under_base(&self, url: &str) -> Option<(Origin, String)> {
        let (origin, target) = Origin::parse_url(url).ok()?;
        let base = self.base.1.trim_end_matches('/');
        let path = target.split('?').next().unwrap_or("");
        let below = path.strip_prefix(base)?;
        let same = origin.tls == self.base.0.tls
            && origin.host.eq_ignore_ascii_case(&self.base.0.host)
            && origin.port == self.base.0.port;
        (same && (below.is_empty() || below.starts_with('/'))).then_some((origin, target))
    }

    async fn send(
        &self,
        (origin, target): (Origin, String),
        body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Vec<u8>), String> {
        let mut h = HeaderMap::new();
        let auth = HeaderValue::from_str(&format!("Bearer {}", self.token));
        h.insert(header::AUTHORIZATION, auth.map_err(|e| e.to_string())?);
        let method = match body {
            Some(_) => Method::POST,
            None => Method::GET,
        };
        if body.is_some() {
            let json = HeaderValue::from_static("application/json");
            h.insert(header::CONTENT_TYPE, json);
        }
        let body = Bytes::from(body.unwrap_or_default());
        let exchange = async {
            let send = || {
                let (method, h, body) = (method.clone(), h.clone(), body.clone());
                self.http.send(&origin, method, &target, h, body)
            };
            let resp = match send().await {
                Err(e) if e.stale => send().await,
                r => r,
            };
            let resp = resp.map_err(|e| e.to_string())?;
            let code = resp.status();
            let data = read_body(resp, FETCH_CAP + 1).await;
            Ok((code, data.map_err(|e| e.to_string())?))
        };
        let r = tokio::time::timeout(HTTP_TIMEOUT, exchange).await;
        r.unwrap_or_else(|_| Err("timed out".into()))
    }

    async fn fetch(&self, job: &Job) -> Result<Vec<u8>, Fetch> {
        let failed = |m: String| Err(Fetch::Failed(m));
        if job.content_url.is_empty() {
            return failed("job has no content_url (set internal_api.advertise_url)".into());
        }
        let Some(at) = self.under_base(&job.content_url) else {
            let u = &job.content_url;
            return failed(format!(
                "content_url {u:?} is outside -api-base; refusing to send the token"
            ));
        };
        let (code, data) = match self.send(at, None).await {
            Ok(r) => r,
            Err(e) if e == "response too long" => {
                return failed(format!("attachment exceeds {FETCH_CAP} bytes"))
            }
            Err(_) => return Err(Fetch::Nothing),
        };
        match code.as_u16() {
            200 => {}
            500.. | 429 | 409 | 410 => return Err(Fetch::Nothing),
            c => return failed(format!("content: HTTP {c}")),
        }
        if data.len() > FETCH_CAP {
            return failed(format!("attachment exceeds {FETCH_CAP} bytes"));
        }
        let sum: String = Sha256::digest(&data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if !job.sha256.is_empty() && !job.sha256.eq_ignore_ascii_case(&sum) {
            return failed("downloaded content does not match the job's sha256".into());
        }
        Ok(data)
    }

    /// None: no verdict is to be sent.
    async fn analyze(&self, job: &Job) -> Option<Verdict> {
        let (status, threat, detail) = match self.fetch(job).await {
            Err(Fetch::Nothing) => return None,
            Err(Fetch::Failed(e)) => (Status::Error, "", json!({ "error": e })),
            Ok(data) => {
                tokio::time::sleep(self.delay).await;
                if data.windows(EICAR.len()).any(|w| w == EICAR) {
                    let detail = json!({"engine": "mock", "rule": "eicar"});
                    (Status::Malicious, "EICAR-Test-File", detail)
                } else {
                    (Status::Clean, "", json!({"engine": "mock"}))
                }
            }
        };
        Some(Verdict {
            attachment_id: job.attachment_id.clone(),
            status,
            threat_name: threat.into(),
            detail: Some(detail),
        })
    }
}

#[async_trait::async_trait]
impl JobHandler for Analyzer {
    async fn handle(&self, job: &Job) -> Result<(), String> {
        let id = &job.attachment_id;
        let Some(v) = self.analyze(job).await else {
            tracing::warn!(target: "secmail", attachment = %id, "no verdict sent (transient fetch failure, left for the stale sweep; or a stale job for a decided/expired attachment)");
            return Ok(());
        };
        tracing::info!(target: "secmail", attachment = %id, file = %job.filename, status = v.status.as_str(), "analyzed");
        if self.via_redis || job.verdict_url.is_empty() {
            if let Err(e) = self.results.push_result(&v).await {
                tracing::error!(target: "secmail", err = %e, "push verdict");
            }
            return Ok(());
        }
        let Some(at) = self.under_base(&job.verdict_url) else {
            tracing::error!(target: "secmail", url = %job.verdict_url, "verdict_url outside -api-base; not sending the token");
            return Ok(());
        };
        let body = serde_json::to_vec(&v).map_err(|e| e.to_string())?;
        if let Err(e) = self.send(at, Some(body)).await {
            tracing::error!(target: "secmail", err = %e, "post verdict");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// None without a Redis (the queue is only used for replies).
    async fn analyzer(base: &str) -> Option<Analyzer> {
        let url = std::env::var("SECMAIL_TEST_REDIS").ok()?;
        let pool = Pool::connect(&url, 1).await.unwrap();
        Some(Analyzer {
            http: Client::default(),
            base: Origin::parse_url(base).unwrap(),
            token: "tok".into(),
            delay: Duration::ZERO,
            results: Arc::new(RedisQueue::new(pool, "secmail-test-mock")),
            via_redis: false,
        })
    }

    /// Go's TestStaleJobSendsNoVerdict, and the other outcomes.
    #[tokio::test]
    async fn verdict_by_what_the_api_answers() {
        use axum::extract::Path;
        let app = axum::Router::new().route(
            "/api/{code}",
            axum::routing::get(|Path(c): Path<u16>| async move {
                (StatusCode::from_u16(c).unwrap(), [b"x ", EICAR].concat())
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        let Some(a) = analyzer(&format!("{root}/api")).await else {
            return;
        };
        let job = |url: String, sha: &str| Job {
            version: 1,
            attachment_id: "a".into(),
            message_id: String::new(),
            filename: String::new(),
            content_type: String::new(),
            size: 0,
            sha256: sha.into(),
            storage: secmail::model::JobObject {
                kind: "fs".into(),
                bucket: String::new(),
                key: String::new(),
            },
            content_url: url,
            verdict_url: String::new(),
            attempt: 1,
            enqueued_at: Default::default(),
        };
        for (path, sha, want) in [
            ("/api/200", "", Some(Status::Malicious)),
            ("/api/200", "00", Some(Status::Error)),
            ("/api/404", "", Some(Status::Error)),
            ("/api/409", "", None),
            ("/api/410", "", None),
            ("/api/429", "", None),
            ("/api/500", "", None),
            ("/apix/200", "", Some(Status::Error)),
            ("/", "", Some(Status::Error)),
        ] {
            let v = a.analyze(&job(format!("{root}{path}"), sha)).await;
            assert_eq!(v.map(|v| v.status), want, "{path}");
        }
        let v = a.analyze(&job(String::new(), "")).await.unwrap();
        assert_eq!(v.status, Status::Error);
        // The token goes nowhere else.
        for url in ["http://127.0.0.1:1/api/x", "https://127.0.0.1/api/x"] {
            assert!(a.under_base(url).is_none(), "{url}");
        }
        assert!(a
            .under_base(&root.replace("http://", "http://u@"))
            .is_none());
    }
}
