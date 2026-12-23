//! Where the S3 credentials come from: the configuration or, without an
//! access key there, the platform, in the order of minio-go's IAM provider: a
//! web identity (EKS service account), the container credentials (ECS, EKS pod
//! identity) or the instance's role (EC2, IMDSv2 with IMDSv1 as fallback).

use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use hyper::{HeaderMap, Method, StatusCode};
use serde::Deserialize;
use tokio::sync::Mutex;

use super::sigv4::{uri_encode, Credentials};
use crate::httpclient::{read_body, Client, Origin};

/// Temporary credentials are renewed this long before they expire.
const RENEW_BEFORE: chrono::Duration = chrono::Duration::minutes(5);
/// Longest wait for one answer of a credentials service.
const TIMEOUT: Duration = Duration::from_secs(10);
/// An instance without IMDSv2 may not answer the token request at all.
const IMDS_TOKEN_TIMEOUT: Duration = Duration::from_secs(1);

pub enum Source {
    Static(Credentials),
    Platform(Box<Platform>),
}

impl Source {
    pub async fn get(&self, http: &Client) -> Result<Credentials, String> {
        match self {
            Source::Static(c) => Ok(c.clone()),
            Source::Platform(p) => p.get(http).await,
        }
    }
}

type Var = dyn Fn(&str) -> Option<String> + Send + Sync;

/// The settings are read from the environment at every renewal.
pub struct Platform {
    var: Box<Var>,
    imds: String,
    ecs: String,
    sts: Option<String>,
    current: Mutex<Option<Temporary>>,
}

#[derive(Clone)]
struct Temporary {
    creds: Credentials,
    expires: DateTime<Utc>,
}

/// The answer of the container and instance services.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RoleCredentials {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    token: String,
    expiration: DateTime<Utc>,
}

impl Default for Platform {
    fn default() -> Self {
        Platform {
            var: Box::new(|k| std::env::var(k).ok().filter(|v| !v.is_empty())),
            imds: "http://169.254.169.254".into(),
            ecs: "http://169.254.170.2".into(),
            sts: None,
            current: Mutex::new(None),
        }
    }
}

impl Platform {
    async fn get(&self, http: &Client) -> Result<Credentials, String> {
        let mut cur = self.current.lock().await;
        let now = Utc::now();
        if let Some(t) = cur.as_ref().filter(|t| t.expires - RENEW_BEFORE > now) {
            return Ok(t.creds.clone());
        }
        match self.fetch(http).await {
            Ok(t) => Ok(cur.insert(t).creds.clone()),
            Err(e) => match cur.as_ref().filter(|t| t.expires > now) {
                Some(t) => {
                    tracing::warn!(err = %e, "s3: credentials not renewed, using the current ones");
                    Ok(t.creds.clone())
                }
                None => Err(format!("s3: no credentials: {e}")),
            },
        }
    }

    async fn fetch(&self, http: &Client) -> Result<Temporary, String> {
        let var = |k: &str| (self.var)(k);
        let read = |f: &str| std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"));
        if let Some(file) = var("AWS_WEB_IDENTITY_TOKEN_FILE") {
            return self.web_identity(http, &read(&file)?).await;
        }
        let token = var("AWS_CONTAINER_AUTHORIZATION_TOKEN");
        if let Some(rel) = var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
            return role(http, &format!("{}{rel}", self.ecs), "authorization", token).await;
        }
        if let Some(url) = var("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
            if let Some(f) = var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
                return role(http, &url, "authorization", Some(read(&f)?)).await;
            }
            let (o, _) = Origin::parse_url(&url)?;
            let local = o.host == "localhost"
                || o.host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if !local {
                return Err(format!("not a loopback address: {url}"));
            }
            return role(http, &url, "authorization", token).await;
        }
        self.instance(http).await
    }

    async fn web_identity(&self, http: &Client, token: &str) -> Result<Temporary, String> {
        let var = |k: &str| (self.var)(k);
        let url = self.sts.clone().unwrap_or_else(|| match var("AWS_REGION") {
            Some(r) if r.starts_with("cn-") => format!("https://sts.{r}.amazonaws.com.cn"),
            Some(r) => format!("https://sts.{r}.amazonaws.com"),
            None => "https://sts.amazonaws.com".into(),
        });
        let mut form = "Action=AssumeRoleWithWebIdentity&Version=2011-06-15".to_string();
        if let Some(arn) = var("AWS_ROLE_ARN") {
            let name = var("AWS_ROLE_SESSION_NAME")
                .unwrap_or_else(|| Utc::now().timestamp_micros().to_string());
            form.push_str(&format!(
                "&RoleArn={}&RoleSessionName={}",
                uri_encode(&arn, true),
                uri_encode(&name, true)
            ));
        }
        form.push_str(&format!("&WebIdentityToken={}", uri_encode(token, true)));
        let mut h = HeaderMap::new();
        h.insert(
            "content-type",
            "application/x-www-form-urlencoded".parse().expect("value"),
        );
        let (status, body) = call(http, Method::POST, &url, h, form.into(), TIMEOUT).await?;
        if status != StatusCode::OK {
            let of = |t| super::s3::xml_text(&body, t).unwrap_or_default();
            return Err(format!("sts: {status} {}: {}", of("Code"), of("Message")));
        }
        let of = |t: &str| {
            super::s3::xml_text(&body, t).ok_or_else(|| format!("sts: no {t} in the answer"))
        };
        Ok(Temporary {
            creds: Credentials {
                access_key: of("AccessKeyId")?,
                secret_key: of("SecretAccessKey")?,
                token: of("SessionToken")?,
            },
            expires: of("Expiration")?
                .parse()
                .map_err(|e| format!("sts: Expiration: {e}"))?,
        })
    }

    async fn instance(&self, http: &Client) -> Result<Temporary, String> {
        let mut h = HeaderMap::new();
        h.insert(
            "x-aws-ec2-metadata-token-ttl-seconds",
            "21600".parse().expect("value"),
        );
        let url = format!("{}/latest/api/token", self.imds);
        let t = IMDS_TOKEN_TIMEOUT;
        let token = match call(http, Method::PUT, &url, h, Bytes::new(), t).await {
            Ok((StatusCode::OK, t)) => Some(t),
            Ok((status, _)) => return Err(format!("instance metadata: {status}")),
            Err(e) if e == TIMED_OUT => None, // IMDSv1
            Err(e) => return Err(format!("instance metadata: {e}")),
        };
        const TOKEN: &str = "x-aws-ec2-metadata-token";
        let base = format!("{}/latest/meta-data/iam/security-credentials/", self.imds);
        let roles = get(http, &base, TOKEN, token.clone())
            .await
            .map_err(|e| format!("instance metadata: {e}"))?;
        let name = roles.lines().next().unwrap_or("").trim();
        if name.is_empty() {
            return Err("instance metadata: no role is attached to the instance".into());
        }
        role(http, &format!("{base}{name}"), TOKEN, token).await
    }
}

const TIMED_OUT: &str = "timed out";

async fn call(
    http: &Client,
    method: Method,
    url: &str,
    headers: HeaderMap,
    body: Bytes,
    limit: Duration,
) -> Result<(StatusCode, String), String> {
    let (origin, target) = Origin::parse_url(url)?;
    let r = async {
        let resp = http
            .send(&origin, method, &target, headers, body)
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        let body = read_body(resp, 1 << 20).await.map_err(|e| e.to_string())?;
        Ok((status, String::from_utf8_lossy(&body).into_owned()))
    };
    tokio::time::timeout(limit, r)
        .await
        .unwrap_or_else(|_| Err(TIMED_OUT.into()))
}

/// GET with `token` in the header `name`; the body of a 200.
async fn get(
    http: &Client,
    url: &str,
    name: &'static str,
    token: Option<String>,
) -> Result<String, String> {
    let mut h = HeaderMap::new();
    if let Some(t) = token {
        let t = t.trim().parse().map_err(|_| "unusable token".to_string())?;
        h.insert(name, t);
    }
    match call(http, Method::GET, url, h, Bytes::new(), TIMEOUT).await? {
        (StatusCode::OK, body) => Ok(body),
        (status, _) => Err(format!("{url}: {status}")),
    }
}

async fn role(
    http: &Client,
    url: &str,
    name: &'static str,
    token: Option<String>,
) -> Result<Temporary, String> {
    let body = get(http, url, name, token).await?;
    // (An answer without credentials names the reason; it holds no secret.)
    let c: RoleCredentials = serde_json::from_str(&body).map_err(|e| {
        let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
        match v["Message"].as_str() {
            Some(m) => format!("{url}: {m}"),
            None => format!("{url}: {e}"),
        }
    })?;
    Ok(Temporary {
        creds: Credentials {
            access_key: c.access_key_id,
            secret_key: c.secret_access_key,
            token: c.token,
        },
        expires: c.expiration,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Request;
    use axum::response::IntoResponse;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Serves all four services and counts the requests.
    async fn server() -> (String, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let n = calls.clone();
        let app = axum::Router::new().fallback(move |req: Request| {
            let n = n.clone();
            async move {
                n.fetch_add(1, Ordering::SeqCst);
                let (req, body) = req.into_parts();
                let b = axum::body::to_bytes(body, 10_000).await.unwrap();
                let b = String::from_utf8_lossy(&b).into_owned();
                let h = |k: &str| {
                    let v = req.headers.get(k).and_then(|v| v.to_str().ok());
                    v.unwrap_or("").to_string()
                };
                let role = |key: &str, hours: i64| {
                    serde_json::json!({"Code": "Success", "AccessKeyId": key, "SecretAccessKey": "s",
                        "Token": "t", "Expiration": Utc::now() + chrono::Duration::hours(hours)})
                    .to_string()
                    .into_response()
                };
                let denied = StatusCode::UNAUTHORIZED.into_response();
                match (req.method.as_str(), req.uri.path()) {
                    ("PUT", "/latest/api/token") => "imds-token".into_response(),
                    ("GET", p) if p.starts_with("/latest/") && h("x-aws-ec2-metadata-token") != "imds-token" => denied,
                    ("GET", "/latest/meta-data/iam/security-credentials/") => "my-role\n".into_response(),
                    ("GET", "/latest/meta-data/iam/security-credentials/my-role") => role("EC2", 1),
                    ("GET", "/ecs") if h("authorization") == "ecs-token" => role("ECS", 1),
                    ("GET", "/pod") if h("authorization") == "pod-token" => role("POD", 1),
                    ("GET", "/soon") => role("SOON", 0),
                    ("POST", "/") => {
                        if !b.contains("&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fx&RoleSessionName=sess&WebIdentityToken=jwt") {
                            return (StatusCode::BAD_REQUEST,
                                "<ErrorResponse><Error><Code>InvalidIdentityToken</Code><Message>no &amp; no</Message></Error></ErrorResponse>").into_response();
                        }
                        "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
                         <AccessKeyId>STS</AccessKeyId><SecretAccessKey>s/+=</SecretAccessKey>\
                         <SessionToken>tok</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>\
                         </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>".into_response()
                    }
                    _ => denied,
                }
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await });
        (url, calls)
    }

    fn platform(url: &str, vars: &[(&str, &str)]) -> Platform {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Platform {
            var: Box::new(move |k| vars.get(k).cloned()),
            imds: url.into(),
            ecs: url.into(),
            sts: Some(url.into()),
            current: Mutex::new(None),
        }
    }

    #[tokio::test]
    async fn every_source() {
        let (url, calls) = server().await;
        let http = Client::default();
        let dir = std::env::temp_dir().join(format!("secmail-creds-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, v: &str| {
            let p = dir.join(name);
            std::fs::write(&p, v).unwrap();
            p.to_str().unwrap().to_string()
        };
        let (jwt, pod) = (file("jwt", "jwt"), file("pod", "pod-token\n"));
        let pod_url = format!("{url}/pod");
        let ecs_url = format!("{url}/ecs");
        for (vars, want) in [
            (vec![], "EC2"),
            (
                vec![
                    ("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/ecs"),
                    ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "ecs-token"),
                ],
                "ECS",
            ),
            (
                vec![
                    ("AWS_CONTAINER_CREDENTIALS_FULL_URI", ecs_url.as_str()),
                    ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "ecs-token"),
                ],
                "ECS",
            ),
            (
                vec![
                    ("AWS_CONTAINER_CREDENTIALS_FULL_URI", pod_url.as_str()),
                    ("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", pod.as_str()),
                ],
                "POD",
            ),
            (
                vec![
                    ("AWS_WEB_IDENTITY_TOKEN_FILE", jwt.as_str()),
                    ("AWS_ROLE_ARN", "arn:aws:iam::1:role/x"),
                    ("AWS_ROLE_SESSION_NAME", "sess"),
                ],
                "STS",
            ),
        ] {
            let p = platform(&url, &vars);
            assert_eq!(p.get(&http).await.unwrap().access_key, want);
            // Kept until shortly before they expire.
            let n = calls.load(Ordering::SeqCst);
            p.get(&http).await.unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), n);
        }
        // Expired ones are fetched again.
        let p = platform(&url, &[("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/soon")]);
        p.get(&http).await.unwrap();
        let n = calls.load(Ordering::SeqCst);
        p.get(&http).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), n + 1);

        // Trouble with the renewal: they serve until they expire.
        crate::logging::capture::start();
        let p = platform("http://127.0.0.1:9", &[]);
        let creds = Credentials {
            access_key: "OLD".into(),
            secret_key: "s".into(),
            token: String::new(),
        };
        let expires = Utc::now() + chrono::Duration::minutes(1);
        *p.current.lock().await = Some(Temporary { creds, expires });
        assert_eq!(p.get(&http).await.unwrap().access_key, "OLD");
        let logged = crate::logging::capture::matching("credentials not renewed");
        assert_eq!(logged[0]["level"], "WARN");
        p.current.lock().await.as_mut().unwrap().expires = Utc::now();
        assert!(p.get(&http).await.is_err());

        let p = platform(
            &url,
            &[("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://192.0.2.1/x")],
        );
        assert!(p.get(&http).await.unwrap_err().contains("loopback"));
        let p = platform(&url, &[("AWS_WEB_IDENTITY_TOKEN_FILE", jwt.as_str())]);
        let e = p.get(&http).await.unwrap_err();
        assert!(e.contains("InvalidIdentityToken: no & no"), "{e}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
