//! Internal API for the external analyzer and DLP administration. Port of the Go
//! `internal/internalapi`. Analyzer endpoints (analyzer token):
//!
//! ```text
//! GET  /internal/v1/attachments/{id}          metadata
//! GET  /internal/v1/attachments/{id}/content  decrypted bytes (X-SHA256);
//!                                             409 once no verdict is wanted
//!                                             any more, 410 when expired
//! POST /internal/v1/attachments/{id}/verdict  {"status":"CLEAN|MALICIOUS|ERROR","threat_name":"...","detail":{...}}
//! POST /internal/v1/verdicts                  same, with "attachment_id" in the body
//! ```
//!
//! and, guarded by the admin token (and there only when one is configured; the
//! `dlp` ones only with the outbound listener):
//!
//! ```text
//! POST /internal/v1/attachments/{id}/reanalyze  ERROR -> PENDING, re-queued
//! GET  /internal/v1/dlp/holds?status=HELD&limit=50&cursor=...
//! GET  /internal/v1/dlp/holds/{id}
//! POST /internal/v1/dlp/holds/{id}/release      {"by":"sec@example.com"}
//! POST /internal/v1/dlp/holds/{id}/reject       {"by":"...","reason":"..."}
//! GET  /internal/v1/dlp/events?action=&severity=&limit=100&cursor=...
//! GET  /internal/v1/dlp/audit?limit=100&cursor=...
//! GET  /internal/v1/dlp/policy                  the policy in effect
//! POST /internal/v1/dlp/rules/test
//! ```
//!
//! A full page of a list has the position of the next one in `X-Next-Cursor`.
//!
//! Analyzer contract for the content endpoint: 200 while the attachment is
//! PENDING (or a janitor timeout ERROR, which a late CLEAN/MALICIOUS still
//! replaces); 409 when it already has a final verdict (a stale duplicate job,
//! e.g. one the janitor queued again for a final attempt): the analyzer
//! should drop the job without scanning (a verdict posted for it would be
//! answered 409 as well); 410 once expired. A served fetch while PENDING
//! counts as a pick (stale detection and the janitor's crash-loop bound).
//!
//! Verdicts go through [`VerdictHandler::apply`] (the same validation and
//! notification path as the queue consumer). Hold decisions go through the
//! configured [`HoldReviewer`] so a release actually relays the mail; without
//! one, release is refused (503) rather than silently marking the hold
//! released.

use std::sync::Arc;

use axum::body::Bytes;
use axum::{
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::janitor::{Reanalyzer, VerdictHandler};
use crate::model::{HoldStatus, Status, Verdict};
use crate::portal::HoldReviewer;
use crate::queue::HandlerError;
use crate::storage::Storage;
use crate::store::{EventFilter, Page, Store, StoreError};

/// Request bodies larger than this are rejected (413).
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Core dependencies of the internal API. Kept to these three public fields
/// so existing `ApiState { store, token, admin_token }` literals compile; the
/// `with_*` setters return a fully configured [`Api`].
#[derive(Clone)]
pub struct ApiState {
    pub store: Arc<dyn Store>,
    pub token: String,       // analyzer token (verdicts/content)
    pub admin_token: String, // DLP admin token
}

impl ApiState {
    /// See [`Api::with_holds`].
    pub fn with_holds(self, holds: Arc<dyn HoldReviewer>) -> Api {
        Api::from(self).with_holds(holds)
    }

    /// See [`Api::with_verdicts`].
    pub fn with_verdicts(self, verdicts: Arc<VerdictHandler>) -> Api {
        Api::from(self).with_verdicts(verdicts)
    }

    /// See [`Api::with_storage`].
    pub fn with_storage(self, storage: Arc<dyn Storage>) -> Api {
        Api::from(self).with_storage(storage)
    }
}

/// The full internal API state handed to the router.
#[derive(Clone)]
pub struct Api {
    pub store: Arc<dyn Store>,
    pub token: String,
    pub admin_token: String,
    /// Decides holds (release relays the mail). `None` (no outbound
    /// listener): the `dlp` endpoints are not there.
    pub holds: Option<Arc<dyn HoldReviewer>>,
    /// Validates and applies analyzer verdicts.
    pub verdicts: Arc<VerdictHandler>,
    /// Object store the content endpoint reads (decrypting when encryption
    /// at rest is on). `None`: the content endpoint answers 503.
    pub storage: Option<Arc<dyn Storage>>,
    /// Re-queues ERROR attachments. `None`: that endpoint answers 404.
    pub reanalyzer: Option<Arc<Reanalyzer>>,
    /// Has the DLP policy in effect. `None` (no outbound listener): that
    /// endpoint answers 404.
    pub outbound: Option<Arc<crate::outbound::Service>>,
}

impl From<ApiState> for Api {
    fn from(s: ApiState) -> Api {
        // Fallback handler (no notifications; metrics on a private registry).
        // Production wiring passes the shared handler with `with_verdicts`.
        let verdicts = Arc::new(VerdictHandler::new(
            s.store.clone(),
            Arc::new(crate::metrics::Metrics::new()),
        ));
        Api {
            store: s.store,
            token: s.token,
            admin_token: s.admin_token,
            holds: None,
            verdicts,
            storage: None,
            reanalyzer: None,
            outbound: None,
        }
    }
}

impl Api {
    /// Sets the hold reviewer used for release/reject.
    pub fn with_holds(mut self, holds: Arc<dyn HoldReviewer>) -> Self {
        self.holds = Some(holds);
        self
    }

    /// Sets the verdict handler (shared with the queue consumer).
    pub fn with_verdicts(mut self, verdicts: Arc<VerdictHandler>) -> Self {
        self.verdicts = verdicts;
        self
    }

    /// Enables re-analysis of ERROR attachments.
    pub fn with_reanalyzer(mut self, r: Arc<Reanalyzer>) -> Self {
        self.reanalyzer = Some(r);
        self
    }

    /// Sets the service whose DLP policy is shown.
    pub fn with_outbound(mut self, s: Arc<crate::outbound::Service>) -> Self {
        self.outbound = Some(s);
        self
    }

    /// Sets the object store served by the content endpoint.
    pub fn with_storage(mut self, storage: Arc<dyn Storage>) -> Self {
        self.storage = Some(storage);
        self
    }
}

/// Builds the internal API router.
pub fn router(state: impl Into<Api>) -> Router {
    let state: Api = state.into();
    let mut app = Router::new()
        .route("/internal/v1/verdicts", post(post_verdict))
        .route("/internal/v1/attachments/{id}", get(attachment_meta))
        .route(
            "/internal/v1/attachments/{id}/content",
            get(attachment_content),
        )
        .route(
            "/internal/v1/attachments/{id}/verdict",
            post(attachment_verdict),
        );
    if !state.admin_token.is_empty() && state.reanalyzer.is_some() {
        app = app.route(
            "/internal/v1/attachments/{id}/reanalyze",
            post(reanalyze_attachment),
        );
    }
    if !state.admin_token.is_empty() && state.holds.is_some() {
        app = app
            .route("/internal/v1/dlp/policy", get(dlp_policy))
            .route("/internal/v1/dlp/holds", get(list_holds))
            .route("/internal/v1/dlp/holds/{id}", get(get_hold))
            .route("/internal/v1/dlp/holds/{id}/release", post(release_hold))
            .route("/internal/v1/dlp/holds/{id}/reject", post(reject_hold))
            .route("/internal/v1/dlp/events", get(list_events))
            .route("/internal/v1/dlp/audit", get(list_audit))
            .route("/internal/v1/dlp/rules/test", post(test_rule));
    }
    app.layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        // Bodies arrive in full within a deadline before the handlers run.
        .layer(axum::middleware::from_fn_with_state(
            MAX_BODY_BYTES,
            crate::http::buffer_body,
        ))
        .with_state(state)
}

fn bearer(headers: &HeaderMap, want: &str) -> bool {
    if want.is_empty() {
        return false;
    }
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match got {
        Some(tok) => constant_time_eq(tok.as_bytes(), want.as_bytes()),
        None => false,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// A field that is null is as good as absent, as in Go.
fn or_null<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// The JSON of a request, whatever its Content-Type says.
fn json_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, axum::response::Response> {
    let bad = |_| err(StatusCode::BAD_REQUEST, "invalid JSON").into_response();
    serde_json::from_slice(body).map_err(bad)
}

fn err(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(json!({ "error": msg })))
}

// ---- verdicts (analyzer token) ----

#[derive(Deserialize)]
struct VerdictBody {
    #[serde(default, deserialize_with = "or_null")]
    attachment_id: String,
    #[serde(default, deserialize_with = "or_null")]
    status: String,
    #[serde(default, deserialize_with = "or_null")]
    threat_name: String,
    #[serde(default, deserialize_with = "or_null")]
    detail: Option<serde_json::Value>,
}

async fn post_verdict(
    State(st): State<Api>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    if !bearer(&headers, &st.token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    match json_body(&body) {
        Ok(v) => apply_verdict(&st, v).await,
        Err(r) => r,
    }
}

/// `POST /internal/v1/attachments/{id}/verdict`: the id comes from the path (an
/// `attachment_id` in the body, as the analyzer sends it, must match it).
async fn attachment_verdict(
    State(st): State<Api>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> axum::response::Response {
    if !bearer(&headers, &st.token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let body: VerdictBody = match json_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if !body.attachment_id.is_empty() && body.attachment_id != id {
        return err(
            StatusCode::BAD_REQUEST,
            "attachment_id does not match the URL",
        )
        .into_response();
    }
    let att = match lookup(&st, &id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // Duplicate result for a finalized attachment: 409 (the analyzer treats
    // it as success). A CLEAN/MALICIOUS result for an attachment the janitor
    // gave up on (timeout ERROR) is still applied. The store transition is
    // the real guard against races.
    let late_ok = matches!(body.status.as_str(), "CLEAN" | "MALICIOUS")
        && crate::store::is_timeout_error(&att);
    if att.status != Status::Pending && !late_ok {
        return err(
            StatusCode::CONFLICT,
            "attachment already has a final status",
        )
        .into_response();
    }
    apply_verdict(
        &st,
        VerdictBody {
            attachment_id: id,
            ..body
        },
    )
    .await
}

async fn apply_verdict(st: &Api, body: VerdictBody) -> axum::response::Response {
    let status = match body.status.as_str() {
        "CLEAN" => Status::Clean,
        "MALICIOUS" => Status::Malicious,
        "ERROR" => Status::Error,
        _ => return err(StatusCode::BAD_REQUEST, "invalid status").into_response(),
    };
    let v = Verdict {
        attachment_id: body.attachment_id,
        status,
        threat_name: body.threat_name,
        detail: body.detail,
    };
    match st.verdicts.apply(&v).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "result": "applied" }))).into_response(),
        Err(HandlerError::Permanent(m)) if m == "unknown attachment" => {
            err(StatusCode::NOT_FOUND, "not found").into_response()
        }
        Err(HandlerError::Permanent(m)) => err(StatusCode::BAD_REQUEST, &m).into_response(),
        Err(HandlerError::Transient(e)) => {
            tracing::error!(attachment = %v.attachment_id, err = %e, "internalapi: apply verdict");
            err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// Loads an attachment by a UUID path id (anything else is 404).
async fn lookup(st: &Api, id: &str) -> Result<crate::model::Attachment, axum::response::Response> {
    if uuid::Uuid::parse_str(id).is_err() {
        return Err(err(StatusCode::NOT_FOUND, "not found").into_response());
    }
    match st.store.get_attachment(id).await {
        Ok(a) => Ok(a),
        Err(StoreError::NotFound) => Err(err(StatusCode::NOT_FOUND, "not found").into_response()),
        Err(e) => {
            tracing::error!(attachment = %id, err = %e, "internalapi: get");
            Err(err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response())
        }
    }
}

async fn attachment_meta(
    State(st): State<Api>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    if !bearer(&headers, &st.token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let a = match lookup(&st, &id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut v = json!({
        "id": a.id, "message_id": a.message_id, "filename": a.filename,
        "content_type": a.content_type, "size": a.size, "sha256": a.sha256,
        "status": a.status, "attempts": a.attempts, "created_at": a.created_at,
        "expires_at": a.expires_at,
    });
    if !a.threat_name.is_empty() {
        v["threat_name"] = json!(a.threat_name);
    }
    if let Some(d) = a.verdict_detail {
        v["detail"] = d;
    }
    if let Some(t) = a.analyzed_at {
        v["analyzed_at"] = json!(t);
    }
    (StatusCode::OK, Json(v)).into_response()
}

/// Streams the attachment's plaintext (decrypted when encryption at rest is
/// on), with the recorded SHA-256 in `X-SHA256` so the analyzer can verify it.
async fn attachment_content(
    State(st): State<Api>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    use axum::http::header;
    if !bearer(&headers, &st.token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let Some(storage) = st.storage.clone() else {
        return err(StatusCode::SERVICE_UNAVAILABLE, "content not configured").into_response();
    };
    let a = match lookup(&st, &id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if a.status == Status::Expired {
        return err(StatusCode::GONE, "expired").into_response();
    }
    // Already decided: a stale duplicate job is skipped without reading the
    // object. A timeout ERROR still accepts a late verdict, so it is served.
    if a.status != Status::Pending && !crate::store::is_timeout_error(&a) {
        return err(
            StatusCode::CONFLICT,
            "attachment already has a final status",
        )
        .into_response();
    }
    // The analyzer is working on it now: stale-analysis detection runs
    // from here, not from when the job was queued (best effort).
    if a.status == Status::Pending {
        if let Err(e) = st.store.mark_picked(&a.id, chrono::Utc::now()).await {
            tracing::warn!(attachment = %a.id, err = %e, "internalapi: record picked_at");
        }
    }
    let stream = match storage.get_stream(&a.storage_key).await {
        Ok(s) => s,
        Err(crate::storage::StorageError::NotFound) => {
            return err(StatusCode::NOT_FOUND, "object not found").into_response()
        }
        Err(e) => {
            tracing::error!(attachment = %a.id, err = %e, "internalapi: open object");
            return err(StatusCode::INTERNAL_SERVER_ERROR, "storage error").into_response();
        }
    };
    // A stream error (truncated / tampered ciphertext) aborts the response
    // before Content-Length is reached; the analyzer also checks X-SHA256.
    let mut resp = axum::body::Body::from_stream(stream).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = header::HeaderValue::from_str(&a.size.max(0).to_string()) {
        h.insert(header::CONTENT_LENGTH, v);
    }
    if let Ok(v) = header::HeaderValue::from_str(&a.sha256) {
        h.insert("x-sha256", v);
    }
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    h.insert(
        "x-content-type-options",
        header::HeaderValue::from_static("nosniff"),
    );
    resp
}

// ---- DLP admin (admin token) ----

/// The parameters of a list request (the first of each name counts).
struct ListQuery(Vec<(String, String)>);

impl ListQuery {
    fn get(&self, name: &str) -> &str {
        let found = self.0.iter().find(|(k, _)| k == name);
        found.map_or("", |(_, v)| v.as_str())
    }

    /// `limit`, 1 to 500; `def` for anything else.
    fn limit(&self, def: usize) -> usize {
        match self.get("limit").parse::<usize>() {
            Ok(n) if (1..=500).contains(&n) => n,
            _ => def,
        }
    }
}

/// A list position (time and id of the last row) and, for the events, the
/// active filter as an opaque token: a client pages a filtered list with
/// `cursor` alone. The Go build's tokens are the same.
fn encode_cursor(at: DateTime<Utc>, id: &str, f: &EventFilter) -> String {
    use base64::Engine;
    let nanos = at.timestamp_nanos_opt().unwrap_or(0);
    let raw = format!("{nanos}\0{id}\0{}\0{}", f.action, f.severity);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

/// An invalid token is the first page.
fn decode_cursor(s: &str) -> (Page, EventFilter) {
    use base64::Engine;
    let first = || (Page::default(), EventFilter::default());
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s);
    let Some(raw) = raw.ok().and_then(|b| String::from_utf8(b).ok()) else {
        return first();
    };
    let parts: Vec<&str> = raw.split('\0').collect();
    let (Some(Ok(nanos)), Some(id)) = (parts.first().map(|n| n.parse()), parts.get(1)) else {
        return first();
    };
    let page = Page {
        before: Some(DateTime::from_timestamp_nanos(nanos)),
        before_id: id.to_string(),
    };
    let mut filter = EventFilter::default();
    if let [_, _, action, severity, ..] = parts[..] {
        (filter.action, filter.severity) = (action.into(), severity.into());
    }
    (page, filter)
}

/// A page of a list; `next` is the position after a full one.
fn page_response(rows: Vec<serde_json::Value>, next: Option<String>) -> axum::response::Response {
    let mut resp = Json(rows).into_response();
    if let Some(v) = next.and_then(|c| HeaderValue::from_str(&c).ok()) {
        resp.headers_mut().insert("x-next-cursor", v);
    }
    resp
}

fn hold_json(h: &crate::model::Hold) -> serde_json::Value {
    let mut v = json!({
        "id": h.id, "mail_from": h.mail_from, "rcpt_to": h.rcpt_to,
        "subject": h.subject, "size": h.size, "status": h.status.as_str(),
        "findings": h.findings, "created_at": h.created_at, "expires_at": h.expires_at,
    });
    if let Some(t) = h.decided_at {
        v["decided_at"] = json!(t);
    }
    if !h.decided_by.is_empty() {
        v["decided_by"] = json!(h.decided_by);
    }
    if !h.reason.is_empty() {
        v["reason"] = json!(h.reason);
    }
    v
}

async fn list_holds(
    State(st): State<Api>,
    headers: HeaderMap,
    Query(q): Query<Vec<(String, String)>>,
) -> axum::response::Response {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let q = ListQuery(q);
    let status = parse_hold_status(q.get("status"));
    if status.is_none() && !q.get("status").is_empty() {
        return page_response(Vec::new(), None); // no hold has that status
    }
    let limit = q.limit(50);
    let (page, _) = decode_cursor(q.get("cursor"));
    match st.store.list_holds(status, limit, page).await {
        Ok(hs) => {
            let next = (hs.len() == limit).then(|| hs.last()).flatten();
            let next = next.map(|h| encode_cursor(h.created_at, &h.id, &EventFilter::default()));
            page_response(hs.iter().map(hold_json).collect(), next)
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

async fn get_hold(
    State(st): State<Api>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> axum::response::Response {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    match st.store.get_hold(&id).await {
        Ok(h) => Json(hold_json(&h)).into_response(),
        Err(StoreError::NotFound) => err(StatusCode::NOT_FOUND, "not found").into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

/// The DLP policy in effect. Changes are made in the config file and applied
/// with SIGHUP.
async fn dlp_policy(State(st): State<Api>, headers: HeaderMap) -> axum::response::Response {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let Some(out) = &st.outbound else {
        return err(StatusCode::NOT_FOUND, "not available").into_response();
    };
    let p = out.policy();
    // (The names of the actions are the Go build's.)
    Json(json!({
        "actions": {
            "High": p.high, "Medium": p.medium, "Low": p.low,
            "Uninspectable": p.uninspectable, "Encrypted": p.encrypted,
        },
        "exempt_senders": p.exempt_senders,
        "exempt_recipient_domains": p.exempt_recipient_domains,
        "dry_run": p.dry_run, "scan_internal": p.scan_internal,
    }))
    .into_response()
}

/// `POST /internal/v1/attachments/{id}/reanalyze`, with an optional body
/// `{"by":"sec@example.com"}`.
async fn reanalyze_attachment(
    State(st): State<Api>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> axum::response::Response {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let Some(r) = &st.reanalyzer else {
        return err(StatusCode::NOT_FOUND, "not available").into_response();
    };
    let body: DecideBody = serde_json::from_slice(&body).unwrap_or_default();
    let by = admin_actor(&body.by);
    let res = if uuid::Uuid::parse_str(&id).is_err() {
        Err(StoreError::NotFound)
    } else {
        // In its own task: a client that disconnects does not leave the
        // attachment PENDING but not queued.
        let (r, id) = (r.clone(), id.clone());
        let task = tokio::spawn(async move { r.reanalyze(&id).await });
        task.await
            .unwrap_or_else(|e| Err(StoreError::Other(e.to_string())))
    };
    let (result, resp) = match res {
        Ok(()) => ("ok", (StatusCode::OK, Json(json!({ "result": "queued" })))),
        Err(StoreError::NotFound) => ("notfound", err(StatusCode::NOT_FOUND, "not found")),
        Err(StoreError::Conflict) => (
            "conflict",
            err(
                StatusCode::CONFLICT,
                "only ERROR attachments can be re-analyzed",
            ),
        ),
        Err(e) => {
            tracing::error!(attachment = %id, err = %e, "internalapi: reanalyze");
            let e = err(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
            ("error", e)
        }
    };
    record_admin(&st, &by, "reanalyze", &id, "", result).await;
    resp.into_response()
}

fn parse_hold_status(s: &str) -> Option<HoldStatus> {
    match s.to_uppercase().as_str() {
        "HELD" => Some(HoldStatus::Held),
        "RELEASED" => Some(HoldStatus::Released),
        "REJECTED" => Some(HoldStatus::Rejected),
        "EXPIRED" => Some(HoldStatus::Expired),
        _ => None,
    }
}

#[derive(Deserialize, Default)]
struct DecideBody {
    #[serde(default, deserialize_with = "or_null")]
    by: String,
    #[serde(default, deserialize_with = "or_null")]
    reason: String,
}

/// Who an admin action is recorded for.
fn admin_actor(by: &str) -> String {
    match crate::portal::truncate(by.trim(), 254) {
        by if by.is_empty() => "admin-api".to_string(),
        by => by,
    }
}

async fn decide(
    st: &Api,
    id: &str,
    status: HoldStatus,
    action: &str,
    body: &DecideBody,
) -> (StatusCode, Json<serde_json::Value>) {
    // Validate and normalize everything before any state change, so nothing
    // after the decision can fail on the input.
    let by = admin_actor(&body.by);
    let reason = crate::portal::truncate_reason(body.reason.trim());
    let Some(holds) = &st.holds else {
        return err(StatusCode::NOT_FOUND, "not found");
    };
    let res = match status {
        HoldStatus::Released => holds.release(id, &by).await,
        _ => holds.reject(id, &by, &reason).await,
    };
    let result = match &res {
        Ok(()) => "ok",
        Err(StoreError::NotFound) => "notfound",
        Err(StoreError::Conflict) => "conflict",
        Err(_) => "error",
    };
    record_admin(st, &by, action, id, &reason, result).await;
    match res {
        Ok(()) => (StatusCode::OK, Json(json!({ "result": "ok" }))),
        Err(StoreError::NotFound) => err(StatusCode::NOT_FOUND, "not found"),
        Err(StoreError::Conflict) => err(StatusCode::CONFLICT, "hold already decided or expired"),
        Err(e) => {
            tracing::error!(hold = %id, err = %e, "internalapi: hold decision");
            err(StatusCode::BAD_GATEWAY, &e.to_string())
        }
    }
}

async fn record_admin(
    st: &Api,
    actor: &str,
    action: &str,
    target: &str,
    detail: &str,
    result: &str,
) {
    if let Err(e) = st
        .store
        .record_admin_action(crate::model::AdminAction {
            id: uuid::Uuid::new_v4().to_string(),
            at: Utc::now(),
            actor: actor.to_string(),
            action: action.to_string(),
            target: crate::portal::truncate(target, 128),
            detail: crate::portal::truncate_reason(detail),
            source: "api".to_string(),
            result: result.to_string(),
        })
        .await
    {
        tracing::warn!(action, err = %e, "internalapi: admin audit record failed");
    }
}

async fn release_hold(
    State(st): State<Api>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    // (The body is optional.)
    let body = serde_json::from_slice(&body).unwrap_or_default();
    decide(&st, &id, HoldStatus::Released, "release", &body)
        .await
        .into_response()
}

async fn reject_hold(
    State(st): State<Api>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    // (The body is optional.)
    let body = serde_json::from_slice(&body).unwrap_or_default();
    decide(&st, &id, HoldStatus::Rejected, "reject", &body)
        .await
        .into_response()
}

async fn list_events(
    State(st): State<Api>,
    headers: HeaderMap,
    Query(q): Query<Vec<(String, String)>>,
) -> axum::response::Response {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let q = ListQuery(q);
    let limit = q.limit(100);
    // The first page's filter comes from the query, later ones' from the
    // cursor, so that paging cannot drop it.
    let (page, mut filter) = decode_cursor(q.get("cursor"));
    if !page.set() {
        filter = EventFilter {
            action: q.get("action").trim().to_lowercase(),
            severity: q.get("severity").trim().to_lowercase(),
        };
    }
    match st.store.list_dlp_events(filter.clone(), limit, page).await {
        Ok(evs) => {
            let next = (evs.len() == limit).then(|| evs.last()).flatten();
            let next = next.map(|e| encode_cursor(e.at, &e.id, &filter));
            let row = |e: &crate::model::DlpEvent| {
                let mut v = json!({
                    "id": e.id, "mail_from": e.mail_from, "rcpt_to": e.rcpt_to, "subject": e.subject,
                    "action": e.action, "severity": e.severity, "findings": e.findings, "at": e.at,
                });
                if !e.hold_id.is_empty() {
                    v["hold_id"] = json!(e.hold_id);
                }
                v
            };
            page_response(evs.iter().map(row).collect(), next)
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

async fn list_audit(
    State(st): State<Api>,
    headers: HeaderMap,
    Query(q): Query<Vec<(String, String)>>,
) -> axum::response::Response {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let q = ListQuery(q);
    let limit = q.limit(100);
    let (page, _) = decode_cursor(q.get("cursor"));
    match st.store.list_admin_actions(limit, page).await {
        Ok(acts) => {
            let next = (acts.len() == limit).then(|| acts.last()).flatten();
            let next = next.map(|a| encode_cursor(a.at, &a.id, &EventFilter::default()));
            let row = |a: &crate::model::AdminAction| {
                json!({
                    "id": a.id, "at": a.at, "actor": a.actor, "action": a.action,
                    "target": a.target, "detail": a.detail, "source": a.source, "result": a.result,
                })
            };
            page_response(acts.iter().map(row).collect(), next)
        }
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response(),
    }
}

#[derive(Deserialize)]
struct TestRuleBody {
    #[serde(default, deserialize_with = "or_null")]
    pattern: String,
    #[serde(default, deserialize_with = "or_null")]
    text: String,
}

async fn test_rule(State(st): State<Api>, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    if !bearer(&headers, &st.admin_token) {
        return err(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let body: TestRuleBody = match json_body(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if body.pattern.is_empty() {
        return err(StatusCode::BAD_REQUEST, "pattern is required").into_response();
    }
    match crate::dlp::test_rule(&body.pattern, &body.text, 50) {
        Ok(matches) => (
            StatusCode::OK,
            Json(json!({ "count": matches.len(), "matches": matches })),
        )
            .into_response(),
        Err(e) => err(StatusCode::BAD_REQUEST, &format!("invalid pattern: {e}")).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Hold;
    use crate::store::Memory;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const ANALYZER: &str = "analyzer-token-0123456789";
    const ADMIN: &str = "admin-token-0123456789";

    async fn serve_api(api: Api) -> String {
        let app = router(api);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        addr
    }

    fn base(store: &Arc<Memory>) -> ApiState {
        ApiState {
            store: store.clone(),
            token: ANALYZER.into(),
            admin_token: ADMIN.into(),
        }
    }

    /// API without a hold reviewer.
    async fn serve() -> (String, Arc<Memory>) {
        let store: Arc<Memory> = Arc::new(Memory::new());
        let addr = serve_api(base(&store).into()).await;
        (addr, store)
    }

    /// Records reviewer calls and decides in the store.
    struct Recorder {
        inner: crate::portal::StoreHoldReviewer,
        calls: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl HoldReviewer for Recorder {
        async fn release(&self, id: &str, by: &str) -> Result<(), StoreError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("release {id} {by}"));
            self.inner.release(id, by).await
        }
        async fn reject(&self, id: &str, by: &str, reason: &str) -> Result<(), StoreError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("reject {id} {by} {}", reason.len()));
            self.inner.reject(id, by, reason).await
        }
    }

    async fn serve_with_reviewer() -> (String, Arc<Memory>, Arc<Recorder>) {
        let store: Arc<Memory> = Arc::new(Memory::new());
        let rec = Arc::new(Recorder {
            inner: crate::portal::StoreHoldReviewer::new(store.clone()),
            calls: Mutex::new(Vec::new()),
        });
        let addr = serve_api(base(&store).with_holds(rec.clone())).await;
        (addr, store, rec)
    }

    async fn request(
        addr: &str,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &str,
    ) -> (u16, String) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
        if let Some(t) = token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ));
        // The server may answer (413) before reading a large body.
        let _ = s.write_all(req.as_bytes()).await;
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let text = String::from_utf8_lossy(&buf);
        let code: u16 = text
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (code, body)
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_body_times_out() {
        let (addr, _) = serve().await;
        let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
        s.write_all(
            format!(
                "POST /internal/v1/verdicts HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ANALYZER}\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{{"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let t0 = tokio::time::Instant::now();
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(60), s.read_to_end(&mut buf))
            .await
            .expect("connection still open")
            .unwrap();
        let out = String::from_utf8_lossy(&buf);
        assert!(out.starts_with("HTTP/1.1 408"), "{out}");
        assert!(t0.elapsed() <= crate::http::BODY_READ_TIMEOUT + std::time::Duration::from_secs(1));
    }

    fn pending(id: &str) -> crate::model::Attachment {
        crate::model::Attachment {
            id: id.into(),
            message_id: "m1".into(),
            filename: "f".into(),
            content_type: "x".into(),
            size: 1,
            sha256: "s".into(),
            storage_key: "k".into(),
            token_hash: format!("t{id}"),
            status: Status::Pending,
            threat_name: String::new(),
            verdict_detail: None,
            attempts: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            queued_at: Utc::now(),
            picked_at: None,
            picked_count: 0,
            analyzed_at: None,
            expires_at: Utc::now() + chrono::Duration::hours(1),
            download_count: 0,
            last_downloaded_at: None,
        }
    }

    async fn seed_pending(store: &Memory, ids: &[&str]) {
        let m = crate::model::Message {
            id: "m1".into(),
            ..Default::default()
        };
        let atts: Vec<_> = ids.iter().map(|i| pending(i)).collect();
        store.create_message(&m, &atts).await.unwrap();
    }

    fn hold(id: &str) -> Hold {
        let now = Utc::now();
        Hold {
            id: id.into(),
            token_hash: format!("t{id}"),
            mail_from: "a@x".into(),
            rcpt_to: vec!["b@y".into()],
            subject: "s".into(),
            storage_key: "k".into(),
            size: 1,
            findings: None,
            status: HoldStatus::Held,
            created_at: now,
            expires_at: now + chrono::Duration::hours(1),
            decided_at: None,
            decided_by: String::new(),
            reason: String::new(),
        }
    }

    #[tokio::test]
    async fn verdict_requires_analyzer_token() {
        let (addr, store) = serve().await;
        let id = uuid::Uuid::new_v4().to_string();
        seed_pending(&store, &[&id]).await;

        let body = format!(r#"{{"attachment_id":"{id}","status":"CLEAN"}}"#);
        // wrong token -> 401
        let (code, _) = request(&addr, "POST", "/internal/v1/verdicts", Some(ADMIN), &body).await;
        assert_eq!(code, 401);
        // right token -> 200
        let (code, _) = request(
            &addr,
            "POST",
            "/internal/v1/verdicts",
            Some(ANALYZER),
            &body,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(
            store.get_attachment(&id).await.unwrap().status,
            Status::Clean
        );
    }

    #[tokio::test]
    async fn verdict_goes_through_handler_validation() {
        let (addr, store) = serve().await;
        let (a, b) = (
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
        );
        seed_pending(&store, &[&a, &b]).await;
        let post = |body: String| {
            let addr = addr.clone();
            async move {
                request(
                    &addr,
                    "POST",
                    "/internal/v1/verdicts",
                    Some(ANALYZER),
                    &body,
                )
                .await
            }
        };
        // Non-UUID id -> 400 (handler validation), unknown -> 404.
        let (code, _) = post(r#"{"attachment_id":"a1","status":"CLEAN"}"#.into()).await;
        assert_eq!(code, 400);
        let (code, _) = post(format!(
            r#"{{"attachment_id":"{}","status":"CLEAN"}}"#,
            uuid::Uuid::new_v4()
        ))
        .await;
        assert_eq!(code, 404);
        // PENDING is not a verdict.
        let (code, _) = post(format!(r#"{{"attachment_id":"{a}","status":"PENDING"}}"#)).await;
        assert_eq!(code, 400);
        // Detail over 64 KiB -> 400, nothing recorded.
        let big = "x".repeat(70 * 1024);
        let (code, _) = post(format!(
            r#"{{"attachment_id":"{a}","status":"MALICIOUS","detail":{{"d":"{big}"}}}}"#
        ))
        .await;
        assert_eq!(code, 400);
        assert_eq!(
            store.get_attachment(&a).await.unwrap().status,
            Status::Pending
        );
        // Threat name is sanitized (control characters stripped).
        let (code, _) = post(format!(
            r#"{{"attachment_id":"{a}","status":"MALICIOUS","threat_name":"Eicar\u0007\n"}}"#
        ))
        .await;
        assert_eq!(code, 200);
        let att = store.get_attachment(&a).await.unwrap();
        assert_eq!(att.status, Status::Malicious);
        assert_eq!(att.threat_name, "Eicar");
        // Duplicate verdict is idempotent.
        let (code, _) = post(format!(r#"{{"attachment_id":"{a}","status":"CLEAN"}}"#)).await;
        assert_eq!(code, 200);
        assert_eq!(
            store.get_attachment(&a).await.unwrap().status,
            Status::Malicious
        );
    }

    /// A result arriving after the janitor gave up (timeout ERROR) is
    /// applied; any other final status still answers 409.
    #[tokio::test]
    async fn late_verdict_replaces_timeout_error() {
        let (addr, store) = serve().await;
        let (t, e) = (
            uuid::Uuid::new_v4().to_string(),
            uuid::Uuid::new_v4().to_string(),
        );
        seed_pending(&store, &[&t, &e]).await;
        let timeout = json!({"reason": "analysis timeout", "timed_out": true, "attempts": 3});
        store
            .set_verdict(&t, Status::Error, "", Some(timeout), Utc::now())
            .await
            .unwrap();
        store
            .set_verdict(
                &e,
                Status::Error,
                "",
                Some(json!({"engine": "x"})),
                Utc::now(),
            )
            .await
            .unwrap();
        let post = |id: &str, status: &str| {
            let (addr, path) = (
                addr.clone(),
                format!("/internal/v1/attachments/{id}/verdict"),
            );
            let body = format!(r#"{{"status":"{status}"}}"#);
            async move { request(&addr, "POST", &path, Some(ANALYZER), &body).await.0 }
        };
        // A late ERROR does not replace the timeout marker.
        assert_eq!(post(&t, "ERROR").await, 409);
        assert_eq!(post(&t, "CLEAN").await, 200);
        let a = store.get_attachment(&t).await.unwrap();
        assert_eq!(a.status, Status::Clean);
        assert!(!crate::store::is_timeout_error(&a));
        // Now final: a further result conflicts and changes nothing.
        assert_eq!(post(&t, "MALICIOUS").await, 409);
        assert_eq!(
            store.get_attachment(&t).await.unwrap().status,
            Status::Clean
        );
        // An analyzer ERROR is final.
        assert_eq!(post(&e, "CLEAN").await, 409);
        assert_eq!(
            store.get_attachment(&e).await.unwrap().status,
            Status::Error
        );
    }

    #[tokio::test]
    async fn oversized_body_rejected() {
        let (addr, _store) = serve().await;
        let big = format!(
            r#"{{"pattern":"x","text":"{}"}}"#,
            "y".repeat(MAX_BODY_BYTES)
        );
        let (code, _) = request(
            &addr,
            "POST",
            "/internal/v1/dlp/rules/test",
            Some(ADMIN),
            &big,
        )
        .await;
        assert_eq!(code, 413);
    }

    /// Like [`request`], with the X-Next-Cursor header instead of the code.
    async fn list(addr: &str, path: &str) -> (Vec<serde_json::Value>, Option<String>) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {ADMIN}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).await.unwrap();
        let (head, body) = buf.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let next = head.lines().find_map(|l| l.strip_prefix("x-next-cursor: "));
        (
            serde_json::from_str(body).unwrap(),
            next.map(str::to_string),
        )
    }

    /// Follows the cursors of a list; the ids in order and the page sizes.
    async fn all_pages(addr: &str, path: &str) -> (Vec<String>, Vec<usize>) {
        let (mut ids, mut sizes) = (Vec::new(), Vec::new());
        let (mut rows, mut next) = list(addr, path).await;
        let bare = path.split('?').next().unwrap();
        loop {
            sizes.push(rows.len());
            ids.extend(rows.iter().map(|r| r["id"].as_str().unwrap().to_string()));
            let Some(c) = next else {
                return (ids, sizes);
            };
            (rows, next) = list(addr, &format!("{bare}?limit=50&cursor={c}")).await;
        }
    }

    #[tokio::test]
    async fn lists_are_paged() {
        let (addr, store, _) = serve_with_reviewer().await;
        let t0 = Utc::now();
        let mut want = Vec::new();
        for i in 0..120 {
            // Several with the same time: the id decides.
            let at = t0 - chrono::Duration::seconds(i / 7);
            let mut h = hold(&uuid::Uuid::new_v4().to_string());
            h.created_at = at;
            store.create_hold(&h).await.unwrap();
            want.push((at, h.id.clone()));
            let ev = crate::model::DlpEvent {
                id: h.id.clone(),
                mail_from: String::new(),
                rcpt_to: vec!["b@y".into()],
                subject: "s".into(),
                action: if i % 2 == 0 { "hold" } else { "notify" }.into(),
                severity: "high".into(),
                findings: Some(json!({"findings": []})),
                hold_id: String::new(),
                at,
            };
            store.record_dlp_event(&ev).await.unwrap();
        }
        want.sort_by(|a, b| b.cmp(a));
        let want: Vec<String> = want.into_iter().map(|(_, id)| id).collect();
        let (ids, sizes) = all_pages(&addr, "/internal/v1/dlp/holds").await;
        assert_eq!(sizes, [50, 50, 20]);
        assert_eq!(ids, want);
        // The filter of the first page is in the cursor.
        let (ids, sizes) = all_pages(&addr, "/internal/v1/dlp/events?action=HOLD&limit=50").await;
        assert_eq!((ids.len(), sizes), (60, vec![50, 10]));
        assert_eq!(list(&addr, "/internal/v1/dlp/events").await.0.len(), 100);
        // Limits out of range, and cursors that are none.
        for (q, n) in [
            ("limit=500", 120),
            ("limit=501", 50),
            ("limit=0", 50),
            ("limit=-1", 50),
            ("limit=x", 50),
            ("limit=3&limit=4", 3),
            ("cursor=%25%25", 50),
            ("cursor=AAAA", 50),
            ("status=held&limit=7", 7),
            ("status=RELEASED", 0),
            ("status=nonsense", 0),
        ] {
            let (rows, next) = list(&addr, &format!("/internal/v1/dlp/holds?{q}")).await;
            assert_eq!(rows.len(), n, "{q}");
            assert_eq!(next.is_some(), n == 50 || n == 3 || n == 7, "{q}");
        }
        for path in ["holds", "events", "audit", "policy"] {
            let path = format!("/internal/v1/dlp/{path}");
            for token in [None, Some(ANALYZER)] {
                assert_eq!(request(&addr, "GET", &path, token, "").await.0, 401);
            }
        }
        // One hold.
        let path = format!("/internal/v1/dlp/holds/{}", want[0]);
        let (code, body) = request(&addr, "GET", &path, Some(ADMIN), "").await;
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["id"], want[0].as_str());
        assert!(v.get("findings").is_some() && v.get("decided_by").is_none());
        assert_eq!(request(&addr, "GET", &path, None, "").await.0, 401);
        let path = format!("/internal/v1/dlp/holds/{}", uuid::Uuid::new_v4());
        assert_eq!(request(&addr, "GET", &path, Some(ADMIN), "").await.0, 404);
    }

    /// Tokens are those of the Go build (encodeCursor in dlp.go).
    #[test]
    fn cursor_format() {
        let at = DateTime::from_timestamp_nanos(1_700_000_000_123_456_789);
        let f = EventFilter {
            action: "hold".into(),
            severity: "high".into(),
        };
        let c = encode_cursor(at, "id1", &f);
        assert_eq!(c, "MTcwMDAwMDAwMDEyMzQ1Njc4OQBpZDEAaG9sZABoaWdo");
        let (p, g) = decode_cursor(&c);
        assert_eq!((p.before, p.before_id.as_str()), (Some(at), "id1"));
        assert_eq!((g.action, g.severity), (f.action, f.severity));
        assert!(!decode_cursor("").0.set());
    }

    #[tokio::test]
    async fn policy_shows_what_is_in_effect() {
        let (addr, store) = serve().await;
        let path = "/internal/v1/dlp/policy";
        assert_eq!(request(&addr, "GET", path, Some(ADMIN), "").await.0, 404);
        let dir = std::env::temp_dir().join(format!("secmail-pol-{}", uuid::Uuid::new_v4()));
        let storage = Arc::new(
            crate::storage::Fs::new(dir.to_str().unwrap())
                .await
                .unwrap(),
        );
        let mut cfg = crate::config::Dlp::default();
        let svc = Arc::new(crate::outbound::Service::new(
            Arc::new(crate::dlp::Scanner::new(cfg.scanner_options()).unwrap()),
            store.clone(),
            storage,
            crate::outbound::Policy::from_config(&cfg),
            std::time::Duration::from_secs(3600),
        ));
        let holds = Arc::new(crate::portal::StoreHoldReviewer::new(store.clone()));
        let addr = serve_api(base(&store).with_holds(holds).with_outbound(svc.clone())).await;
        cfg.exempt_senders = vec!["bot@example.com".into()];
        cfg.dry_run = true;
        svc.reload_policy(crate::outbound::Policy::from_config(&cfg));
        let (code, body) = request(&addr, "GET", path, Some(ADMIN), "").await;
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["exempt_senders"], json!(["bot@example.com"]));
        assert_eq!(v["exempt_recipient_domains"], json!([]));
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["actions"]["High"], cfg.actions.high.as_str());
        assert_eq!(request(&addr, "GET", path, Some(ANALYZER), "").await.0, 401);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn error_attachments_are_analyzed_again() {
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-re-{}", uuid::Uuid::new_v4()));
        let queue = Arc::new(crate::queue::Memory::new());
        let api = Api::from(base(&store)).with_reanalyzer(Arc::new(Reanalyzer {
            store: store.clone(),
            storage: Arc::new(
                crate::storage::Fs::new(dir.to_str().unwrap())
                    .await
                    .unwrap(),
            ),
            queue: queue.clone(),
            metrics: Arc::new(crate::metrics::Metrics::new()),
            advertise_url: "http://gw:8081".into(),
        }));
        let addr = serve_api(api).await;
        let id = uuid::Uuid::new_v4().to_string();
        seed_pending(&store, &[&id]).await;
        let path = format!("/internal/v1/attachments/{id}/reanalyze");
        let post = |path: String, token, body: &'static str| {
            let addr = addr.clone();
            async move { request(&addr, "POST", &path, token, body).await }
        };
        assert_eq!(post(path.clone(), Some(ANALYZER), "").await.0, 401);
        assert_eq!(post(path.clone(), Some(ADMIN), "").await.0, 409);
        store
            .set_verdict(&id, Status::Error, "", None, Utc::now())
            .await
            .unwrap();
        let (code, body) = post(path.clone(), Some(ADMIN), r#"{"by":"sec@example.com"}"#).await;
        assert_eq!((code, body.as_str()), (200, r#"{"result":"queued"}"#));
        let a = store.get_attachment(&id).await.unwrap();
        assert_eq!((a.status, a.attempts), (Status::Pending, 1));
        let jobs = queue.snapshot();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].attachment_id, id);
        assert!(jobs[0].content_url.starts_with("http://gw:8081/internal/"));
        for other in [uuid::Uuid::new_v4().to_string(), "x".into()] {
            let p = format!("/internal/v1/attachments/{other}/reanalyze");
            assert_eq!(post(p, Some(ADMIN), "").await.0, 404);
        }
        let acts = store.list_admin_actions(10, Page::default()).await.unwrap();
        let got: Vec<_> = acts
            .iter()
            .map(|a| (a.actor.as_str(), a.action.as_str(), a.result.as_str()))
            .collect();
        assert_eq!(got.len(), 4);
        assert!(got.contains(&("sec@example.com", "reanalyze", "ok")));
        assert!(got.contains(&("admin-api", "reanalyze", "conflict")));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn admin_holds_release_and_audit() {
        let (addr, store, rec) = serve_with_reviewer().await;
        store.create_hold(&hold("h1")).await.unwrap();
        // analyzer token rejected for admin endpoints
        let (code, _) = request(&addr, "GET", "/internal/v1/dlp/holds", Some(ANALYZER), "").await;
        assert_eq!(code, 401);
        // list
        let (code, body) = request(
            &addr,
            "GET",
            "/internal/v1/dlp/holds?status=HELD",
            Some(ADMIN),
            "",
        )
        .await;
        assert_eq!(code, 200);
        assert!(body.contains("\"id\":\"h1\""));
        // release goes through the reviewer (which relays the mail)
        let (code, _) = request(
            &addr,
            "POST",
            "/internal/v1/dlp/holds/h1/release",
            Some(ADMIN),
            r#"{"by":"sec"}"#,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(rec.calls.lock().unwrap().as_slice(), ["release h1 sec"]);
        assert_eq!(
            store.get_hold("h1").await.unwrap().status,
            HoldStatus::Released
        );
        // second decide conflicts
        let (code, _) = request(
            &addr,
            "POST",
            "/internal/v1/dlp/holds/h1/reject",
            Some(ADMIN),
            r#"{"by":"sec"}"#,
        )
        .await;
        assert_eq!(code, 409);
        // audit recorded
        let (code, body) = request(&addr, "GET", "/internal/v1/dlp/audit", Some(ADMIN), "").await;
        assert_eq!(code, 200);
        assert!(body.contains("\"action\":\"release\"") && body.contains("\"actor\":\"sec\""));
    }

    /// Without the outbound listener or an admin token there are no
    /// administration endpoints.
    #[tokio::test]
    async fn admin_endpoints_are_there_only_when_configured() {
        let (addr, store) = serve().await;
        store.create_hold(&hold("h1")).await.unwrap();
        let id = uuid::Uuid::new_v4();
        for (method, path) in [
            ("GET", "/internal/v1/dlp/holds".to_string()),
            ("GET", "/internal/v1/dlp/audit".into()),
            ("GET", "/internal/v1/dlp/policy".into()),
            ("POST", "/internal/v1/dlp/holds/h1/release".into()),
            ("POST", "/internal/v1/dlp/holds/h1/reject".into()),
            ("POST", "/internal/v1/dlp/rules/test".into()),
            ("POST", format!("/internal/v1/attachments/{id}/reanalyze")),
        ] {
            let r = request(&addr, method, &path, Some(ADMIN), "{}").await;
            assert_eq!(r.0, 404, "{path}");
        }
        assert_eq!(store.get_hold("h1").await.unwrap().status, HoldStatus::Held);
        // An empty token lets nobody in.
        let rec = crate::portal::StoreHoldReviewer::new(store.clone());
        let mut api = base(&store).with_holds(Arc::new(rec));
        api.admin_token = String::new();
        let addr = serve_api(api).await;
        for t in [None, Some("")] {
            let r = request(&addr, "GET", "/internal/v1/dlp/holds", t, "").await;
            assert_eq!(r.0, 404);
        }
    }

    /// As in Go: JSON whatever the Content-Type, null as absent, a decision
    /// needs no body.
    #[tokio::test]
    async fn bodies_are_read_as_go_reads_them() {
        let (addr, store, _) = serve_with_reviewer().await;
        let raw = |path: String, token: &'static str, head: &'static str, body: &'static str| {
            let addr = addr.clone();
            async move {
                let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                let req = format!(
                    "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
                     Authorization: Bearer {token}\r\n{head}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(req.as_bytes()).await.unwrap();
                let mut out = String::new();
                s.read_to_string(&mut out).await.unwrap();
                out
            }
        };
        let ids: Vec<String> = (0..3).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        for h in &ids {
            store.create_hold(&hold(h)).await.unwrap();
        }
        let form = "Content-Type: application/x-www-form-urlencoded\r\n";
        for (i, action, head, body) in [
            (0, "release", "", ""),
            (1, "reject", form, r#"{"by":null,"reason":"pii"}"#),
            (2, "reject", "", "not json"),
        ] {
            let path = format!("/internal/v1/dlp/holds/{}/{action}", ids[i]);
            let r = raw(path, ADMIN, head, body).await;
            assert!(r.starts_with("HTTP/1.1 200"), "{r}");
            let h = store.get_hold(&ids[i]).await.unwrap();
            assert_eq!(h.decided_by, "admin-api");
        }
        assert_eq!(store.get_hold(&ids[1]).await.unwrap().reason, "pii");

        let a = uuid::Uuid::new_v4().to_string();
        seed_pending(&store, &[&a]).await;
        let path = format!("/internal/v1/attachments/{a}/verdict");
        let r = raw(path.clone(), ANALYZER, form, "{").await;
        assert!(r.starts_with("HTTP/1.1 400"), "{r}");
        let body = r#"{"status":"CLEAN","threat_name":null,"detail":null,"extra":1}"#;
        let r = raw(path, ANALYZER, form, body).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.ends_with(r#"{"result":"applied"}"#), "{r}");
    }

    /// Regression: a multibyte reason used to be sliced at byte 300 after the
    /// decision was committed, panicking the handler (no response, no audit).
    #[tokio::test]
    async fn multibyte_reason_is_truncated_safely() {
        let (addr, store, rec) = serve_with_reviewer().await;
        store.create_hold(&hold("h1")).await.unwrap();
        let reason = format!("a{}", "가".repeat(300)); // 301 characters
        let body = serde_json::json!({ "by": "sec", "reason": reason }).to_string();
        let (code, _) = request(
            &addr,
            "POST",
            "/internal/v1/dlp/holds/h1/reject",
            Some(ADMIN),
            &body,
        )
        .await;
        assert_eq!(code, 200, "handler must answer");
        let h = store.get_hold("h1").await.unwrap();
        assert_eq!(h.status, HoldStatus::Rejected);
        assert_eq!(h.reason, format!("a{}", "가".repeat(299)), "300 characters");
        assert_eq!(rec.calls.lock().unwrap().as_slice(), ["reject h1 sec 898"]);
        let acts = store.list_admin_actions(10, Page::default()).await.unwrap();
        assert_eq!(acts.len(), 1, "audit row written");
        assert_eq!(acts[0].detail, h.reason);
    }

    /// Raw request returning (status, headers, body bytes).
    async fn http(
        addr: &str,
        method: &str,
        path: &str,
        token: &str,
        body: &str,
    ) -> (u16, String, Vec<u8>) {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&buf[..split]).to_lowercase();
        let code = head
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        (code, head, buf[split + 4..].to_vec())
    }

    /// Analyzer hand-off end to end, with encryption at rest: the quarantine
    /// publishes a job with content/verdict URLs, the content endpoint serves
    /// the decrypted bytes matching the job's sha256, and a verdict posted to
    /// verdict_url makes the attachment CLEAN.
    #[tokio::test]
    async fn analyzer_handoff_end_to_end() {
        use sha2::Digest;
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-e2e-{}", uuid::Uuid::new_v4()));
        let fs: Arc<dyn Storage> = Arc::new(
            crate::storage::Fs::new(dir.to_str().unwrap())
                .await
                .unwrap(),
        );
        let storage: Arc<dyn Storage> =
            Arc::new(crate::storage::Encrypted::new(fs.clone(), &[9u8; 32]).unwrap());
        let queue = Arc::new(crate::queue::Memory::new());
        let metrics = Arc::new(crate::metrics::Metrics::new());
        let addr = serve_api(
            base(&store)
                .with_verdicts(Arc::new(VerdictHandler::new(
                    store.clone(),
                    metrics.clone(),
                )))
                .with_storage(storage.clone()),
        )
        .await;
        let svc = crate::service::Service::new(
            store.clone(),
            storage.clone(),
            queue.clone(),
            metrics,
            "https://sec.example.com".into(),
            std::time::Duration::from_secs(3600),
            "gw".into(),
            &[],
        )
        .with_advertise_url(&format!("http://{addr}/"));
        let payload = "%PDF-1.4 견적서\n".as_bytes();
        let b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(payload)
        };
        let raw = format!(
            "From: a@ext.org\r\nTo: b@example.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
--B\r\nContent-Type: application/pdf; name=\"q.pdf\"\r\nContent-Disposition: attachment; filename=\"q.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--B--\r\n"
        );
        let env = crate::gateway::Envelope {
            mail_from: "a@ext.org".into(),
            rcpt_to: vec!["b@example.com".into()],
            ..Default::default()
        };
        svc.quarantine(&env, raw.as_bytes()).await.unwrap();

        let jobs = queue.snapshot();
        assert_eq!(jobs.len(), 1);
        let j = &jobs[0];
        let id = &j.attachment_id;
        assert_eq!(
            j.content_url,
            format!("http://{addr}/internal/v1/attachments/{id}/content")
        );
        assert_eq!(
            j.verdict_url,
            format!("http://{addr}/internal/v1/attachments/{id}/verdict")
        );
        assert_eq!(
            j.storage.kind, "fs+aes-gcm",
            "direct readers see ciphertext"
        );
        // On disk: ciphertext.
        let at_rest = fs.get(&j.storage.key).await.unwrap();
        assert_ne!(at_rest, payload);

        let content_path = format!("/internal/v1/attachments/{id}/content");
        // Admin token is not the analyzer token.
        let (code, _, _) = raw_req(&addr, &content_path, ADMIN).await;
        assert_eq!(code, 401);
        assert!(store.get_attachment(id).await.unwrap().picked_at.is_none());
        let (code, head, body) = raw_req(&addr, &content_path, ANALYZER).await;
        assert_eq!(code, 200);
        assert_eq!(body, payload, "decrypted plaintext served");
        // The fetch records the pick (stale detection runs from it).
        assert!(store.get_attachment(id).await.unwrap().picked_at.is_some());
        let sum: String = sha2::Sha256::digest(&body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(sum, j.sha256);
        assert!(head.contains(&format!("x-sha256: {sum}")), "{head}");
        assert!(head.contains(&format!("content-length: {}", payload.len())));
        // Metadata endpoint.
        let (code, _, meta) = http(
            &addr,
            "GET",
            &format!("/internal/v1/attachments/{id}"),
            ANALYZER,
            "",
        )
        .await;
        assert_eq!(code, 200);
        assert!(String::from_utf8_lossy(&meta).contains("\"status\":\"PENDING\""));
        // Unknown / non-UUID ids are 404.
        let (code, _, _) = raw_req(&addr, "/internal/v1/attachments/nope/content", ANALYZER).await;
        assert_eq!(code, 404);

        // The verdict exactly as analyzer/main.go posts it.
        let verdict_path = format!("/internal/v1/attachments/{id}/verdict");
        let body =
            format!(r#"{{"attachment_id":"{id}","status":"CLEAN","detail":{{"engine":"x"}}}}"#);
        let (code, _, _) = http(&addr, "POST", &verdict_path, ADMIN, &body).await;
        assert_eq!(code, 401);
        let (code, _, _) = http(&addr, "POST", &verdict_path, ANALYZER, &body).await;
        assert_eq!(code, 200);
        assert_eq!(
            store.get_attachment(id).await.unwrap().status,
            Status::Clean
        );
        // Duplicate: 409 (the analyzer treats it as success).
        let (code, _, _) = http(&addr, "POST", &verdict_path, ANALYZER, &body).await;
        assert_eq!(code, 409);
        // A stale duplicate job's content fetch: 409, nothing served.
        let (code, _, body) = raw_req(&addr, &content_path, ANALYZER).await;
        assert_eq!(code, 409);
        assert!(!body.starts_with(payload));
        // Mismatched id / bad JSON / bad status: 400.
        let other = format!(
            r#"{{"attachment_id":"{}","status":"CLEAN"}}"#,
            uuid::Uuid::new_v4()
        );
        assert_eq!(
            http(&addr, "POST", &verdict_path, ANALYZER, &other).await.0,
            400
        );
        assert_eq!(
            http(&addr, "POST", &verdict_path, ANALYZER, "{").await.0,
            400
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    async fn raw_req(addr: &str, path: &str, token: &str) -> (u16, String, Vec<u8>) {
        http(addr, "GET", path, token, "").await
    }

    /// Content is served only while a verdict is still wanted: PENDING (the
    /// fetch counts as a pick) or a timeout ERROR (a late verdict applies);
    /// decided attachments answer 409 and expired ones 410.
    #[tokio::test]
    async fn content_only_while_a_verdict_is_wanted() {
        let store: Arc<Memory> = Arc::new(Memory::new());
        let dir = std::env::temp_dir().join(format!("secmail-content-{}", uuid::Uuid::new_v4()));
        let storage: Arc<dyn Storage> = Arc::new(
            crate::storage::Fs::new(dir.to_str().unwrap())
                .await
                .unwrap(),
        );
        storage.put("k", b"x").await.unwrap();
        let addr = serve_api(base(&store).with_storage(storage)).await;
        let ids: Vec<String> = (0..5).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
        seed_pending(&store, &refs).await;
        let (pending, timed_out, analyzer_error, clean, expired) =
            (&ids[0], &ids[1], &ids[2], &ids[3], &ids[4]);
        let now = Utc::now();
        let timeout = json!({"reason": "analysis timeout", "timed_out": true});
        store
            .set_verdict(timed_out, Status::Error, "", Some(timeout), now)
            .await
            .unwrap();
        store
            .set_verdict(
                analyzer_error,
                Status::Error,
                "",
                Some(json!({"e": 1})),
                now,
            )
            .await
            .unwrap();
        store
            .set_verdict(clean, Status::Clean, "", None, now)
            .await
            .unwrap();
        store.mark_expired(expired, now).await.unwrap();
        let get = |id: &str| {
            let (addr, path) = (
                addr.clone(),
                format!("/internal/v1/attachments/{id}/content"),
            );
            async move { raw_req(&addr, &path, ANALYZER).await }
        };
        for (id, want) in [
            (pending, 200),
            (timed_out, 200),
            (analyzer_error, 409),
            (clean, 409),
            (expired, 410),
        ] {
            let (code, _, body) = get(id).await;
            assert_eq!(code, want, "{id}");
            assert_eq!(code == 200, body == b"x", "{id}");
        }
        assert_eq!(store.get_attachment(pending).await.unwrap().picked_count, 1);
        assert_eq!(
            store.get_attachment(timed_out).await.unwrap().picked_count,
            0
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn content_without_storage_is_unavailable() {
        let (addr, store) = serve().await;
        let id = uuid::Uuid::new_v4().to_string();
        seed_pending(&store, &[&id]).await;
        let (code, _, _) = raw_req(
            &addr,
            &format!("/internal/v1/attachments/{id}/content"),
            ANALYZER,
        )
        .await;
        assert_eq!(code, 503);
    }

    #[tokio::test]
    async fn rule_test_endpoint() {
        let (addr, _store, _) = serve_with_reviewer().await;
        let body = r#"{"pattern":"(\\d{3}-\\d{2}-\\d{4})","text":"111-22-3333 and 111-22-3333"}"#;
        let (code, out) = request(
            &addr,
            "POST",
            "/internal/v1/dlp/rules/test",
            Some(ADMIN),
            body,
        )
        .await;
        assert_eq!(code, 200);
        assert!(out.contains("\"count\":1"), "out={out}");
    }
}
