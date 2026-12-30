//! HTTP side of tollbar:
//! - /u/{upstream}/... : credential-swapping reverse proxy for agents
//! - /v1/...           : admin API (approvals, leases, timeline)
//! - /                 : dashboard

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, RawQuery, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{any, get, post},
};
use futures_util::StreamExt;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Instant;

use crate::gate::{Gate, Stop, mint_lease, truncate};
use crate::policy::{clean_path, http_subject};

const DASHBOARD: &str = include_str!("dashboard.html");

/// Headers that carry the agent's lease token, or that must not be copied upstream.
const DROP_REQUEST_HEADERS: [&str; 8] = [
    "host",
    "authorization",
    "x-api-key",
    "x-tollbar-token",
    "content-length",
    "connection",
    "accept-encoding",
    "transfer-encoding",
];
const DROP_RESPONSE_HEADERS: [&str; 3] = ["content-length", "transfer-encoding", "connection"];

pub fn router(gate: Arc<Gate>) -> Router {
    Router::new()
        .route("/", get(|| async { Html(DASHBOARD) }))
        .route("/healthz", get(|| async { "ok" }))
        .route("/u/{upstream}/{*rest}", any(proxy))
        .route("/v1/events", get(list_events))
        .route("/v1/approvals", get(list_approvals))
        .route("/v1/approvals/{id}/{decision}", post(decide_approval))
        .route("/v1/leases", get(list_leases).post(create_lease))
        .route("/v1/leases/{id}/revoke", post(revoke_lease))
        .route("/v1/verify", get(verify))
        .layer(DefaultBodyLimit::max(25 * 1024 * 1024))
        .with_state(gate)
}

// ---------------- proxy ----------------

async fn proxy(
    State(gate): State<Arc<Gate>>,
    Path((upstream_name, rest)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // The same clean path goes to the policy check and to the upstream,
    // so a rule always sees what the upstream gets.
    let Some(path) = clean_path(&rest) else {
        let stop = Stop {
            status: 400,
            decision: "bad_path",
            reason: "path has '..' or encoded characters tollbar does not forward".into(),
        };
        let subject = http_subject(method.as_str(), &upstream_name, &rest);
        gate.record_raw(
            "unknown",
            "",
            "http",
            &subject,
            stop.decision,
            400,
            &stop.reason,
        );
        return stop_response(&stop);
    };
    let subject = http_subject(method.as_str(), &upstream_name, &path);

    // 1. Lease and scope.
    let lease = match gate.check_lease(lease_token(&headers).as_deref(), &upstream_name) {
        Ok(lease) => lease,
        Err(stop) => {
            gate.record_raw(
                "unknown",
                "",
                "http",
                &subject,
                stop.decision,
                stop.status as i64,
                &stop.reason,
            );
            return stop_response(&stop);
        }
    };
    let upstream = match gate.config.upstreams.get(&upstream_name) {
        Some(u) => u,
        None => {
            return stop_response(&Stop {
                status: 404,
                decision: "denied",
                reason: "unknown upstream".into(),
            });
        }
    };

    // 2. Leak guard on everything the agent sends out.
    let body_text = String::from_utf8_lossy(&body);
    let outgoing = format!("{rest}?{}\n{body_text}", query.as_deref().unwrap_or(""));
    let leak_note = match gate.check_leak(&outgoing) {
        Ok(note) => note,
        Err(stop) => {
            gate.record(
                &lease,
                "http",
                &subject,
                stop.decision,
                stop.status as i64,
                &stop.reason,
            );
            return stop_response(&stop);
        }
    };

    // 3. Policy, maybe waiting for a human.
    let why = match gate.check_policy(&lease, &subject, &body_text).await {
        Ok(why) => why,
        Err(stop) => {
            gate.record(
                &lease,
                "http",
                &subject,
                stop.decision,
                stop.status as i64,
                &stop.reason,
            );
            return stop_response(&stop);
        }
    };

    // 4. Swap the lease token for the real key and forward.
    let mut url = format!("{}/{}", upstream.url.trim_end_matches('/'), path);
    if rest.ends_with('/') && !path.is_empty() {
        url.push('/'); // some APIs need the trailing slash
    }
    if let Some(q) = &query {
        url.push('?');
        url.push_str(q);
    }
    let mut out_headers = HeaderMap::new();
    for (name, value) in &headers {
        if !DROP_REQUEST_HEADERS.contains(&name.as_str())
            && name.as_str() != upstream.auth_header.to_lowercase()
        {
            out_headers.append(name.clone(), value.clone());
        }
    }
    let secret = &gate.secrets[&upstream.secret];
    let auth_value = upstream.auth_format.replace("{secret}", secret);
    if let (Ok(name), Ok(value)) = (
        HeaderName::try_from(upstream.auth_header.as_str()),
        HeaderValue::try_from(auth_value),
    ) {
        out_headers.insert(name, value);
    }

    let started = Instant::now();
    let result = gate
        .http
        .request(method, &url)
        .headers(out_headers)
        .body(body)
        .send()
        .await;
    let response = match result {
        Ok(r) => r,
        Err(e) => {
            let stop = Stop {
                status: 502,
                decision: "upstream_error",
                reason: format!("could not reach {upstream_name}: {e}"),
            };
            gate.record(&lease, "http", &subject, stop.decision, 502, &stop.reason);
            return stop_response(&stop);
        }
    };

    let status = response.status();
    let mut detail = format!("{why}; {} ms", started.elapsed().as_millis());
    if let Some(note) = leak_note {
        detail = format!("{detail}; {note}");
    }
    gate.record(
        &lease,
        "http",
        &subject,
        "allowed",
        status.as_u16() as i64,
        &detail,
    );

    // 5. Stream the answer back, hiding any secret the service echoes.
    let mut builder = Response::builder().status(status);
    for (name, value) in response.headers() {
        if !DROP_RESPONSE_HEADERS.contains(&name.as_str()) {
            builder = builder.header(name, value);
        }
    }
    let guard_gate = gate.clone();
    let stream = response
        .bytes_stream()
        .map(move |chunk| chunk.map(|c| guard_gate.guard.redact_bytes(c)));
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

/// Agents send the lease token wherever their SDK puts an API key.
fn lease_token(headers: &HeaderMap) -> Option<String> {
    for name in ["x-tollbar-token", "authorization", "x-api-key"] {
        if let Some(value) = headers.get(name).and_then(|v| v.to_str().ok()) {
            let value = value.trim();
            let token = value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("bearer "))
                .or_else(|| value.strip_prefix("token "))
                .unwrap_or(value);
            if token.starts_with("tb_") {
                return Some(token.to_string());
            }
        }
    }
    None
}

/// OpenAI-style error body, so agent SDKs show the reason to the model.
fn stop_response(stop: &Stop) -> Response {
    let status = StatusCode::from_u16(stop.status).unwrap_or(StatusCode::FORBIDDEN);
    let body = serde_json::json!({
        "error": { "message": format!("tollbar: {}", stop.reason), "type": format!("tollbar_{}", stop.decision) }
    });
    (status, Json(body)).into_response()
}

// ---------------- admin API ----------------

fn is_admin(gate: &Gate, headers: &HeaderMap) -> bool {
    let Some(expected) = gate.config.admin_token() else {
        return false;
    };
    let given = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    constant_time_eq(given.as_bytes(), expected.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn unauthorized(gate: &Gate) -> Response {
    let message = format!(
        "admin token required (set {} and send it as a Bearer token)",
        gate.config.admin_token_env
    );
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": message })),
    )
        .into_response()
}

fn server_error(e: anyhow::Error) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": e.to_string() })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct EventQuery {
    limit: Option<i64>,
    agent: Option<String>,
}

async fn list_events(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Query(q): Query<EventQuery>,
) -> Response {
    if !is_admin(&gate, &headers) {
        return unauthorized(&gate);
    }
    match gate
        .store
        .list_events(q.limit.unwrap_or(200).min(2000), q.agent.as_deref())
    {
        Ok(events) => Json(events).into_response(),
        Err(e) => server_error(e),
    }
}

#[derive(Deserialize)]
struct ApprovalQuery {
    pending: Option<bool>,
}

async fn list_approvals(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Query(q): Query<ApprovalQuery>,
) -> Response {
    if !is_admin(&gate, &headers) {
        return unauthorized(&gate);
    }
    match gate.store.list_approvals(q.pending.unwrap_or(false), 200) {
        Ok(list) => Json(list).into_response(),
        Err(e) => server_error(e),
    }
}

async fn decide_approval(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Path((id, decision)): Path<(String, String)>,
) -> Response {
    if !is_admin(&gate, &headers) {
        return unauthorized(&gate);
    }
    let status = match decision.as_str() {
        "approve" => "approved",
        "deny" => "denied",
        _ => return (StatusCode::NOT_FOUND, "use approve or deny").into_response(),
    };
    match gate.store.decide_approval(&id, status, "dashboard") {
        Ok(true) => {
            if let Ok(Some(a)) = gate.store.approval(&id) {
                gate.record_raw(
                    &a.agent,
                    &a.lease_id,
                    "approval",
                    &a.subject,
                    status,
                    0,
                    &format!("{id} by dashboard"),
                );
            }
            Json(serde_json::json!({ "id": id, "status": status })).into_response()
        }
        Ok(false) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "not pending" })),
        )
            .into_response(),
        Err(e) => server_error(e),
    }
}

async fn list_leases(State(gate): State<Arc<Gate>>, headers: HeaderMap) -> Response {
    if !is_admin(&gate, &headers) {
        return unauthorized(&gate);
    }
    match gate.store.list_leases(200) {
        Ok(list) => Json(list).into_response(),
        Err(e) => server_error(e),
    }
}

#[derive(Deserialize)]
struct NewLease {
    agent: String,
    ttl: Option<String>,
    #[serde(default)]
    task: String,
    #[serde(default)]
    scopes: Vec<String>,
}

/// Lets an app or orchestrator mint a short-lived lease for one task.
async fn create_lease(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Json(req): Json<NewLease>,
) -> Response {
    if !is_admin(&gate, &headers) {
        return unauthorized(&gate);
    }
    let task = truncate(&req.task, 200);
    match mint_lease(
        &gate.config,
        &gate.store,
        &req.agent,
        req.ttl.as_deref(),
        &task,
        &req.scopes,
    ) {
        Ok((lease, token)) => {
            Json(serde_json::json!({ "lease": lease, "token": token })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn revoke_lease(
    State(gate): State<Arc<Gate>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !is_admin(&gate, &headers) {
        return unauthorized(&gate);
    }
    match gate.store.revoke_lease(&id) {
        Ok(true) => {
            if let Ok(Some(lease)) = gate.store.lease_by_id(&id) {
                gate.record(
                    &lease,
                    "lease",
                    "lease revoked",
                    "revoked",
                    0,
                    "by dashboard",
                );
            }
            Json(serde_json::json!({ "id": id, "revoked": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no active lease with that id" })),
        )
            .into_response(),
        Err(e) => server_error(e),
    }
}

async fn verify(State(gate): State<Arc<Gate>>, headers: HeaderMap) -> Response {
    if !is_admin(&gate, &headers) {
        return unauthorized(&gate);
    }
    match gate.store.verify_chain() {
        Ok(Ok(count)) => Json(serde_json::json!({ "ok": true, "events": count })).into_response(),
        Ok(Err(seq)) => Json(serde_json::json!({ "ok": false, "broken_at": seq })).into_response(),
        Err(e) => server_error(e),
    }
}
