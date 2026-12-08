// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Complete Soundpost HTTPS API router mounting all 87 routes (`C03-4`, `C05-10`, `C06-2`, `C06-3`,
//! `C11-1`, `C11-2`, `C11-5`, `D2-2`, `D6-9`, `D6-10`, `D7.1-15`, `D8-6`, `O13-1`, `O33-1`, `O64-1`,
//! `P-ingest-5`, `P-ingest-9`, `P-replay-8`, `R-44`, `R-46`, `R-47`, `R-48`).

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::middleware as axum_mw;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, options, post};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri, header};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sp_auth::Permission;
use sp_auth::oidc::TrustedProxySelector;
use sp_model::{Cause, Id, InvalidReason, sha256};
use sp_sim::Clock;
use tokio::sync::{mpsc, oneshot};

use crate::backends::{
    ActionRequest, AdapterKind, AdminCommandRequest, AdminReadRequest, ApiBackends,
    ArtifactDownloadResponse, ArtifactReadRequest, AuthContext, BootstrapRequest, ByteChunkStream,
    CallerIdentity, CapabilitiesQuery, ContractIndexesRequest, ControlAuthorizeRequest,
    DeletionCreateRequest, DeletionResumeRequest, DiscoverRequest, ElevationRequest,
    ExemplarsRequest, ExportRequest, HoldCreateRequest, HoldReleaseRequest, InvestigateRequest,
    LiveTicketRequest, LoginRequest, OidcStartRequest, PolicyMutationRequest, QueryFormatRequest,
    QueryRequest, QuotaChangeRequest, ReauthRequest, ReplayStreamResponse, RestoreItemsRequest,
    RestoreReconcileRequest, RulesRequest, SavedViewsRequest, ScopedEntityRequest,
    SessionIssueResponse, SourceOnboardRequest, SourcePolicyChangeRequest, SourceRevokeRequest,
    SystemClock, TokenIssueRequest, TokenListRequest, TokenRevokeRequest, TotpConfirmRequest,
};
use crate::cursor::{CursorBinding, CursorKey, verify_cursor};
use crate::fault_table::{HttpFault, OperationKind, RetryAfterSource, SeededRetryAfter};
use crate::live_sse::{LiveReplayBuffer, LiveSseConfig, build_sse_response, parse_live_params};
use crate::middleware::{
    ClientIp, HEADER_INGEST_CURSOR, HEADER_INGEST_RECEIPT, RequestId, apply_ingest_cors_headers,
    build_ingest_preflight_response, check_same_origin, extract_bearer_token, extract_cookie,
    extract_csrf_token, extract_elevation_header, parse_adapter_auth, parse_ingest_auth,
    resolve_client_ip, security_middleware, validate_ingest_preflight, validate_ui_bounded_text,
};
use crate::uibundle::UiBundle;

/// Maximum JSON request body size on standard `/api/v1/*` routes (`64 KiB`).
pub const MAX_API_JSON_BYTES: usize = 65_536;
/// Maximum gzip-compressed body size on `/ingest/v1/batches` (`1 MiB`, `C03-4`, `D6-9`).
pub const MAX_INGEST_COMPRESSED_BYTES: usize = 1024 * 1024;
/// Maximum uncompressed body size on `/ingest/v1/batches` (`4 MiB`, `C03-4`, `D6-9`).
pub const MAX_INGEST_EXPANDED_BYTES: usize = 4 * 1024 * 1024;
/// Maximum multipart upload body size on `/api/v1/artifacts` (`32 MiB`, `C07`).
pub const MAX_ARTIFACT_UPLOAD_BYTES: usize = 32 * 1024 * 1024;

/// Default session cookie name (`__Host-soundpost`).
pub const DEFAULT_HTTP_SESSION_COOKIE: &str = "__Host-soundpost";
/// OIDC browser-binding cookie name (`__Host-soundpost-oidc`).
pub const OIDC_BINDING_COOKIE: &str = "__Host-soundpost-oidc";

/// Closed allowlist of safe export template names (`C11-5`).
const SAFE_EXPORT_TEMPLATES: [&str; 5] = [
    "summary_v1",
    "evidence_v1",
    "audit_v1",
    "metrics_v1",
    "logs_v1",
];

/// Configuration for the Soundpost HTTP API router.
#[derive(Clone)]
pub struct ApiRouterConfig {
    pub session_cookie_name: String,
    pub trusted_proxies: TrustedProxySelector,
    pub cursor_key: CursorKey,
    pub retry_after: Arc<dyn RetryAfterSource>,
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub live_sse: LiveSseConfig,
    pub ui_bundle: Arc<UiBundle>,
}

impl ApiRouterConfig {
    /// Creates a production-default configuration using `cursor_key` for HMAC pagination cursors.
    pub fn new(cursor_key: CursorKey) -> Self {
        Self {
            session_cookie_name: DEFAULT_HTTP_SESSION_COOKIE.to_owned(),
            trusted_proxies: TrustedProxySelector::default(),
            cursor_key,
            retry_after: Arc::new(SeededRetryAfter::default()),
            clock: Arc::new(SystemClock::new()),
            live_sse: LiveSseConfig::default(),
            ui_bundle: UiBundle::builtin(),
        }
    }
}

const MAX_REPLAY_BUFFER_TICKETS: usize = 2048;

#[derive(Default)]
struct ReplayBufferTable {
    map: BTreeMap<Id, Arc<Mutex<LiveReplayBuffer>>>,
    order: VecDeque<Id>,
}

/// Shared state injected into every Axum route handler.
#[derive(Clone)]
pub struct AppState {
    pub backends: Arc<ApiBackends>,
    pub config: ApiRouterConfig,
    /// Per-ticket bounded 60-second SSE replay buffers with FIFO eviction (`C06-3`).
    replay_buffers: Arc<Mutex<ReplayBufferTable>>,
}

impl AppState {
    fn replay_buffer_for(&self, ticket: Id) -> Arc<Mutex<LiveReplayBuffer>> {
        let mut table = self
            .replay_buffers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = table.map.get(&ticket) {
            return existing.clone();
        }
        while table.map.len() >= MAX_REPLAY_BUFFER_TICKETS {
            if let Some(oldest) = table.order.pop_front() {
                table.map.remove(&oldest);
            } else {
                break;
            }
        }
        let buf = Arc::new(Mutex::new(LiveReplayBuffer::new(
            self.config.live_sse.effective_replay_window(),
            self.config.live_sse.max_replay_events,
        )));
        table.map.insert(ticket, buf.clone());
        table.order.push_back(ticket);
        buf
    }
}

/// Builds the complete Soundpost Axum [`Router`] mounting all 87 routes + security middleware.
pub fn build_router(backends: Arc<ApiBackends>, config: ApiRouterConfig) -> Router {
    let state = AppState {
        backends,
        config,
        replay_buffers: Arc::new(Mutex::new(ReplayBufferTable::default())),
    };

    Router::new()
        // --- Health (1) ---
        .route("/readyz", get(handle_readyz))
        // --- Auth / Session / OIDC / Tokens / Restore / Control / Capabilities (17) ---
        .route("/api/v1/bootstrap", post(handle_bootstrap))
        .route("/api/v1/login", post(handle_login))
        .route("/api/v1/session", get(handle_get_session))
        .route("/api/v1/logout", post(handle_logout))
        .route("/api/v1/reauthenticate", post(handle_reauthenticate))
        .route("/api/v1/totp/start", post(handle_totp_start))
        .route("/api/v1/totp/confirm", post(handle_totp_confirm))
        .route("/api/v1/elevation", post(handle_elevation))
        .route("/api/v1/oidc/start", post(handle_oidc_start))
        .route("/api/v1/oidc/callback", get(handle_oidc_callback))
        .route("/api/v1/admin/tokens/issue", post(handle_token_issue))
        .route("/api/v1/admin/tokens/revoke", post(handle_token_revoke))
        .route("/api/v1/admin/tokens/list", post(handle_token_list))
        .route("/api/v1/restore/items", post(handle_restore_items))
        .route("/api/v1/restore/reconcile", post(handle_restore_reconcile))
        .route("/api/v1/control/authorize", post(handle_control_authorize))
        .route("/api/v1/capabilities", get(handle_capabilities))
        // --- Admin / Deletions / Holds / Scrape / Upgrade (8) ---
        .route("/api/v1/admin/commands", post(handle_admin_commands))
        .route("/api/v1/admin/read", post(handle_admin_read))
        .route(
            "/api/v1/admin/upgrade/contract-indexes",
            post(handle_contract_indexes),
        )
        .route("/api/v1/admin/deletions", post(handle_create_deletion))
        .route(
            "/api/v1/admin/deletions/{operation}/resume",
            post(handle_resume_deletion),
        )
        .route("/api/v1/admin/holds", post(handle_create_hold))
        .route(
            "/api/v1/admin/holds/{hold}/release",
            post(handle_release_hold),
        )
        .route("/api/v1/admin/scrape/targets", get(handle_scrape_targets))
        // --- Ingest / Sources / Quotas / Operations / Input Adapters (14) ---
        .route(
            "/ingest/v1/batches",
            options(handle_ingest_preflight).post(handle_ingest_batches),
        )
        .route(
            "/ingest/v1/receipts",
            options(handle_ingest_preflight).post(handle_ingest_receipts),
        )
        .route(
            "/ingest/v1/source",
            options(handle_ingest_preflight).post(handle_ingest_source),
        )
        .route("/api/v1/sources", post(handle_onboard_source))
        .route("/api/v1/sources/policy", post(handle_change_source_policy))
        .route("/api/v1/sources/revoke", post(handle_revoke_source))
        .route("/api/v1/quotas", post(handle_set_quota))
        .route("/api/v1/operations/{id}", get(handle_get_operation))
        .route(
            "/adapters/v1/prometheus/write",
            post(handle_adapter_prometheus),
        )
        .route("/adapters/v1/loki/push", post(handle_adapter_loki))
        .route("/adapters/v1/conditions", post(handle_adapter_conditions))
        // --- Live SSE (2) ---
        .route("/api/v1/live-tickets", post(handle_live_tickets))
        .route(
            "/api/v1/live",
            get(handle_live_stream).head(handle_live_head),
        )
        // --- Phase 4 Query & Rules (7) ---
        .route("/api/v1/query", post(handle_query))
        .route("/api/v1/query/format", post(handle_query_format))
        .route("/api/v1/discover", post(handle_discover))
        .route("/api/v1/exemplars", post(handle_exemplars))
        .route("/api/v1/query/profiles", get(handle_query_profiles))
        .route("/api/v1/saved-views", post(handle_saved_views))
        .route("/api/v1/rules", post(handle_rules))
        // --- Phase 5 Workflow & Artifacts (23) ---
        .route("/api/v1/investigate", post(handle_investigate))
        .route("/api/v1/actions", post(handle_actions))
        .route("/api/v1/policies", post(handle_policies))
        .route("/api/v1/exports", post(handle_exports))
        .route(
            "/api/v1/lifecycle/operations/{id}",
            get(handle_lifecycle_operation),
        )
        .route("/api/v1/artifacts", post(handle_artifacts))
        .route("/api/v1/incidents/get", post(wf_handler("incidents_get")))
        .route(
            "/api/v1/incidents/related",
            post(wf_handler("incidents_related")),
        )
        .route("/api/v1/queue", post(wf_handler("queue")))
        .route("/api/v1/destinations", post(wf_handler("destinations")))
        .route(
            "/api/v1/jobs/definitions",
            post(wf_handler("jobs_definitions")),
        )
        .route("/api/v1/jobs/list", post(wf_handler("jobs_list")))
        .route("/api/v1/jobs/view", post(wf_handler("jobs_view")))
        .route(
            "/api/v1/jobs/schedule-evidence",
            post(wf_handler("jobs_schedule_evidence")),
        )
        .route("/api/v1/jobs/correct", post(wf_handler("jobs_correct")))
        .route(
            "/api/v1/evidence/frames",
            post(wf_handler("evidence_frames")),
        )
        .route(
            "/api/v1/evidence/release",
            post(wf_handler("evidence_release")),
        )
        .route("/api/v1/evidence/issue", post(wf_handler("evidence_issue")))
        .route(
            "/api/v1/evidence/occurrence",
            post(wf_handler("evidence_occurrence")),
        )
        .route(
            "/api/v1/releases/register",
            post(wf_handler("releases_register")),
        )
        .route("/api/v1/traces/view", post(wf_handler("traces_view")))
        .route("/api/v1/replays/stream", post(handle_replays_stream))
        .route("/api/v1/profiles/view", post(wf_handler("profiles_view")))
        // --- Phase 5 Console (14) ---
        .route("/api/v1/directory", post(console_handler("directory")))
        .route(
            "/api/v1/directory/names",
            post(console_handler("directory_names")),
        )
        .route(
            "/api/v1/services/red",
            post(console_handler("services_red")),
        )
        .route(
            "/api/v1/releases/list",
            post(console_handler("releases_list")),
        )
        .route(
            "/api/v1/releases/deploys",
            post(console_handler("releases_deploys")),
        )
        .route("/api/v1/issues/list", post(console_handler("issues_list")))
        .route(
            "/api/v1/replays/list",
            post(console_handler("replays_list")),
        )
        .route(
            "/api/v1/profiles/list",
            post(console_handler("profiles_list")),
        )
        .route(
            "/api/v1/incidents/markdown",
            post(console_handler("incidents_markdown")),
        )
        .route(
            "/api/v1/issues/markdown",
            post(console_handler("issues_markdown")),
        )
        .route(
            "/api/v1/events/webhooks",
            post(console_handler("events_webhooks")),
        )
        .route(
            "/api/v1/gitlab/issues",
            post(console_handler("gitlab_issues")),
        )
        .route(
            "/api/v1/gitlab/settings",
            post(console_handler("gitlab_settings")),
        )
        .route("/api/v1/cutover", post(console_handler("cutover")))
        // --- Embedded UI Shell & Static Assets Fallback (`O33-1`) ---
        .fallback(handle_ui_fallback)
        .layer(axum_mw::from_fn(security_middleware))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Request Helpers
// ---------------------------------------------------------------------------

fn req_id_from_ext(req: &Request<Body>) -> Id {
    req.extensions()
        .get::<RequestId>()
        .map_or_else(crate::middleware::generate_request_id, |r| r.0)
}

fn auth_ctx_from_req(state: &AppState, req: &Request<Body>) -> AuthContext {
    let request_id = req_id_from_ext(req);
    let peer_ip = req.extensions().get::<ClientIp>().map(|c| c.0);
    let client_ip = resolve_client_ip(&state.config.trusted_proxies, peer_ip, req.headers());
    AuthContext {
        request_id,
        client_ip,
    }
}

fn fault_resp(state: &AppState, op: OperationKind, req_id: Id, err: HttpFault) -> Response {
    err.into_response(op, req_id, state.config.retry_after.as_ref())
}

fn json_resp<T: Serialize>(status: StatusCode, value: &T) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    match serde_json::to_string(value) {
        Ok(body) => (status, headers, body).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            headers,
            "{\"code\":\"unavailable\",\"retryable\":false,\"detail\":\"encode_error\"}",
        )
            .into_response(),
    }
}

fn set_session_cookie_header(
    headers: &mut HeaderMap,
    cookie_name: &str,
    value: &str,
    max_age_secs: u64,
) {
    let raw = format!(
        "{cookie_name}={value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age_secs}"
    );
    if let Ok(hv) = HeaderValue::from_str(&raw) {
        headers.append(header::SET_COOKIE, hv);
    }
}

fn clear_session_cookie_header(headers: &mut HeaderMap, cookie_name: &str) {
    let raw = format!("{cookie_name}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");
    if let Ok(hv) = HeaderValue::from_str(&raw) {
        headers.append(header::SET_COOKIE, hv);
    }
}

fn session_issue_response(state: &AppState, issued: &SessionIssueResponse) -> Response {
    let mut resp = json_resp(StatusCode::OK, &issued.view);
    set_session_cookie_header(
        resp.headers_mut(),
        &state.config.session_cookie_name,
        &issued.session_cookie_value,
        issued.max_age_secs,
    );
    resp
}

async fn read_body_limited(body: Body, max_bytes: usize) -> Result<Bytes, HttpFault> {
    let mut collected = Vec::new();
    let mut stream = body;
    while let Some(frame_res) = stream.frame().await {
        let frame = frame_res.map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        if let Ok(chunk) = frame.into_data() {
            if collected.len().saturating_add(chunk.len()) > max_bytes {
                return Err(HttpFault::from(Cause::TooLarge));
            }
            collected.extend_from_slice(&chunk);
        }
    }
    Ok(Bytes::from(collected))
}

async fn decode_json_body<T: DeserializeOwned>(body: Body) -> Result<T, HttpFault> {
    let raw = read_body_limited(body, MAX_API_JSON_BYTES).await?;
    if raw.is_empty() {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Json)));
    }
    // Enforce strict JSON (rejects duplicate keys even inside `serde_json::Value`, lone UTF-16
    // surrogates, unescaped control chars, and >64 nesting depth).
    let canonical = sp_model::canonicalize(&raw)
        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Json)))?;
    serde_json::from_slice::<T>(&canonical)
        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Json)))
}

async fn auth_cookie_protected(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<(CallerIdentity, String), HttpFault> {
    if !check_same_origin(method, headers, uri.authority().map(|a| a.as_str())) {
        return Err(HttpFault::from(Cause::Forbidden));
    }
    let raw_cookie = extract_cookie(headers, &state.config.session_cookie_name)
        .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
    let caller = state
        .backends
        .auth
        .authenticate_session(&raw_cookie)
        .await?;
    let csrf = extract_csrf_token(headers).map_err(HttpFault::from)?;
    state.backends.auth.verify_csrf(&raw_cookie, &csrf).await?;
    Ok((caller, raw_cookie))
}

async fn auth_mutation_dual(
    state: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<CallerIdentity, HttpFault> {
    if let Some(bearer) = extract_bearer_token(headers).map_err(HttpFault::from)? {
        return state.backends.auth.authenticate_server_token(&bearer).await;
    }
    let (caller, _) = auth_cookie_protected(state, method, uri, headers).await?;
    Ok(caller)
}

async fn auth_read_dual(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<CallerIdentity, HttpFault> {
    if let Some(bearer) = extract_bearer_token(headers).map_err(HttpFault::from)? {
        return state.backends.auth.authenticate_server_token(&bearer).await;
    }
    let raw_cookie = extract_cookie(headers, &state.config.session_cookie_name)
        .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
    state.backends.auth.authenticate_session(&raw_cookie).await
}

fn live_session_digest(state: &AppState, headers: &HeaderMap) -> String {
    let raw = if let Ok(Some(bearer)) = extract_bearer_token(headers) {
        bearer
    } else {
        extract_cookie(headers, &state.config.session_cookie_name).unwrap_or_default()
    };
    let mut input = Vec::with_capacity(24 + raw.len());
    input.extend_from_slice(b"soundpost-live-session\x00");
    input.extend_from_slice(raw.as_bytes());
    sp_model::format_hash_hex(&sha256(&input))
}

fn parse_id(raw: &str) -> Result<Id, HttpFault> {
    raw.parse::<Id>()
        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Id)))
}

fn parse_ids(raws: &[String]) -> Result<Vec<Id>, HttpFault> {
    raws.iter().map(|s| parse_id(s)).collect()
}

fn parse_query_permission(raw: Option<&str>) -> Result<Permission, HttpFault> {
    match raw {
        None | Some("") | Some("telemetry.read") => Ok(Permission::TelemetryRead),
        Some("raw.read") => Ok(Permission::RawRead),
        Some(_) => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
    }
}

/// Resolves query scope for `query`, `query/format`, `discover`, and `exemplars` (`O64-1`, `C06-2`).
#[allow(clippy::too_many_arguments)]
async fn resolve_query_scope(
    state: &AppState,
    headers: &HeaderMap,
    caller: &CallerIdentity,
    org_str: &str,
    project_strs: &[String],
    permission_raw: Option<&str>,
    body_elevation: Option<&str>,
    source: Option<&str>,
) -> Result<(Id, Vec<Id>, sp_auth::Scope), HttpFault> {
    let org = parse_id(org_str)?;
    let projects = parse_ids(project_strs)?;
    if projects.is_empty() {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let permission = parse_query_permission(permission_raw)?;

    let header_elev =
        extract_elevation_header(headers, OperationKind::Query).map_err(HttpFault::from)?;
    let body_elev = match body_elevation {
        Some(raw) => Some(parse_id(raw)?),
        None => None,
    };
    let elevation = match (header_elev, body_elev) {
        (Some(h), Some(b)) if h != b => return Err(HttpFault::from(Cause::Forbidden)),
        (Some(h), _) => Some(h),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if let Some(elev_id) = elevation {
        // O64-1: scoped elevation only for telemetry.read (never raw.read / source override).
        if permission != Permission::TelemetryRead || source.is_some() {
            return Err(HttpFault::from(Cause::Forbidden));
        }
        let scope = state
            .backends
            .auth
            .resolve_elevated_scope(caller, elev_id, org, &projects)
            .await?;
        return Ok((org, projects, scope));
    }

    if permission == Permission::TelemetryRead && source.is_some() {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if permission == Permission::RawRead && (source.is_none() || projects.len() != 1) {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let scope = state
        .backends
        .auth
        .authorize(caller, org, &projects, permission)
        .await?;
    Ok((org, projects, scope))
}

fn forbid_elevation_header(headers: &HeaderMap, op: OperationKind) -> Result<(), HttpFault> {
    let _ = extract_elevation_header(headers, op).map_err(HttpFault::from)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Health Handler (`D7.1-15`, `R-46`)
// ---------------------------------------------------------------------------

async fn handle_readyz(State(state): State<AppState>) -> Response {
    let report = state.backends.health.readiness().await.normalized();
    let status = if report.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mut resp = json_resp(status, &report);
    if !report.ready {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    resp
}

// ---------------------------------------------------------------------------
// Auth / Session / OIDC / Tokens / Restore / Control / Capabilities Handlers
// ---------------------------------------------------------------------------

async fn handle_bootstrap(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if !check_same_origin(
        req.method(),
        req.headers(),
        req.uri().authority().map(|a| a.as_str()),
    ) {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(Cause::Forbidden),
        );
    }
    let body = match decode_json_body::<BootstrapRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state.backends.auth.bootstrap(ctx, body).await {
        Ok(issued) => session_issue_response(&state, &issued),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_login(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if !check_same_origin(
        req.method(),
        req.headers(),
        req.uri().authority().map(|a| a.as_str()),
    ) {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(Cause::Forbidden),
        );
    }
    let old_cookie = extract_cookie(req.headers(), &state.config.session_cookie_name);
    let body = match decode_json_body::<LoginRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state.backends.auth.login(ctx, body).await {
        Ok(issued) => {
            if let Some(old) = old_cookie
                && let Ok(old_caller) = state.backends.auth.authenticate_session(&old).await
            {
                let _ = state.backends.auth.logout(&old_caller, &old).await;
            }
            session_issue_response(&state, &issued)
        }
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_get_session(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    let Some(raw_cookie) = extract_cookie(req.headers(), &state.config.session_cookie_name) else {
        return fault_resp(
            &state,
            OperationKind::Api,
            req_id,
            HttpFault::from(Cause::Unauthenticated),
        );
    };
    let caller = match state.backends.auth.authenticate_session(&raw_cookie).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state.backends.auth.get_session(&caller).await {
        Ok(view) => json_resp(StatusCode::OK, &view),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_logout(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, req_id, e);
    }
    let (caller, raw_cookie) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
        };
    match state.backends.auth.logout(&caller, &raw_cookie).await {
        Ok(()) => {
            let mut resp = json_resp(StatusCode::OK, &serde_json::json!({}));
            clear_session_cookie_header(resp.headers_mut(), &state.config.session_cookie_name);
            resp
        }
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_reauthenticate(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, raw_cookie) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<ReauthRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state
        .backends
        .auth
        .reauthenticate(ctx, &caller, &raw_cookie, body)
        .await
    {
        Ok(issued) => session_issue_response(&state, &issued),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_totp_start(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
        };
    match state.backends.auth.totp_start(&caller).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_totp_confirm(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
        };
    let body = match decode_json_body::<TotpConfirmRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state.backends.auth.totp_confirm(&caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_elevation(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, ctx.request_id, e);
    }
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<ElevationRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    if let Err(e) = validate_ui_bounded_text(&body.reason, 512, false) {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(e),
        );
    }
    match state.backends.auth.elevate(ctx, &caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_oidc_start(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if !check_same_origin(
        req.method(),
        req.headers(),
        req.uri().authority().map(|a| a.as_str()),
    ) {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(Cause::Forbidden),
        );
    }
    let raw = match read_body_limited(req.into_body(), MAX_API_JSON_BYTES).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    let body: OidcStartRequest = if raw.is_empty() {
        OidcStartRequest::default()
    } else {
        match sp_model::canonicalize(&raw)
            .ok()
            .and_then(|c| serde_json::from_slice(&c).ok())
        {
            Some(v) => v,
            None => {
                return fault_resp(
                    &state,
                    OperationKind::Api,
                    ctx.request_id,
                    HttpFault::from(Cause::Invalid(InvalidReason::Json)),
                );
            }
        }
    };
    let binding = crate::middleware::generate_request_id().to_string();
    match state.backends.auth.oidc_start(ctx, body, &binding).await {
        Ok(started) => {
            let mut resp = json_resp(StatusCode::OK, &started);
            let cookie = format!(
                "{OIDC_BINDING_COOKIE}={binding}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=300"
            );
            if let Ok(hv) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().append(header::SET_COOKIE, hv);
            }
            resp
        }
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

/// Parses an HTTP `Accept` header per RFC 9110 and returns `true` only when `text/html` is
/// explicitly listed with a valid positive quality factor (`0 < q <= 1`).
fn accepts_html(value: &str) -> bool {
    for item in value.split(',') {
        let mut parts = item.split(';');
        let Some(media) = parts.next().map(str::trim) else {
            continue;
        };
        if !media.eq_ignore_ascii_case("text/html") {
            continue;
        }
        let mut positive = true;
        let mut valid = true;
        for param in parts {
            let trimmed = param.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                valid = false;
                break;
            };
            if k.trim().eq_ignore_ascii_case("q") {
                match v.trim().parse::<f64>() {
                    Ok(q) if q.is_finite() && q > 0.0 && q <= 1.0 => positive = true,
                    _ => {
                        positive = false;
                        break;
                    }
                }
            }
        }
        if valid && positive {
            return true;
        }
    }
    false
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes an `application/x-www-form-urlencoded` query component (`%XX` and `+` -> `' '`).
fn percent_decode_query_value(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

async fn handle_oidc_callback(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let binding = extract_cookie(req.headers(), OIDC_BINDING_COOKIE).unwrap_or_default();
    let old_cookie = extract_cookie(req.headers(), &state.config.session_cookie_name);
    let wants_html = req
        .headers()
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(accepts_html);

    let mut state_param = String::new();
    let mut code_param = String::new();
    let mut malformed_query = false;
    if let Some(q) = req.uri().query() {
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                if k == "state" {
                    match percent_decode_query_value(v) {
                        Some(decoded) => state_param = decoded,
                        None => malformed_query = true,
                    }
                } else if k == "code" {
                    match percent_decode_query_value(v) {
                        Some(decoded) => code_param = decoded,
                        None => malformed_query = true,
                    }
                }
            }
        }
    }

    let result = if malformed_query {
        Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)))
    } else {
        state
            .backends
            .auth
            .oidc_callback(ctx, &state_param, &code_param, &binding)
            .await
    };

    let clear_oidc =
        format!("{OIDC_BINDING_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");

    if wants_html {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        if let Ok(hv) = HeaderValue::from_str(&clear_oidc) {
            headers.append(header::SET_COOKIE, hv);
        }
        let target = match result {
            Ok(issued) => {
                if let Some(old) = old_cookie
                    && let Ok(old_caller) = state.backends.auth.authenticate_session(&old).await
                {
                    let _ = state.backends.auth.logout(&old_caller, &old).await;
                }
                set_session_cookie_header(
                    &mut headers,
                    &state.config.session_cookie_name,
                    &issued.session_cookie_value,
                    issued.max_age_secs,
                );
                "/"
            }
            Err(_) => "/?auth=failed",
        };
        headers.insert(header::LOCATION, HeaderValue::from_static(target));
        return (StatusCode::SEE_OTHER, headers).into_response();
    }

    let mut resp = match result {
        Ok(issued) => {
            if let Some(old) = old_cookie
                && let Ok(old_caller) = state.backends.auth.authenticate_session(&old).await
            {
                let _ = state.backends.auth.logout(&old_caller, &old).await;
            }
            session_issue_response(&state, &issued)
        }
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    if let Ok(hv) = HeaderValue::from_str(&clear_oidc) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

async fn handle_token_issue(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<TokenIssueRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state.backends.auth.issue_token(ctx, &caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_token_revoke(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<TokenRevokeRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state.backends.auth.revoke_token(ctx, &caller, body).await {
        Ok(()) => json_resp(StatusCode::OK, &serde_json::json!({})),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_token_list(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
        };
    let body = match decode_json_body::<TokenListRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state.backends.auth.list_tokens(&caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_restore_items(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
        };
    if let Err(e) = decode_json_body::<RestoreItemsRequest>(req.into_body()).await {
        return fault_resp(&state, OperationKind::Api, req_id, e);
    }
    match state.backends.auth.restore_items(&caller).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_restore_reconcile(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<RestoreReconcileRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    if body.kind.is_empty() {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    match state
        .backends
        .auth
        .restore_reconcile(ctx, &caller, body)
        .await
    {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_control_authorize(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, req_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    let body = match decode_json_body::<ControlAuthorizeRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state.backends.auth.control_authorize(&caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_capabilities(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, req_id, e);
    }
    let caller = match auth_read_dual(&state, req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    let parsed = match parse_capabilities_query(req.uri().query()) {
        Ok(q) => q,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state.backends.auth.capabilities(&caller, parsed).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

fn parse_capabilities_query(raw: Option<&str>) -> Result<CapabilitiesQuery, HttpFault> {
    let query = raw.ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
    let mut map = BTreeMap::<&str, &str>::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        };
        if !matches!(k, "org" | "project" | "permission" | "elevation" | "source")
            || map.insert(k, v).is_some()
        {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }
    let org = parse_id(
        map.get("org")
            .copied()
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Id)))?,
    )?;
    let project = parse_id(
        map.get("project")
            .copied()
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Id)))?,
    )?;
    let permission = parse_query_permission(map.get("permission").copied())?;
    let elevation = match map.get("elevation").copied() {
        Some(v) if !v.is_empty() => Some(parse_id(v)?),
        _ => None,
    };
    let source = match map.get("source").copied() {
        Some(v) if !v.is_empty() => Some(parse_id(v)?),
        _ => None,
    };
    Ok(CapabilitiesQuery {
        org,
        project,
        permission,
        elevation,
        source,
    })
}

// ---------------------------------------------------------------------------
// Admin / Deletions / Holds / Scrape / Upgrade Handlers (`C11-1`, `O47-1`)
// ---------------------------------------------------------------------------

async fn handle_admin_commands(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, ctx.request_id, e);
    }
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<AdminCommandRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    if let Some(ref reason) = body.reason
        && let Err(e) = validate_ui_bounded_text(reason, 512, false)
    {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(e),
        );
    }
    match state.backends.admin.admin_command(ctx, &caller, body).await {
        Ok(v) => {
            let status = if v.phase == "fencing" {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            json_resp(status, &v)
        }
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_admin_read(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, req_id, e);
    }
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
        };
    let body = match decode_json_body::<AdminReadRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state.backends.admin.admin_read(&caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_create_deletion(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<DeletionCreateRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    if let Err(e) = validate_ui_bounded_text(&body.reason, 512, false) {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(e),
        );
    }
    match state
        .backends
        .admin
        .create_deletion(ctx, &caller, body)
        .await
    {
        Ok(v) => json_resp(StatusCode::ACCEPTED, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_resume_deletion(
    State(state): State<AppState>,
    Path(operation): Path<String>,
    req: Request<Body>,
) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let op_id = match parse_id(&operation) {
        Ok(id) => id,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    let body = match decode_json_body::<DeletionResumeRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state
        .backends
        .admin
        .resume_deletion(ctx, &caller, op_id, body)
        .await
    {
        Ok(v) => json_resp(StatusCode::ACCEPTED, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_create_hold(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<HoldCreateRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state.backends.admin.create_hold(ctx, &caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_release_hold(
    State(state): State<AppState>,
    Path(hold): Path<String>,
    req: Request<Body>,
) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let hold_id = match parse_id(&hold) {
        Ok(id) => id,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    let body = match decode_json_body::<HoldReleaseRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state
        .backends
        .admin
        .release_hold(ctx, &caller, hold_id, body)
        .await
    {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_scrape_targets(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    let caller = match auth_read_dual(&state, req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state.backends.admin.scrape_targets(&caller).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_contract_indexes(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<ContractIndexesRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state
        .backends
        .admin
        .upgrade_contract_indexes(ctx, &caller, body)
        .await
    {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

// ---------------------------------------------------------------------------
// Ingest / Sources / Quotas / Operations / Adapters Handlers
// ---------------------------------------------------------------------------

async fn handle_ingest_preflight(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    let origin = match validate_ingest_preflight(req.headers()) {
        Ok(o) => o,
        Err(f) => return fault_resp(&state, OperationKind::Ingest, req_id, HttpFault::from(f)),
    };
    match state.backends.ingest.allows_browser_origin(&origin).await {
        Ok(true) => build_ingest_preflight_response(&origin),
        Ok(false) => fault_resp(
            &state,
            OperationKind::Ingest,
            req_id,
            HttpFault::from(Cause::Forbidden),
        ),
        Err(e) => fault_resp(&state, OperationKind::Ingest, req_id, e),
    }
}

async fn handle_ingest_batches(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let auth = match parse_ingest_auth(req.headers()) {
        Ok(a) => a,
        Err(f) => {
            return fault_resp(
                &state,
                OperationKind::Ingest,
                ctx.request_id,
                HttpFault::from(f),
            );
        }
    };
    let cors_origin = match &auth {
        crate::middleware::IngestAuthHeader::Browser { origin, .. } => Some(origin.clone()),
        crate::middleware::IngestAuthHeader::Private { .. } => None,
    };
    if let Some(ref origin) = cors_origin {
        match state.backends.ingest.allows_browser_origin(origin).await {
            Ok(true) => {}
            Ok(false) => {
                return fault_resp(
                    &state,
                    OperationKind::Ingest,
                    ctx.request_id,
                    HttpFault::from(Cause::Forbidden),
                );
            }
            Err(e) => return fault_resp(&state, OperationKind::Ingest, ctx.request_id, e),
        }
    }

    // Validate Content-Encoding strictly (`D6-9`, `P-ingest-9`: duplicate or unsupported encoding -> 415).
    let ce_count = req
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .count();
    let content_encoding = if ce_count > 1 {
        let mut resp = fault_resp(
            &state,
            OperationKind::Ingest,
            ctx.request_id,
            HttpFault::UnsupportedMediaType,
        );
        if let Some(ref origin) = cors_origin {
            apply_ingest_cors_headers(resp.headers_mut(), origin);
        }
        return resp;
    } else {
        match req.headers().get(header::CONTENT_ENCODING) {
            None => None,
            Some(v) => match v.to_str() {
                Ok(s) if s.is_empty() || s.eq_ignore_ascii_case("identity") => None,
                Ok(s) if s.eq_ignore_ascii_case("gzip") => Some("gzip".to_owned()),
                _ => {
                    let mut resp = fault_resp(
                        &state,
                        OperationKind::Ingest,
                        ctx.request_id,
                        HttpFault::UnsupportedMediaType,
                    );
                    if let Some(ref origin) = cors_origin {
                        apply_ingest_cors_headers(resp.headers_mut(), origin);
                    }
                    return resp;
                }
            },
        }
    };

    // Validate Content-Type if present (single application/json only -> 415 otherwise).
    let ct_count = req.headers().get_all(header::CONTENT_TYPE).iter().count();
    if ct_count > 1 {
        let mut resp = fault_resp(
            &state,
            OperationKind::Ingest,
            ctx.request_id,
            HttpFault::UnsupportedMediaType,
        );
        if let Some(ref origin) = cors_origin {
            apply_ingest_cors_headers(resp.headers_mut(), origin);
        }
        return resp;
    }
    if let Some(ct) = req.headers().get(header::CONTENT_TYPE) {
        let valid_ct = ct
            .to_str()
            .ok()
            .and_then(|s| s.split(';').next())
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));
        if !valid_ct {
            let mut resp = fault_resp(
                &state,
                OperationKind::Ingest,
                ctx.request_id,
                HttpFault::UnsupportedMediaType,
            );
            if let Some(ref origin) = cors_origin {
                apply_ingest_cors_headers(resp.headers_mut(), origin);
            }
            return resp;
        }
    }

    let max_bytes = if content_encoding.as_deref() == Some("gzip") {
        MAX_INGEST_COMPRESSED_BYTES
    } else {
        MAX_INGEST_EXPANDED_BYTES
    };
    let raw = match read_body_limited(req.into_body(), max_bytes).await {
        Ok(b) => b,
        Err(e) => {
            let mut resp = fault_resp(&state, OperationKind::Ingest, ctx.request_id, e);
            if let Some(ref origin) = cors_origin {
                apply_ingest_cors_headers(resp.headers_mut(), origin);
            }
            return resp;
        }
    };

    let mut resp = match state
        .backends
        .ingest
        .admit_batch(ctx, auth, content_encoding, raw)
        .await
    {
        Ok(ok) => {
            let mut r = json_resp(StatusCode::OK, &ok.body);
            if let Ok(v) = HeaderValue::from_str(&ok.batch_id.to_string()) {
                r.headers_mut().insert(HEADER_INGEST_RECEIPT, v);
            }
            let cursor_str = format!("{}:{}", ok.cursor.group, ok.cursor.index);
            if let Ok(v) = HeaderValue::from_str(&cursor_str) {
                r.headers_mut().insert(HEADER_INGEST_CURSOR, v);
            }
            r
        }
        Err(e) => fault_resp(&state, OperationKind::Ingest, ctx.request_id, e),
    };
    if let Some(ref origin) = cors_origin {
        apply_ingest_cors_headers(resp.headers_mut(), origin);
    }
    resp
}

async fn handle_ingest_receipts(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let auth = match parse_ingest_auth(req.headers()) {
        Ok(a) => a,
        Err(f) => {
            return fault_resp(
                &state,
                OperationKind::Ingest,
                ctx.request_id,
                HttpFault::from(f),
            );
        }
    };
    let cors_origin = match &auth {
        crate::middleware::IngestAuthHeader::Browser { origin, .. } => Some(origin.clone()),
        crate::middleware::IngestAuthHeader::Private { .. } => None,
    };
    if let Some(ref origin) = cors_origin {
        match state.backends.ingest.allows_browser_origin(origin).await {
            Ok(true) => {}
            Ok(false) => {
                return fault_resp(
                    &state,
                    OperationKind::Ingest,
                    ctx.request_id,
                    HttpFault::from(Cause::Forbidden),
                );
            }
            Err(e) => return fault_resp(&state, OperationKind::Ingest, ctx.request_id, e),
        }
    }
    // Receipts lookup accepts uncompressed application/json only (`P-ingest-9`).
    let ce_invalid = req
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .count()
        > 1
        || req
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| {
                !v.to_str()
                    .is_ok_and(|s| s.is_empty() || s.eq_ignore_ascii_case("identity"))
            });
    let ct_invalid = req.headers().get_all(header::CONTENT_TYPE).iter().count() > 1
        || req.headers().get(header::CONTENT_TYPE).is_some_and(|ct| {
            !ct.to_str()
                .ok()
                .and_then(|s| s.split(';').next())
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        });
    if ce_invalid || ct_invalid {
        let mut resp = fault_resp(
            &state,
            OperationKind::Ingest,
            ctx.request_id,
            HttpFault::UnsupportedMediaType,
        );
        if let Some(ref origin) = cors_origin {
            apply_ingest_cors_headers(resp.headers_mut(), origin);
        }
        return resp;
    }
    let raw = match read_body_limited(req.into_body(), MAX_API_JSON_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            let mut resp = fault_resp(&state, OperationKind::Ingest, ctx.request_id, e);
            if let Some(ref origin) = cors_origin {
                apply_ingest_cors_headers(resp.headers_mut(), origin);
            }
            return resp;
        }
    };
    let mut resp = match state.backends.ingest.lookup_receipt(ctx, auth, raw).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Ingest, ctx.request_id, e),
    };
    if let Some(ref origin) = cors_origin {
        apply_ingest_cors_headers(resp.headers_mut(), origin);
    }
    resp
}

async fn handle_ingest_source(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let auth = match parse_ingest_auth(req.headers()) {
        Ok(a) => a,
        Err(f) => {
            return fault_resp(
                &state,
                OperationKind::Ingest,
                ctx.request_id,
                HttpFault::from(f),
            );
        }
    };
    let cors_origin = match &auth {
        crate::middleware::IngestAuthHeader::Browser { origin, .. } => Some(origin.clone()),
        crate::middleware::IngestAuthHeader::Private { .. } => None,
    };
    if let Some(ref origin) = cors_origin {
        match state.backends.ingest.allows_browser_origin(origin).await {
            Ok(true) => {}
            Ok(false) => {
                return fault_resp(
                    &state,
                    OperationKind::Ingest,
                    ctx.request_id,
                    HttpFault::from(Cause::Forbidden),
                );
            }
            Err(e) => return fault_resp(&state, OperationKind::Ingest, ctx.request_id, e),
        }
    }
    let mut resp = match state.backends.ingest.source_policy(ctx, auth).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Ingest, ctx.request_id, e),
    };
    if let Some(ref origin) = cors_origin {
        apply_ingest_cors_headers(resp.headers_mut(), origin);
    }
    resp
}

async fn handle_onboard_source(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<SourceOnboardRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state
        .backends
        .ingest
        .onboard_source(ctx, &caller, body)
        .await
    {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_change_source_policy(
    State(state): State<AppState>,
    req: Request<Body>,
) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<SourcePolicyChangeRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state
        .backends
        .ingest
        .change_source_policy(ctx, &caller, body)
        .await
    {
        Ok(v) => json_resp(StatusCode::ACCEPTED, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_revoke_source(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<SourceRevokeRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state
        .backends
        .ingest
        .revoke_source(ctx, &caller, body)
        .await
    {
        Ok(v) => json_resp(StatusCode::ACCEPTED, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_set_quota(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    let (caller, _) =
        match auth_cookie_protected(&state, req.method(), req.uri(), req.headers()).await {
            Ok(pair) => pair,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    let body = match decode_json_body::<QuotaChangeRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state.backends.ingest.set_quota(ctx, &caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_get_operation(
    State(state): State<AppState>,
    Path(id_raw): Path<String>,
    req: Request<Body>,
) -> Response {
    let req_id = req_id_from_ext(&req);
    let caller = match auth_read_dual(&state, req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    let op_id = match parse_id(&id_raw) {
        Ok(id) => id,
        Err(_) => {
            return fault_resp(
                &state,
                OperationKind::Api,
                req_id,
                HttpFault::from(Cause::NotFound),
            );
        }
    };
    let org = match parse_optional_org_query(req.uri().query()) {
        Ok(o) => o,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state
        .backends
        .ingest
        .get_operation(&caller, op_id, org)
        .await
    {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

fn parse_optional_org_query(raw: Option<&str>) -> Result<Option<Id>, HttpFault> {
    let Some(q) = raw else {
        return Ok(None);
    };
    if q.is_empty() {
        return Ok(None);
    }
    let Some((k, v)) = q.split_once('=') else {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    };
    if k != "org" || v.contains('&') {
        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    parse_id(v)
        .map(Some)
        .map_err(|_| HttpFault::from(Cause::NotFound))
}

async fn handle_adapter_prometheus(State(state): State<AppState>, req: Request<Body>) -> Response {
    handle_adapter(state, AdapterKind::PrometheusWrite, req).await
}

async fn handle_adapter_loki(State(state): State<AppState>, req: Request<Body>) -> Response {
    handle_adapter(state, AdapterKind::LokiPush, req).await
}

async fn handle_adapter_conditions(State(state): State<AppState>, req: Request<Body>) -> Response {
    handle_adapter(state, AdapterKind::Conditions, req).await
}

async fn handle_adapter(state: AppState, adapter: AdapterKind, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    // Input adapters are server-side bearer-only bridges: Origin, X-Soundpost-Source, and Cookie deny (403).
    let auth = match parse_adapter_auth(req.headers()) {
        Ok(a) => a,
        Err(f) => {
            return fault_resp(
                &state,
                OperationKind::Ingest,
                ctx.request_id,
                HttpFault::from(f),
            );
        }
    };
    if req.headers().get_all(header::CONTENT_TYPE).iter().count() > 1
        || req
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .count()
            > 1
    {
        return fault_resp(
            &state,
            OperationKind::Ingest,
            ctx.request_id,
            HttpFault::UnsupportedMediaType,
        );
    }
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let ce = req
        .headers()
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let is_compressed = ce
        .as_deref()
        .is_some_and(|enc| !enc.is_empty() && !enc.eq_ignore_ascii_case("identity"));
    let max_bytes = if is_compressed {
        MAX_INGEST_COMPRESSED_BYTES
    } else {
        MAX_INGEST_EXPANDED_BYTES
    };
    let raw = match read_body_limited(req.into_body(), max_bytes).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Ingest, ctx.request_id, e),
    };
    match state
        .backends
        .ingest
        .ingest_adapter(ctx, adapter, auth, ct, ce, raw)
        .await
    {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Ingest, ctx.request_id, e),
    }
}

// ---------------------------------------------------------------------------
// Live SSE Handlers (`C05-10`, `C06-3`, `R-25`)
// ---------------------------------------------------------------------------

async fn handle_live_tickets(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Live) {
        return fault_resp(&state, OperationKind::Live, req_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Live, req_id, e),
    };
    let sess_digest = live_session_digest(&state, req.headers());
    let body = match decode_json_body::<LiveTicketRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Live, req_id, e),
    };
    if body.elevation.is_some() {
        return fault_resp(
            &state,
            OperationKind::Live,
            req_id,
            HttpFault::from(Cause::Forbidden),
        );
    }
    match state
        .backends
        .live
        .create_ticket(&caller, &sess_digest, body)
        .await
    {
        Ok(ticket) => json_resp(StatusCode::OK, &ticket),
        Err(e) => fault_resp(&state, OperationKind::Live, req_id, e),
    }
}

async fn handle_live_head() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::ALLOW, HeaderValue::from_static("GET"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (StatusCode::METHOD_NOT_ALLOWED, headers).into_response()
}

async fn handle_live_stream(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Live) {
        return fault_resp(&state, OperationKind::Live, req_id, e);
    }
    let caller = match auth_read_dual(&state, req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Live, req_id, e),
    };
    let (ticket_id, last_event_id) = match parse_live_params(req.uri().query(), req.headers()) {
        Ok(p) => p,
        Err(f) => return fault_resp(&state, OperationKind::Live, req_id, HttpFault::from(f)),
    };
    let sess_digest = live_session_digest(&state, req.headers());
    let stream = match state
        .backends
        .live
        .open_feed(&caller, &sess_digest, ticket_id, last_event_id)
        .await
    {
        Ok(s) => s,
        Err(e) => return fault_resp(&state, OperationKind::Live, req_id, e),
    };
    let replay_buf = state.replay_buffer_for(ticket_id);
    build_sse_response(
        stream,
        last_event_id,
        Some(replay_buf),
        state.config.clock.clone(),
        state.config.live_sse,
    )
}

// ---------------------------------------------------------------------------
// Phase 4 Query & Rules Handlers (`C06-2`, `D8-6`, `O64-1`, `R-48`)
// ---------------------------------------------------------------------------

async fn handle_query(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if req.uri().query().is_some() {
        return fault_resp(
            &state,
            OperationKind::Query,
            req_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let headers = req.headers().clone();
    let body = match decode_json_body::<QueryRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let (org, projects, scope) = match resolve_query_scope(
        &state,
        &headers,
        &caller,
        &body.org,
        &body.projects,
        body.permission.as_deref(),
        body.elevation.as_deref(),
        body.source.as_deref(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let verified_cursor = if let Some(ref raw_cursor) = body.cursor {
        let del_gen = match state.backends.auth.org_delete_generation(org).await {
            Ok(g) => g,
            Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
        };
        let binding = CursorBinding::from_scope(&scope, &projects, del_gen, "query");
        match verify_cursor(
            &state.config.cursor_key,
            raw_cursor,
            &binding,
            state.config.clock.now_wall(),
        ) {
            Ok(c) => Some(c),
            Err(f) => return fault_resp(&state, OperationKind::Query, req_id, HttpFault::from(f)),
        }
    } else {
        None
    };

    let res = match state
        .backends
        .query
        .query(&scope, body, verified_cursor)
        .await
    {
        Ok(r) => r,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    if scope.is_elevated()
        && let Err(e) = state
            .backends
            .auth
            .commit_elevated_read(&scope, "query.read", &projects, req_id)
            .await
    {
        return fault_resp(&state, OperationKind::Query, req_id, e);
    }
    json_resp(StatusCode::OK, &res)
}

async fn handle_query_format(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if req.uri().query().is_some() {
        return fault_resp(
            &state,
            OperationKind::Query,
            req_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let headers = req.headers().clone();
    let body = match decode_json_body::<QueryFormatRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let (_org, projects, scope) = match resolve_query_scope(
        &state,
        &headers,
        &caller,
        &body.org,
        &body.projects,
        body.permission.as_deref(),
        body.elevation.as_deref(),
        None,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let res = match state.backends.query.format(&scope, body).await {
        Ok(r) => r,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    if scope.is_elevated()
        && let Err(e) = state
            .backends
            .auth
            .commit_elevated_read(&scope, "query.format", &projects, req_id)
            .await
    {
        return fault_resp(&state, OperationKind::Query, req_id, e);
    }
    json_resp(StatusCode::OK, &res)
}

async fn handle_discover(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if req.uri().query().is_some() {
        return fault_resp(
            &state,
            OperationKind::Query,
            req_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let headers = req.headers().clone();
    let body = match decode_json_body::<DiscoverRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    if !matches!(
        body.kind.as_str(),
        "metric_names" | "label_names" | "label_values" | "templates" | "fields"
    ) {
        return fault_resp(
            &state,
            OperationKind::Query,
            req_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    let (org, projects, scope) = match resolve_query_scope(
        &state,
        &headers,
        &caller,
        &body.org,
        &body.projects,
        body.permission.as_deref(),
        body.elevation.as_deref(),
        body.source.as_deref(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let verified_cursor = if let Some(ref raw_cursor) = body.cursor {
        let del_gen = match state.backends.auth.org_delete_generation(org).await {
            Ok(g) => g,
            Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
        };
        let binding = CursorBinding::from_scope(&scope, &projects, del_gen, "discover");
        match verify_cursor(
            &state.config.cursor_key,
            raw_cursor,
            &binding,
            state.config.clock.now_wall(),
        ) {
            Ok(c) => Some(c),
            Err(f) => return fault_resp(&state, OperationKind::Query, req_id, HttpFault::from(f)),
        }
    } else {
        None
    };

    let res = match state
        .backends
        .query
        .discover(&scope, body, verified_cursor)
        .await
    {
        Ok(r) => r,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    if scope.is_elevated()
        && let Err(e) = state
            .backends
            .auth
            .commit_elevated_read(&scope, "query.discover", &projects, req_id)
            .await
    {
        return fault_resp(&state, OperationKind::Query, req_id, e);
    }
    json_resp(StatusCode::OK, &res)
}

async fn handle_exemplars(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if req.uri().query().is_some() {
        return fault_resp(
            &state,
            OperationKind::Query,
            req_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let headers = req.headers().clone();
    let body = match decode_json_body::<ExemplarsRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let (_org, projects, scope) = match resolve_query_scope(
        &state,
        &headers,
        &caller,
        &body.org,
        &body.projects,
        body.permission.as_deref(),
        body.elevation.as_deref(),
        None,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    let res = match state.backends.query.exemplars(&scope, body).await {
        Ok(r) => r,
        Err(e) => return fault_resp(&state, OperationKind::Query, req_id, e),
    };
    if scope.is_elevated()
        && let Err(e) = state
            .backends
            .auth
            .commit_elevated_read(&scope, "query.exemplars", &projects, req_id)
            .await
    {
        return fault_resp(&state, OperationKind::Query, req_id, e);
    }
    json_resp(StatusCode::OK, &res)
}

async fn handle_query_profiles(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, req_id, e);
    }
    let caller = match auth_read_dual(&state, req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state.backends.query.profiles(&caller).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_saved_views(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, req_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    let body = match decode_json_body::<SavedViewsRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    // C11-5: saved query text requires explicit user save action and UI-safe bounded name.
    if body.action == "save" {
        if !body.explicit_save && body.command_id.is_none() {
            return fault_resp(
                &state,
                OperationKind::Api,
                req_id,
                HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
            );
        }
        let Some(ref name) = body.name else {
            return fault_resp(
                &state,
                OperationKind::Api,
                req_id,
                HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
            );
        };
        if let Err(e) = validate_ui_bounded_text(name, 128, false) {
            return fault_resp(&state, OperationKind::Api, req_id, HttpFault::from(e));
        }
    }
    match state.backends.query.saved_views(&caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_rules(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, ctx.request_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    let body = match decode_json_body::<RulesRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    match state.backends.rules.handle_rules(ctx, &caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

// ---------------------------------------------------------------------------
// Phase 5 Workflow, Artifacts, and Console Handlers (`C11-2`, `O13-1`, `R-48`)
// ---------------------------------------------------------------------------

async fn handle_investigate(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, req_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    let body = match decode_json_body::<InvestigateRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(HttpFault::Model(f)) if f.code() == sp_model::Code::Invalid => {
            return fault_resp(
                &state,
                OperationKind::Api,
                req_id,
                HttpFault::BadRequest("invalid"),
            );
        }
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    if !matches!(
        body.kind.as_str(),
        "queue"
            | "service"
            | "release"
            | "incident"
            | "issue"
            | "trace"
            | "job"
            | "replay"
            | "profile"
    ) {
        return fault_resp(
            &state,
            OperationKind::Api,
            req_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    match state.backends.workflow.investigate(&caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

/// Strictly demand-driven (zero-prefetch) HTTP body wrapper over [`ByteChunkStream`].
///
/// The background pull task NEVER calls `stream.next_chunk()` until `poll_frame` explicitly
/// delivers a one-shot demand token, ensuring per-chunk revocation/deletion fences
/// (`P-artifacts-3`, `P-replay-6`, `D4-7`) are evaluated at the exact instant each frame is
/// pulled for transmission and NEVER defeated by pre-buffered chunks.
struct PullStreamBody {
    req_tx: mpsc::Sender<oneshot::Sender<Result<Option<Bytes>, std::io::Error>>>,
    pending: Option<oneshot::Receiver<Result<Option<Bytes>, std::io::Error>>>,
    done: bool,
}

impl HttpBody for PullStreamBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        loop {
            if self.pending.is_none() {
                let (reply_tx, reply_rx) = oneshot::channel();
                match self.req_tx.try_send(reply_tx) {
                    Ok(()) => {
                        self.pending = Some(reply_rx);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.done = true;
                        return Poll::Ready(None);
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
            }
            let Some(rx) = self.pending.as_mut() else {
                self.done = true;
                return Poll::Ready(None);
            };
            match Pin::new(rx).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Ok(Some(chunk)))) => {
                    self.pending = None;
                    if chunk.is_empty() {
                        continue;
                    }
                    return Poll::Ready(Some(Ok(Frame::data(chunk))));
                }
                Poll::Ready(Ok(Ok(None))) => {
                    self.pending = None;
                    self.done = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(Ok(Err(err))) => {
                    self.pending = None;
                    self.done = true;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Err(_)) => {
                    self.pending = None;
                    self.done = true;
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "stream_aborted",
                    ))));
                }
            }
        }
    }
}

fn spawn_chunk_stream_body(mut stream: Box<dyn ByteChunkStream>) -> Body {
    let (req_tx, mut req_rx) =
        mpsc::channel::<oneshot::Sender<Result<Option<Bytes>, std::io::Error>>>(1);
    tokio::spawn(async move {
        while let Some(reply_tx) = req_rx.recv().await {
            let item = match stream.next_chunk().await {
                Ok(Some(chunk)) => Ok(Some(chunk)),
                Ok(None) => Ok(None),
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "stream_aborted",
                )),
            };
            let terminal = !matches!(item, Ok(Some(_)));
            let _ = reply_tx.send(item);
            if terminal {
                break;
            }
        }
    });
    Body::new(PullStreamBody {
        req_tx,
        pending: None,
        done: false,
    })
}

fn artifact_download_response(dl: ArtifactDownloadResponse) -> Response {
    let mut headers = HeaderMap::new();
    let ct = HeaderValue::from_str(&dl.content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/json"));
    headers.insert(header::CONTENT_TYPE, ct);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(etag) = HeaderValue::from_str(&dl.etag) {
        headers.insert(header::ETAG, etag);
    }
    if let Ok(disp) = HeaderValue::from_str(&dl.content_disposition) {
        headers.insert(header::CONTENT_DISPOSITION, disp);
    }
    if let Ok(len) = HeaderValue::from_str(&dl.content_length.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len);
    }
    (StatusCode::OK, headers, spawn_chunk_stream_body(dl.stream)).into_response()
}

fn ndjson_stream_response(stream: Box<dyn ByteChunkStream>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    (StatusCode::OK, headers, spawn_chunk_stream_body(stream)).into_response()
}

async fn handle_actions(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, ctx.request_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    let body = match decode_json_body::<ActionRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    if let Err(e) = validate_ui_bounded_text(&body.reason, 512, true) {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(e),
        );
    }
    match state.backends.workflow.action(ctx, &caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_policies(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, ctx.request_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    let body = match decode_json_body::<PolicyMutationRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    if body.operation.as_deref() != Some("read")
        && let Err(e) = validate_ui_bounded_text(&body.reason, 512, false)
    {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(e),
        );
    }
    match state.backends.workflow.policies(ctx, &caller, body).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    }
}

async fn handle_exports(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Export) {
        return fault_resp(&state, OperationKind::Export, ctx.request_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Export, ctx.request_id, e),
    };
    let body = match decode_json_body::<ExportRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Export, ctx.request_id, e),
    };
    // C11-5: exports use approved safe templates only.
    if let Some(ref tpl) = body.template
        && !SAFE_EXPORT_TEMPLATES.contains(&tpl.as_str())
    {
        return fault_resp(
            &state,
            OperationKind::Export,
            ctx.request_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    let is_download = body.operation.as_deref() == Some("download") || body.kind == "download";
    if is_download {
        return match state
            .backends
            .workflow
            .download_export(ctx, &caller, body)
            .await
        {
            Ok(stream) => ndjson_stream_response(stream),
            Err(e) => fault_resp(&state, OperationKind::Export, ctx.request_id, e),
        };
    }
    let is_create_op = body.operation.as_deref() == Some("create");
    match state.backends.workflow.exports(ctx, &caller, body).await {
        Ok(v) => {
            let status = if is_create_op {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            json_resp(status, &v)
        }
        Err(e) => fault_resp(&state, OperationKind::Export, ctx.request_id, e),
    }
}

async fn handle_lifecycle_operation(
    State(state): State<AppState>,
    Path(id_raw): Path<String>,
    req: Request<Body>,
) -> Response {
    let req_id = req_id_from_ext(&req);
    let caller = match auth_read_dual(&state, req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    let op_id = match parse_id(&id_raw) {
        Ok(id) => id,
        Err(_) => {
            return fault_resp(
                &state,
                OperationKind::Api,
                req_id,
                HttpFault::from(Cause::NotFound),
            );
        }
    };
    let org = match parse_optional_org_query(req.uri().query()) {
        Ok(o) => o,
        Err(e) => return fault_resp(&state, OperationKind::Api, req_id, e),
    };
    match state
        .backends
        .workflow
        .lifecycle_operation(&caller, op_id, org)
        .await
    {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => fault_resp(&state, OperationKind::Api, req_id, e),
    }
}

async fn handle_replays_stream(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if req.uri().query().is_some() {
        return fault_resp(
            &state,
            OperationKind::Replay,
            ctx.request_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Replay) {
        return fault_resp(&state, OperationKind::Replay, ctx.request_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Replay, ctx.request_id, e),
    };
    let body = match decode_json_body::<ScopedEntityRequest>(req.into_body()).await {
        Ok(b) => b,
        Err(e) => return fault_resp(&state, OperationKind::Replay, ctx.request_id, e),
    };
    match state
        .backends
        .workflow
        .stream_replay(ctx, &caller, body)
        .await
    {
        Ok(ReplayStreamResponse::ProbeOk(v)) => json_resp(StatusCode::OK, &v),
        Ok(ReplayStreamResponse::Ndjson(stream)) => ndjson_stream_response(stream),
        Err(e) => fault_resp(&state, OperationKind::Replay, ctx.request_id, e),
    }
}

async fn handle_artifacts(State(state): State<AppState>, req: Request<Body>) -> Response {
    let ctx = auth_ctx_from_req(&state, &req);
    if req.uri().query().is_some() {
        return fault_resp(
            &state,
            OperationKind::Api,
            ctx.request_id,
            HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
        );
    }
    if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
        return fault_resp(&state, OperationKind::Api, ctx.request_id, e);
    }
    let caller = match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
        Ok(c) => c,
        Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
    };
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let media = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media == "application/json" {
        let body = match decode_json_body::<ArtifactReadRequest>(req.into_body()).await {
            Ok(b) => b,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
        return match state.backends.artifacts.read_artifact(&caller, body).await {
            Ok(dl) => artifact_download_response(dl),
            Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    }
    if media == "multipart/form-data" {
        let raw = match read_body_limited(req.into_body(), MAX_ARTIFACT_UPLOAD_BYTES + 65_536).await
        {
            Ok(b) => b,
            Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
        return match state
            .backends
            .artifacts
            .upload_artifact(ctx, &caller, ct, raw)
            .await
        {
            Ok(v) => json_resp(StatusCode::OK, &v),
            Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
        };
    }
    fault_resp(
        &state,
        OperationKind::Api,
        ctx.request_id,
        HttpFault::UnsupportedMediaType,
    )
}

fn wf_handler(
    route: &'static str,
) -> impl Fn(
    State<AppState>,
    Request<Body>,
) -> std::pin::Pin<Box<dyn core::future::Future<Output = Response> + Send>>
+ Clone
+ Send
+ Sync
+ 'static {
    move |State(state): State<AppState>, req: Request<Body>| {
        Box::pin(async move {
            let ctx = auth_ctx_from_req(&state, &req);
            if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
                return fault_resp(&state, OperationKind::Api, ctx.request_id, e);
            }
            let caller =
                match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
                    Ok(c) => c,
                    Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
                };
            let body = match decode_json_body::<ScopedEntityRequest>(req.into_body()).await {
                Ok(b) => b,
                Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
            };
            match state
                .backends
                .workflow
                .handle_workflow_route(ctx, route, &caller, body)
                .await
            {
                Ok(v) => json_resp(StatusCode::OK, &v),
                Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
            }
        })
    }
}

fn console_handler(
    route: &'static str,
) -> impl Fn(
    State<AppState>,
    Request<Body>,
) -> std::pin::Pin<Box<dyn core::future::Future<Output = Response> + Send>>
+ Clone
+ Send
+ Sync
+ 'static {
    move |State(state): State<AppState>, req: Request<Body>| {
        Box::pin(async move {
            let ctx = auth_ctx_from_req(&state, &req);
            if let Err(e) = forbid_elevation_header(req.headers(), OperationKind::Api) {
                return fault_resp(&state, OperationKind::Api, ctx.request_id, e);
            }
            let caller =
                match auth_mutation_dual(&state, req.method(), req.uri(), req.headers()).await {
                    Ok(c) => c,
                    Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
                };
            let body = match decode_json_body::<ScopedEntityRequest>(req.into_body()).await {
                Ok(b) => b,
                Err(e) => return fault_resp(&state, OperationKind::Api, ctx.request_id, e),
            };
            match state
                .backends
                .console
                .handle_console_route(ctx, route, &caller, body)
                .await
            {
                Ok(v) => json_resp(StatusCode::OK, &v),
                Err(e) => fault_resp(&state, OperationKind::Api, ctx.request_id, e),
            }
        })
    }
}

// ---------------------------------------------------------------------------
// UI Shell Fallback (`O33-1`)
// ---------------------------------------------------------------------------

async fn handle_ui_fallback(State(state): State<AppState>, req: Request<Body>) -> Response {
    let req_id = req_id_from_ext(&req);
    let path = req.uri().path();
    if path.starts_with("/api/") || path.starts_with("/ingest/") || path.starts_with("/adapters/") {
        return fault_resp(
            &state,
            OperationKind::Api,
            req_id,
            HttpFault::from(Cause::NotFound),
        );
    }
    if *req.method() != Method::GET {
        if !state.config.ui_bundle.is_known_ui_path(path) {
            return state.config.ui_bundle.serve_get(path);
        }
        let mut headers = HeaderMap::new();
        headers.insert(header::ALLOW, HeaderValue::from_static("GET"));
        return (StatusCode::METHOD_NOT_ALLOWED, headers).into_response();
    }
    state.config.ui_bundle.serve_get(path)
}
