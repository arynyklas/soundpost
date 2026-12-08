// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Soundpost HTTPS/TLS 1.3 API server, canonical fault table, SSE live delivery, and embedded UI
//! shell (Phase 3, Task 3.6).
//!
//! Covers obligations: `C03-4`, `C05-10`, `C06-2`, `C06-3`, `C11-1`, `C11-2`, `C11-5`, `D2-2`,
//! `D6-9`, `D6-10`, `D7.1-15`, `D8-6`, `O13-1`, `O33-1`, `O64-1`, `P-ingest-5`, `P-ingest-9`,
//! and `P-replay-8`, plus controller rulings `R-25`, `R-27`, `R-44`, `R-46`, `R-47`, and `R-48`.

pub mod backends;
pub mod cursor;
pub mod fault_table;
pub mod live_sse;
pub mod middleware;
pub mod routes;
pub mod tls;
pub mod uibundle;

pub use axum::Router;
pub use backends::{
    ActionRequest, AdapterKind, AdminBackend, AdminCommandKind, AdminCommandRequest,
    AdminCommandResponse, AdminReadKind, AdminReadRequest, ApiBackends, ArtifactDownloadResponse,
    ArtifactReadOp, ArtifactReadRequest, ArtifactsBackend, AuthBackend, AuthContext,
    BootstrapRequest, BoxFuture, ByteChunkStream, CallerIdentity, CapabilitiesQuery, Completeness,
    ConsoleBackend, ContractIndexesRequest, ControlAuthorizeRequest, ControlAuthorizeResponse,
    CursorDto, DeletionCreateRequest, DeletionMode, DeletionResumeRequest, DiscoverRequest,
    DiscoverResponse, ElevationRequest, ElevationResponse, ExemplarsRequest, ExportRequest,
    FeedRevalidator, HealthBackend, HoldCreateRequest, HoldReleaseRequest, IngestBackend,
    IngestBatchResponse, InvestigateRequest, LifecycleOperationView, LiveBackend, LiveFeedItem,
    LiveFeedStream, LiveTicketRequest, LiveTicketResponse, LoginRequest, OidcStartRequest,
    OidcStartResponse, PolicyMutationRequest, QueryBackend, QueryFormatRequest, QueryProjectResult,
    QueryRequest, QueryResponse, QuotaChangeRequest, ReadyzReport, ReauthRequest,
    ReplayStreamResponse, RestoreItemsRequest, RestorePendingView, RestoreReconcileRequest,
    RulesBackend, RulesRequest, SavedViewsRequest, ScopedEntityRequest, SessionIssueResponse,
    SessionView, SourceOnboardRequest, SourcePolicyChangeRequest, SourceRevokeRequest,
    StorageFeedAdapter, SystemClock, TokenIssueRequest, TokenListRequest, TokenRevokeRequest,
    TotpConfirmRequest, TotpConfirmResponse, TotpStartResponse, UnsupportedArtifactsBackend,
    UnsupportedConsoleBackend, UnsupportedQueryBackend, UnsupportedRulesBackend,
    UnsupportedWorkflowBackend, WorkflowBackend,
};
pub use bytes::Bytes;
pub use cursor::{
    CURSOR_MAX_TTL, CursorBinding, CursorKey, VerifiedCursor, issue_cursor, verify_cursor,
};
pub use fault_table::{
    FixedRetryAfter, HttpFault, HttpFaultMapping, LanguageFault, OperationKind, RetryAfterSource,
    RouteHint, STATUS_CLIENT_CLOSED, SeededRetryAfter, SourceRange, WireFaultEnvelope,
    is_safe_reason_code, map_fault, sanitize_reason_code,
};
pub use http::Method;
pub use live_sse::{
    DEFAULT_LIVE_WRITE_TIMEOUT, LiveReplayBuffer, LiveSseConfig, MAX_LIVE_POLL_INTERVAL,
    MAX_LIVE_REPLAY_WINDOW, ReplayOutcome, build_sse_response, format_sse_frame, parse_live_params,
};
pub use middleware::{
    API_CSP, ClientIp, HEADER_CSRF_COMPAT, HEADER_CSRF_PRIMARY, HEADER_ELEVATION,
    HEADER_INGEST_CURSOR, HEADER_INGEST_RECEIPT, HEADER_INGEST_SOURCE, HEADER_REQUEST_ID,
    HSTS_VALUE, INGEST_CORS_ALLOW_HEADERS, INGEST_CORS_ALLOW_METHODS, INGEST_CORS_EXPOSE_HEADERS,
    IngestAuthHeader, MAX_HEADER_BYTES, MAX_UI_TEXT_BYTES, RequestId, apply_ingest_cors_headers,
    apply_security_headers, build_ingest_preflight_response, check_same_origin,
    extract_bearer_token, extract_cookie, extract_csrf_token, extract_elevation_header,
    generate_request_id, header_budget_bytes, is_exact_https_origin, parse_adapter_auth,
    parse_ingest_auth, resolve_client_ip, resolve_request_id, sanitize_ui_plain_text,
    security_middleware, validate_ingest_preflight, validate_ui_bounded_text,
};
pub use routes::{
    ApiRouterConfig, AppState, DEFAULT_HTTP_SESSION_COOKIE, MAX_API_JSON_BYTES,
    MAX_ARTIFACT_UPLOAD_BYTES, MAX_INGEST_COMPRESSED_BYTES, MAX_INGEST_EXPANDED_BYTES,
    OIDC_BINDING_COOKIE, build_router,
};
pub use tls::{
    HTTP1_HEADER_READ_TIMEOUT, SwappableRouter, TLS_HANDSHAKE_TIMEOUT, TlsError,
    build_tls13_server_config, build_tls13_server_config_from_pem, early_readyz_router,
    load_tls13_server_config_from_files, serve_tls, serve_tls_swappable,
};
pub use uibundle::{
    BUILTIN_INDEX_HTML, BUILTIN_NOTICES_TXT, ENTITY_CONSOLE_SECTIONS, NOTICES_PATH,
    REPLAY_FRAME_PATH, SECTION_ONLY_CONSOLE_ROUTES, UI_SHELL_CSP, UiBundle, is_console_entity_id,
    is_console_path, is_hashed_asset, replay_frame_csp,
};
