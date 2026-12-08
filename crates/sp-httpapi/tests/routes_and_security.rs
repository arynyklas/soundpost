// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Comprehensive integration tests for `sp-httpapi` covering:
//! `C03-4`, `C06-2`, `C11-1`, `C11-2`, `C11-5`, `D2-2`, `D6-9`, `D6-10`, `D7.1-15`, `D8-6`,
//! `O13-1`, `O33-1`, `O64-1`, `P-ingest-5`, `P-ingest-9`, `R-46`, `R-47`, and `R-48`.

use core::time::Duration;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use sp_auth::password::PasswordParams;
use sp_auth::service::{
    AuthService, AuthStore, Credential, InMemoryAuthStore, OrgRecord, ProjectRecord,
};
use sp_auth::session::{SessionConfig, ThrottleConfig, session_token_digest};
use sp_auth::token::{BootstrapTokenRecord, TokenHashKey};
use sp_auth::{Permission, Scope};
use sp_httpapi::{
    ActionRequest, AdapterKind, AdminBackend, AdminCommandRequest, AdminCommandResponse,
    AdminReadRequest, ApiBackends, ApiRouterConfig, AuthBackend, AuthContext, BootstrapRequest,
    BoxFuture, CallerIdentity, CapabilitiesQuery, Completeness, ContractIndexesRequest,
    ControlAuthorizeRequest, ControlAuthorizeResponse, CursorBinding, CursorDto, CursorKey,
    DEFAULT_HTTP_SESSION_COOKIE, DeletionCreateRequest, DeletionResumeRequest, DiscoverRequest,
    DiscoverResponse, ENTITY_CONSOLE_SECTIONS, ElevationRequest, ElevationResponse,
    ExemplarsRequest, ExportRequest, FixedRetryAfter, HEADER_CSRF_PRIMARY, HEADER_ELEVATION,
    HEADER_INGEST_CURSOR, HEADER_INGEST_RECEIPT, HEADER_INGEST_SOURCE, HEADER_REQUEST_ID,
    HealthBackend, HoldCreateRequest, HoldReleaseRequest, HttpFault, INGEST_CORS_ALLOW_HEADERS,
    INGEST_CORS_ALLOW_METHODS, INGEST_CORS_EXPOSE_HEADERS, IngestAuthHeader, IngestBackend,
    IngestBatchResponse, InvestigateRequest, LifecycleOperationView, LiveBackend, LiveFeedStream,
    LiveTicketRequest, LiveTicketResponse, LoginRequest, MAX_HEADER_BYTES,
    MAX_INGEST_COMPRESSED_BYTES, NOTICES_PATH, OidcStartRequest, OidcStartResponse,
    PolicyMutationRequest, QueryBackend, QueryFormatRequest, QueryProjectResult, QueryRequest,
    QueryResponse, QuotaChangeRequest, REPLAY_FRAME_PATH, ReadyzReport, ReauthRequest,
    RestoreReconcileRequest, RouteHint, SECTION_ONLY_CONSOLE_ROUTES, SavedViewsRequest,
    ScopedEntityRequest, SessionIssueResponse, SessionView, SourceOnboardRequest,
    SourcePolicyChangeRequest, SourceRange, SourceRevokeRequest, TokenIssueRequest,
    TokenListRequest, TokenRevokeRequest, TotpConfirmRequest, TotpConfirmResponse,
    TotpStartResponse, UI_SHELL_CSP, UiBundle, VerifiedCursor, WireFaultEnvelope, WorkflowBackend,
    build_router, issue_cursor, sanitize_ui_plain_text, validate_ui_bounded_text, verify_cursor,
};
use sp_model::{Cause, Cursor, Id, Refusal, RouteSlot, Stage};
use sp_sim::{Clock, Seed, SimClock, SimRng, Wall};
use sp_storage::watchdog::{DomainName, NodeReadiness, WatchdogStatus};
use tower::ServiceExt;

fn id_n(n: u8) -> Id {
    let mut b = [0u8; 16];
    b[15] = n;
    Id::from_bytes(b).expect("nonzero id")
}

async fn read_body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

// ---------------------------------------------------------------------------
// Real `sp-auth::AuthService<InMemoryAuthStore>` Test Adapter
// ---------------------------------------------------------------------------

struct RealAuthAdapter {
    svc: Arc<Mutex<AuthService<InMemoryAuthStore>>>,
    clock: Arc<SimClock>,
    rng: Mutex<SimRng>,
    creds_by_session: Mutex<std::collections::BTreeMap<Id, Credential>>,
}

impl RealAuthAdapter {
    fn new(svc: Arc<Mutex<AuthService<InMemoryAuthStore>>>, clock: Arc<SimClock>) -> Self {
        Self {
            svc,
            clock,
            rng: Mutex::new(SimRng::new(Seed(0xBEEF_1234))),
            creds_by_session: Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    fn credential_for(&self, caller: &CallerIdentity) -> Result<Credential, HttpFault> {
        let sid = caller
            .session_id
            .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
        self.creds_by_session
            .lock()
            .unwrap()
            .get(&sid)
            .cloned()
            .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))
    }
}

impl AuthBackend for RealAuthAdapter {
    fn authenticate_session<'a>(
        &'a self,
        raw_session_token: &'a str,
    ) -> BoxFuture<'a, Result<CallerIdentity, HttpFault>> {
        Box::pin(async move {
            let svc = self.svc.lock().unwrap();
            let cred = svc
                .authenticate_session(raw_session_token, &*self.clock)
                .map_err(HttpFault::from)?;
            let sid = cred.session_id();
            if let Some(id) = sid {
                self.creds_by_session
                    .lock()
                    .unwrap()
                    .insert(id, cred.clone());
            }
            Ok(CallerIdentity {
                principal: cred.principal(),
                session_id: sid,
                is_instance_admin: cred.is_instance_admin(),
                is_server_token: cred.is_server_token(),
                expires_at_ns: u64::MAX,
            })
        })
    }

    fn verify_csrf<'a>(
        &'a self,
        raw_session_token: &'a str,
        csrf_token: &'a str,
    ) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async move {
            let svc = self.svc.lock().unwrap();
            let digest = session_token_digest(raw_session_token);
            let sess = svc
                .store()
                .get_session_by_digest(&digest)
                .map_err(HttpFault::from)?
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            if !sess.verify_csrf(csrf_token) {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            Ok(())
        })
    }

    fn authenticate_server_token<'a>(
        &'a self,
        raw_bearer_token: &'a str,
    ) -> BoxFuture<'a, Result<CallerIdentity, HttpFault>> {
        Box::pin(async move {
            let svc = self.svc.lock().unwrap();
            let cred = svc
                .authenticate_server_token(raw_bearer_token, &*self.clock)
                .map_err(HttpFault::from)?;
            Ok(CallerIdentity {
                principal: cred.principal(),
                session_id: None,
                is_instance_admin: false,
                is_server_token: true,
                expires_at_ns: u64::MAX,
            })
        })
    }

    fn authorize<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        org: Id,
        projects: &'a [Id],
        permission: Permission,
    ) -> BoxFuture<'a, Result<Scope, HttpFault>> {
        Box::pin(async move {
            let cred = self.credential_for(caller)?;
            let svc = self.svc.lock().unwrap();
            svc.authorize(&cred, org, projects, permission, &*self.clock)
                .map_err(HttpFault::from)
        })
    }

    fn revalidate<'a>(&'a self, scope: &'a Scope) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async move {
            let mut copy = scope.clone();
            let svc = self.svc.lock().unwrap();
            svc.revalidate(None, &mut copy, &*self.clock)
                .map_err(HttpFault::from)
        })
    }

    fn org_delete_generation(&self, org: Id) -> BoxFuture<'_, Result<u64, HttpFault>> {
        Box::pin(async move {
            let svc = self.svc.lock().unwrap();
            Ok(svc
                .store()
                .get_org(org)
                .map_err(HttpFault::from)?
                .map_or(0, |o| o.delete_generation))
        })
    }

    fn resolve_elevated_scope<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        elevation_id: Id,
        org: Id,
        projects: &'a [Id],
    ) -> BoxFuture<'a, Result<Scope, HttpFault>> {
        Box::pin(async move {
            let cred = self.credential_for(caller)?;
            let mut svc = self.svc.lock().unwrap();
            svc.authorize_elevated_read(
                &cred,
                elevation_id,
                org,
                projects,
                Permission::TelemetryRead,
                id_n(99),
                &*self.clock,
            )
            .map_err(HttpFault::from)
        })
    }

    fn commit_elevated_read<'a>(
        &'a self,
        scope: &'a Scope,
        action: &'a str,
        projects: &'a [Id],
        request_id: Id,
    ) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async move {
            let mut svc = self.svc.lock().unwrap();
            let Some(elev_id) = scope.elevation_audit() else {
                return Ok(());
            };
            let mut targets = vec![elev_id];
            targets.extend_from_slice(projects);
            let _ = svc
                .store_mut()
                .append_audit(
                    Some(scope.org()),
                    scope.principal(),
                    action,
                    targets,
                    "elevated_query",
                    scope.policy_epoch(),
                    sp_auth::audit::AuditOutcome::Allowed,
                    request_id,
                    self.clock.now_wall(),
                )
                .map_err(HttpFault::from)?;
            Ok(())
        })
    }

    fn bootstrap(
        &self,
        ctx: AuthContext,
        req: BootstrapRequest,
    ) -> BoxFuture<'_, Result<SessionIssueResponse, HttpFault>> {
        Box::pin(async move {
            let mut svc = self.svc.lock().unwrap();
            let mut rng = self.rng.lock().unwrap();
            let (uid, issued) = svc
                .bootstrap_admin(
                    &req.token,
                    &req.email,
                    &req.password,
                    ctx.request_id,
                    &*self.clock,
                    &mut *rng,
                )
                .map_err(HttpFault::from)?;
            Ok(SessionIssueResponse {
                session_cookie_value: issued.token.expose().to_owned(),
                max_age_secs: 43200,
                view: SessionView {
                    session_id: issued.id.to_string(),
                    user_id: uid.to_string(),
                    csrf_token: issued.csrf_token,
                    expires_at_ns: issued.expires_at.as_nanos().to_string(),
                    is_instance_admin: true,
                    restore: None,
                },
            })
        })
    }

    fn login(
        &self,
        ctx: AuthContext,
        req: LoginRequest,
    ) -> BoxFuture<'_, Result<SessionIssueResponse, HttpFault>> {
        Box::pin(async move {
            let mut svc = self.svc.lock().unwrap();
            let mut rng = self.rng.lock().unwrap();
            let ip_str = ctx.client_ip.map(|i| i.to_string());
            let issued = svc
                .login_local(
                    &req.email,
                    &req.password,
                    req.code.as_deref(),
                    ip_str.as_deref(),
                    None,
                    None,
                    &*self.clock,
                    &mut *rng,
                )
                .map_err(HttpFault::from)?;
            Ok(SessionIssueResponse {
                session_cookie_value: issued.token.expose().to_owned(),
                max_age_secs: 43200,
                view: SessionView {
                    session_id: issued.id.to_string(),
                    user_id: issued.user_id.to_string(),
                    csrf_token: issued.csrf_token,
                    expires_at_ns: issued.expires_at.as_nanos().to_string(),
                    is_instance_admin: true,
                    restore: None,
                },
            })
        })
    }

    fn get_session<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<SessionView, HttpFault>> {
        Box::pin(async move {
            Ok(SessionView {
                session_id: caller.session_id.unwrap_or(id_n(1)).to_string(),
                user_id: caller.principal.to_string(),
                csrf_token: "redacted-in-get".to_owned(),
                expires_at_ns: caller.expires_at_ns.to_string(),
                is_instance_admin: caller.is_instance_admin,
                restore: None,
            })
        })
    }

    fn logout<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        _raw: &'a str,
    ) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async move {
            let cred = self.credential_for(caller)?;
            let mut svc = self.svc.lock().unwrap();
            svc.revoke_session(&cred).map_err(HttpFault::from)
        })
    }

    fn reauthenticate<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: &'a str,
        _: ReauthRequest,
    ) -> BoxFuture<'a, Result<SessionIssueResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn totp_start<'a>(
        &'a self,
        _: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<TotpStartResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn totp_confirm<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: TotpConfirmRequest,
    ) -> BoxFuture<'a, Result<TotpConfirmResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn elevate<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ElevationRequest,
    ) -> BoxFuture<'a, Result<ElevationResponse, HttpFault>> {
        Box::pin(async move {
            let cred = self.credential_for(caller)?;
            let orgs: Vec<Id> = req
                .orgs
                .iter()
                .map(|s| {
                    s.parse::<Id>()
                        .map_err(|_| HttpFault::from(Cause::Invalid(sp_model::InvalidReason::Id)))
                })
                .collect::<Result<_, _>>()?;
            let mut svc = self.svc.lock().unwrap();
            let mut rng = self.rng.lock().unwrap();
            let elev = svc
                .begin_elevation(
                    &cred,
                    &req.reason,
                    &orgs,
                    ctx.request_id,
                    &*self.clock,
                    &mut *rng,
                )
                .map_err(HttpFault::from)?;
            Ok(ElevationResponse {
                audit_id: elev.audit_id.to_string(),
                orgs: elev.target_orgs.iter().map(Id::to_string).collect(),
                expires_at_ns: elev.expires_at.as_nanos().to_string(),
            })
        })
    }

    fn oidc_start<'a>(
        &'a self,
        _: AuthContext,
        _: OidcStartRequest,
        _: &'a str,
    ) -> BoxFuture<'a, Result<OidcStartResponse, HttpFault>> {
        Box::pin(async {
            Ok(OidcStartResponse {
                url: "https://idp.example.test/authorize?state=abc".to_owned(),
            })
        })
    }
    fn oidc_callback<'a>(
        &'a self,
        _: AuthContext,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BoxFuture<'a, Result<SessionIssueResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unauthenticated)) })
    }
    fn issue_token<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: TokenIssueRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn revoke_token<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: TokenRevokeRequest,
    ) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn list_tokens<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: TokenListRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn restore_items<'a>(
        &'a self,
        _: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"items":[]})) })
    }
    fn restore_reconcile<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: RestoreReconcileRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"reconciled":true})) })
    }
    fn control_authorize<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: ControlAuthorizeRequest,
    ) -> BoxFuture<'a, Result<ControlAuthorizeResponse, HttpFault>> {
        Box::pin(async move {
            let org = req
                .org_id
                .parse::<Id>()
                .map_err(|_| HttpFault::from(Cause::Invalid(sp_model::InvalidReason::Id)))?;
            let projects: Vec<Id> = req
                .project_ids
                .iter()
                .map(|s| {
                    s.parse::<Id>()
                        .map_err(|_| HttpFault::from(Cause::Invalid(sp_model::InvalidReason::Id)))
                })
                .collect::<Result<_, _>>()?;
            let perm = Permission::parse(&req.permission)
                .ok_or_else(|| HttpFault::from(Cause::Invalid(sp_model::InvalidReason::Batch)))?;
            let scope = self.authorize(caller, org, &projects, perm).await?;
            Ok(ControlAuthorizeResponse {
                authorized: true,
                policy_epoch: scope.policy_epoch().get().to_string(),
            })
        })
    }
    fn capabilities<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: CapabilitiesQuery,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"sources": []})) })
    }
}

// ---------------------------------------------------------------------------
// Configurable Health, Admin, Ingest, Query, Workflow Test Backends
// ---------------------------------------------------------------------------

struct ToggleHealth {
    report: Mutex<ReadyzReport>,
}
impl HealthBackend for ToggleHealth {
    fn readiness(&self) -> BoxFuture<'_, ReadyzReport> {
        Box::pin(async { self.report.lock().unwrap().clone() })
    }
}

struct MockAdmin;
impl AdminBackend for MockAdmin {
    fn admin_command<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        req: AdminCommandRequest,
    ) -> BoxFuture<'a, Result<AdminCommandResponse, HttpFault>> {
        Box::pin(async move {
            // Restriction returns `fencing` phase -> HTTP 202 (C11-1).
            let phase = if matches!(req.kind, sp_httpapi::AdminCommandKind::SetSourcePolicy) {
                "fencing"
            } else {
                "complete"
            };
            Ok(AdminCommandResponse {
                revision: "2".to_owned(),
                phase: phase.to_owned(),
                operation_id: Some(id_n(55).to_string()),
                affected_ids: vec![],
            })
        })
    }
    fn admin_read<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: AdminReadRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        // Secrets are write-only and absent from admin read responses (C11-1).
        Box::pin(async {
            Ok(
                serde_json::json!({"items":[{"id":"11111111111111111111111111111111","has_secret":true}]}),
            )
        })
    }
    fn create_deletion<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: DeletionCreateRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async {
            Ok(LifecycleOperationView {
                id: id_n(60).to_string(),
                kind: "delete".to_owned(),
                phase: "fencing".to_owned(),
                generation: "1".to_owned(),
                progress: 0,
                safe_reason: None,
                operation: None,
                source: None,
                org: None,
                ..Default::default()
            })
        })
    }
    fn resume_deletion<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        op_id: Id,
        _: DeletionResumeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            Ok(LifecycleOperationView {
                id: op_id.to_string(),
                kind: "delete".to_owned(),
                phase: "complete".to_owned(),
                generation: "1".to_owned(),
                progress: 100,
                safe_reason: None,
                operation: None,
                source: None,
                org: None,
                ..Default::default()
            })
        })
    }
    fn create_hold<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: HoldCreateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"hold_id": id_n(61).to_string()})) })
    }
    fn release_hold<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        hold_id: Id,
        _: HoldReleaseRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            Ok(serde_json::json!({"hold_id": hold_id.to_string(), "released": true}))
        })
    }
    fn scrape_targets<'a>(
        &'a self,
        _: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"targets": []})) })
    }
    fn upgrade_contract_indexes<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: ContractIndexesRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"contracted": true})) })
    }
}

struct MockIngest {
    allowed_origin: String,
    mixed_slot_mode: Mutex<bool>,
}

impl IngestBackend for MockIngest {
    fn allows_browser_origin<'a>(
        &'a self,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<bool, HttpFault>> {
        Box::pin(async move { Ok(origin == self.allowed_origin) })
    }
    fn admit_batch(
        &self,
        _: AuthContext,
        auth: IngestAuthHeader,
        _encoding: Option<String>,
        _body: Bytes,
    ) -> BoxFuture<'_, Result<IngestBatchResponse, HttpFault>> {
        Box::pin(async move {
            match auth {
                IngestAuthHeader::Private { ref token, .. } if token == "sp_src_valid" => {}
                IngestAuthHeader::Browser {
                    ref key,
                    ref origin,
                } if key == "sp_pub_valid" && origin == &self.allowed_origin => {}
                _ => return Err(HttpFault::from(Cause::Unauthenticated)), // R-47: collapses to 403 forbidden!
            }
            if *self.mixed_slot_mode.lock().unwrap() {
                return Err(HttpFault::MixedSlot {
                    route_hints: vec![
                        RouteHint::new(0, RouteSlot::new(4).unwrap()),
                        RouteHint::new(1, RouteSlot::new(17).unwrap()),
                    ],
                });
            }
            let bid = id_n(80);
            let gid = id_n(81);
            Ok(IngestBatchResponse {
                batch_id: bid,
                cursor: Cursor {
                    group: gid,
                    index: 7,
                },
                body: serde_json::json!({
                    "version": 1,
                    "batch_id": bid.to_string(),
                    "hash": "0".repeat(64),
                    "cursor": {"group": gid.to_string(), "index": "7"},
                    "retain_until_ns": "9007199254740993",
                    "signal_deadlines": [],
                    "dedup_until_ns": "9007199254740993"
                }),
            })
        })
    }
    fn lookup_receipt(
        &self,
        _: AuthContext,
        _: IngestAuthHeader,
        _: Bytes,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"historical": true})) })
    }
    fn source_policy(
        &self,
        _: AuthContext,
        _: IngestAuthHeader,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"version": 1, "algorithm": "Ed25519"})) })
    }
    fn onboard_source<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: SourceOnboardRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"credential": "sp_src_once"})) })
    }
    fn change_source_policy<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: SourcePolicyChangeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async {
            Ok(LifecycleOperationView {
                id: id_n(82).to_string(),
                kind: "source_policy".to_owned(),
                phase: "fencing".to_owned(),
                generation: "2".to_owned(),
                progress: 0,
                safe_reason: None,
                operation: None,
                source: None,
                org: None,
                ..Default::default()
            })
        })
    }
    fn revoke_source<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: SourceRevokeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async {
            Ok(LifecycleOperationView {
                id: id_n(83).to_string(),
                kind: "source_revoke".to_owned(),
                phase: "fencing".to_owned(),
                generation: "3".to_owned(),
                progress: 0,
                safe_reason: None,
                operation: None,
                source: None,
                org: None,
                ..Default::default()
            })
        })
    }
    fn set_quota<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: QuotaChangeRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"revision": "2"})) })
    }
    fn get_operation<'a>(
        &'a self,
        _: &'a CallerIdentity,
        id: Id,
        _: Option<Id>,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            Ok(LifecycleOperationView {
                id: id.to_string(),
                kind: "source_policy".to_owned(),
                phase: "complete".to_owned(),
                generation: "2".to_owned(),
                progress: 100,
                safe_reason: None,
                operation: None,
                source: None,
                org: None,
                ..Default::default()
            })
        })
    }
    fn ingest_adapter(
        &self,
        _: AuthContext,
        _: AdapterKind,
        _: IngestAuthHeader,
        _: Option<String>,
        _: Option<String>,
        _: Bytes,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"accepted": true})) })
    }
}

struct MockLive;
impl LiveBackend for MockLive {
    fn create_ticket<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: &'a str,
        _: LiveTicketRequest,
    ) -> BoxFuture<'a, Result<LiveTicketResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn open_feed<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: &'a str,
        _: Id,
        _: Option<u64>,
    ) -> BoxFuture<'a, Result<Box<dyn LiveFeedStream>, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::NotFound)) })
    }
}

struct MockQuery {
    stale_mode: Mutex<bool>,
    lang_err_mode: Mutex<bool>,
}
impl QueryBackend for MockQuery {
    fn query<'a>(
        &'a self,
        scope: &'a Scope,
        req: QueryRequest,
        _cursor: Option<VerifiedCursor>,
    ) -> BoxFuture<'a, Result<QueryResponse, HttpFault>> {
        Box::pin(async move {
            if *self.lang_err_mode.lock().unwrap() {
                return Err(HttpFault::Language {
                    language_code: "parse_error",
                    category: "syntax",
                    source_range: SourceRange {
                        start_byte: 0,
                        end_byte: 3,
                        start_rune: 0,
                        end_rune: 3,
                    },
                    detail: "unexpected_token",
                });
            }
            if *self.stale_mode.lock().unwrap() {
                if !req.allow_partial {
                    return Err(HttpFault::StaleShards {
                        shards: vec!["slot-04".to_owned(), "slot-12".to_owned()],
                        retryable: true,
                    });
                }
                return Ok(QueryResponse {
                    projects: vec![QueryProjectResult {
                        project_id: req.projects[0].clone(),
                        value: serde_json::json!({"type": "vector", "vector": []}),
                        diagnostics: vec![],
                        watermarks: vec![CursorDto::from(Cursor {
                            group: id_n(5),
                            index: 3,
                        })],
                        completeness: Completeness::Stale,
                        stale_shards: vec!["slot-04".to_owned(), "slot-12".to_owned()],
                        stats: serde_json::json!({"samples": 0}),
                        failure: None,
                    }],
                    next_cursor: None,
                });
            }
            Ok(QueryResponse {
                projects: vec![QueryProjectResult {
                    project_id: req.projects[0].clone(),
                    value: serde_json::json!({
                        "type": "scalar",
                        "value": "3ff0000000000000",
                        "elevated": scope.is_elevated()
                    }),
                    diagnostics: vec![],
                    watermarks: vec![CursorDto::from(Cursor {
                        group: id_n(5),
                        index: 10,
                    })],
                    completeness: Completeness::Complete,
                    stale_shards: vec![],
                    stats: serde_json::json!({"samples": 1}),
                    failure: None,
                }],
                next_cursor: None,
            })
        })
    }
    fn format<'a>(
        &'a self,
        _: &'a Scope,
        req: QueryFormatRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move { Ok(serde_json::json!({"formatted": req.expression})) })
    }
    fn discover<'a>(
        &'a self,
        _: &'a Scope,
        _: DiscoverRequest,
        cursor: Option<VerifiedCursor>,
    ) -> BoxFuture<'a, Result<DiscoverResponse, HttpFault>> {
        Box::pin(async move {
            Ok(DiscoverResponse {
                items: vec![format!("offset_{}", cursor.map_or(0, |c| c.offset))],
                more: false,
                completeness: Completeness::Complete,
                stale_shards: vec![],
                next_cursor: None,
                freshness: None,
            })
        })
    }
    fn exemplars<'a>(
        &'a self,
        _: &'a Scope,
        _: ExemplarsRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"exemplars": []})) })
    }
    fn profiles<'a>(
        &'a self,
        _: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"profiles": ["promql-v1", "logql-v1"]})) })
    }
    fn saved_views<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: SavedViewsRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"saved": true})) })
    }
}

struct ExportQuotaWorkflow {
    mode: Mutex<&'static str>,
}
impl WorkflowBackend for ExportQuotaWorkflow {
    fn investigate<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: InvestigateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn action<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: ActionRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn policies<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: PolicyMutationRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn exports<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: ExportRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            match *self.mode.lock().unwrap() {
                "concurrency_cap" => Err(HttpFault::from(sp_model::Fault::at(
                    Stage::NotCommitted,
                    Cause::RetryableRefusal(Refusal::RateLimited),
                ))),
                "permanent_quota" => Err(HttpFault::from(Cause::QuotaExceeded)),
                _ => Ok(serde_json::json!({"export_id": id_n(90).to_string(), "phase": "queued"})),
            }
        })
    }
    fn lifecycle_operation<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: Id,
        _: Option<Id>,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
    fn handle_workflow_route<'a>(
        &'a self,
        _: AuthContext,
        _: &'static str,
        _: &'a CallerIdentity,
        _: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
}

struct TestEnv {
    app: axum::Router,
    auth_svc: Arc<Mutex<AuthService<InMemoryAuthStore>>>,
    clock: Arc<SimClock>,
    health: Arc<ToggleHealth>,
    ingest: Arc<MockIngest>,
    query: Arc<MockQuery>,
    workflow: Arc<ExportQuotaWorkflow>,
    org_a: Id,
    proj_a: Id,
    org_b: Id,
    proj_b: Id,
    session_cookie: String,
    csrf_token: String,
    cursor_key: CursorKey,
}

async fn setup_env(mount_query: bool) -> TestEnv {
    let clock = Arc::new(SimClock::new(Wall::from_nanos(1_700_000_000_000_000_000)));
    let mut rng = SimRng::new(Seed(101));
    let hash_key = TokenHashKey::generate(&mut rng);
    let (boot_raw, boot_rec) = BootstrapTokenRecord::generate(&hash_key, &mut rng).unwrap();

    let org_a = id_n(10);
    let proj_a = id_n(11);
    let org_b = id_n(20);
    let proj_b = id_n(21);

    let mut store = InMemoryAuthStore::new();
    store.put_bootstrap(boot_rec).unwrap();

    let mut oa = OrgRecord::new(org_a);
    oa.projects.insert(
        proj_a,
        ProjectRecord {
            id: proj_a,
            retired: false,
            restricted_raw_sources: BTreeSet::new(),
        },
    );
    store.put_org(oa).unwrap();

    let mut ob = OrgRecord::new(org_b);
    ob.projects.insert(
        proj_b,
        ProjectRecord {
            id: proj_b,
            retired: false,
            restricted_raw_sources: BTreeSet::new(),
        },
    );
    store.put_org(ob).unwrap();

    let svc = Arc::new(Mutex::new(
        AuthService::new(
            store,
            hash_key,
            SessionConfig::default(),
            ThrottleConfig::default(),
        )
        .with_password_params(PasswordParams::fast_for_tests()),
    ));
    let auth_adapter = Arc::new(RealAuthAdapter::new(svc.clone(), clock.clone()));
    let health = Arc::new(ToggleHealth {
        report: Mutex::new(ReadyzReport::ready("0.1.0", "control:1")),
    });
    let ingest = Arc::new(MockIngest {
        allowed_origin: "https://app.example.test".to_owned(),
        mixed_slot_mode: Mutex::new(false),
    });
    let query = Arc::new(MockQuery {
        stale_mode: Mutex::new(false),
        lang_err_mode: Mutex::new(false),
    });
    let workflow = Arc::new(ExportQuotaWorkflow {
        mode: Mutex::new("ok"),
    });

    let mut backends = ApiBackends::phase3(
        health.clone(),
        auth_adapter,
        Arc::new(MockAdmin),
        ingest.clone(),
        Arc::new(MockLive),
    );
    if mount_query {
        backends.query = query.clone();
        backends.workflow = workflow.clone();
    }

    let cursor_key = CursorKey::from_bytes([0x5a; 32]);
    let mut cfg = ApiRouterConfig::new(cursor_key.clone());
    cfg.clock = clock.clone();
    cfg.retry_after = Arc::new(FixedRetryAfter::new(2));

    let app = build_router(Arc::new(backends), cfg);

    // Bootstrap instance admin via POST /api/v1/bootstrap.
    let boot_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/bootstrap")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .body(Body::from(
                    serde_json::json!({
                        "token": boot_raw.expose(),
                        "email": "admin@example.test",
                        "password": "correct-horse-battery-staple"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(boot_resp.status(), StatusCode::OK);
    let set_cookie = boot_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cookie_val = set_cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_owned();
    let boot_json = read_body_json(boot_resp).await;
    let csrf_token = boot_json["csrf_token"].as_str().unwrap().to_owned();
    let admin_uid: Id = boot_json["user_id"].as_str().unwrap().parse().unwrap();

    // Grant admin direct TelemetryRead on org_a/proj_a (NOT org_b/proj_b so elevation tests org_b!).
    {
        let mut guard = svc.lock().unwrap();
        let mut oa = guard.store().get_org(org_a).unwrap().unwrap();
        oa.members.insert(admin_uid);
        oa.admins.insert(admin_uid);
        oa.direct_grants
            .entry((admin_uid, proj_a))
            .or_default()
            .insert(Permission::TelemetryRead);
        guard.store_mut().put_org(oa).unwrap();
    }

    TestEnv {
        app,
        auth_svc: svc,
        clock,
        health,
        ingest,
        query,
        workflow,
        org_a,
        proj_a,
        org_b,
        proj_b,
        session_cookie: cookie_val,
        csrf_token,
        cursor_key,
    }
}

// obligation: D7.1-15
#[tokio::test]
async fn readyz_reports_version_cursor_when_ready_and_latched_domains_when_unready() {
    let env = setup_env(false).await;

    // Ready state: {ready: true, version, applied_cursor}
    let resp = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    assert_eq!(body["ready"], true);
    assert_eq!(body["version"], "0.1.0");
    assert_eq!(body["applied_cursor"], "control:1");
    assert!(body.get("latched_domains").is_none());

    // Latched domains via real sp_storage::watchdog::NodeReadiness (R-27, R-46).
    let nr = NodeReadiness::compute(
        false,
        vec![
            DomainName::control(),
            DomainName::slot(RouteSlot::new(7).unwrap()),
        ],
        WatchdogStatus::default(),
        false,
    );
    *env.health.report.lock().unwrap() =
        ReadyzReport::from_node_readiness(&nr, "0.1.0", "control:1");

    let unready_resp = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unready_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(unready_resp.headers().get("retry-after").is_some());
    let ubody = read_body_json(unready_resp).await;
    assert_eq!(ubody["ready"], false);
    assert_eq!(ubody["reason"], "latched");
    assert_eq!(
        ubody["latched_domains"],
        serde_json::json!(["control", "slot-07"])
    );
    assert!(ubody.get("version").is_none());
}

// obligation: C03-4, D6-9, D6-10, P-ingest-5, P-ingest-9
#[tokio::test]
async fn ingest_enforces_cors_credentials_cookies_size_encoding_mixed_slot_and_content_free_403() {
    let env = setup_env(false).await;

    // 1. Preflight OPTIONS with allowed exact origin -> 204 + exact CORS headers, NO credentials.
    let preflight = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/ingest/v1/batches")
                .header("origin", "https://app.example.test")
                .header("access-control-request-method", "POST")
                .header(
                    "access-control-request-headers",
                    "Content-Type, Content-Encoding, X-Soundpost-Source",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "https://app.example.test"
    );
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-methods")
            .unwrap(),
        INGEST_CORS_ALLOW_METHODS
    );
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-headers")
            .unwrap(),
        INGEST_CORS_ALLOW_HEADERS
    );
    assert_eq!(
        preflight
            .headers()
            .get("access-control-expose-headers")
            .unwrap(),
        INGEST_CORS_EXPOSE_HEADERS
    );
    assert!(
        preflight
            .headers()
            .get("access-control-allow-credentials")
            .is_none(),
        "ingest MUST NEVER emit Access-Control-Allow-Credentials"
    );
    assert!(preflight.headers().get("set-cookie").is_none());

    // 2. Foreign origin, wildcard origin, or cookie on preflight/POST -> content-free 403 forbidden (R-47).
    let bad_origin = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/ingest/v1/batches")
                .header("origin", "https://evil.example.test")
                .header("access-control-request-method", "POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    let with_cookie = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/batches")
                .header(&HEADER_INGEST_SOURCE, "sp_pub_valid")
                .header("origin", "https://app.example.test")
                .header("cookie", format!("{DEFAULT_HTTP_SESSION_COOKIE}=abc"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(with_cookie.status(), StatusCode::FORBIDDEN);
    let cjson: WireFaultEnvelope =
        serde_json::from_value(read_body_json(with_cookie).await).unwrap();
    assert_eq!(cjson.code, "forbidden");
    assert_eq!(cjson.detail, "forbidden");

    // 3. Duplicate Authorization headers -> content-free 403 forbidden.
    let dup_auth = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/batches")
                .header("authorization", "Bearer sp_src_valid")
                .header("authorization", "Bearer sp_src_valid")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_auth.status(), StatusCode::FORBIDDEN);

    // 4. Invalid credential on /ingest/v1/batches -> content-free 403 forbidden (R-47, NOT 401!).
    let wrong_tok = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/batches")
                .header("authorization", "Bearer sp_src_revoked")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_tok.status(), StatusCode::FORBIDDEN);
    let wjson: WireFaultEnvelope = serde_json::from_value(read_body_json(wrong_tok).await).unwrap();
    assert_eq!(wjson.code, "forbidden");
    assert_eq!(wjson.detail, "forbidden");

    // 5. Unsupported Content-Encoding (`br`) -> 415 Unsupported Media Type (D6-9, P-ingest-9).
    let bad_enc = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/batches")
                .header("authorization", "Bearer sp_src_valid")
                .header("content-encoding", "br")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_enc.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 6. Oversized gzip body (> 1 MiB) -> 413 Payload Too Large (C03-4, D6-9, P-ingest-9).
    let huge_gzip = vec![b'x'; MAX_INGEST_COMPRESSED_BYTES + 1];
    let too_big = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/batches")
                .header("authorization", "Bearer sp_src_valid")
                .header("content-encoding", "gzip")
                .body(Body::from(huge_gzip))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 7. Mixed-slot batch -> terminal 422 with safe slot route_hints only (D6-10).
    *env.ingest.mixed_slot_mode.lock().unwrap() = true;
    let mixed = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/batches")
                .header("authorization", "Bearer sp_src_valid")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mixed.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let mjson: WireFaultEnvelope = serde_json::from_value(read_body_json(mixed).await).unwrap();
    assert_eq!(mjson.detail, "mixed_route_slot");
    assert!(!mjson.retryable);
    assert_eq!(mjson.route_hints.len(), 2);
    assert_eq!(mjson.route_hints[0].expected_slot, 4);
    assert_eq!(mjson.route_hints[1].expected_slot, 17);
    *env.ingest.mixed_slot_mode.lock().unwrap() = false;

    // 8. Valid browser ingest -> 200 with exact origin CORS, receipt & cursor headers, NO cookie.
    let ok_browser = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/batches")
                .header(&HEADER_INGEST_SOURCE, "sp_pub_valid")
                .header("origin", "https://app.example.test")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_browser.status(), StatusCode::OK);
    assert_eq!(
        ok_browser
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "https://app.example.test"
    );
    assert!(ok_browser.headers().get(&HEADER_INGEST_RECEIPT).is_some());
    assert!(ok_browser.headers().get(&HEADER_INGEST_CURSOR).is_some());
    assert!(ok_browser.headers().get("set-cookie").is_none());
    assert!(
        ok_browser
            .headers()
            .get("access-control-allow-credentials")
            .is_none()
    );
}

// obligation: C06-2, D8-6, O64-1
#[tokio::test]
async fn query_cursor_hmac_expiry_scope_binding_scoped_elevation_stale_shards_and_language_fault() {
    let env = setup_env(true).await;

    // 1. Telemetry text in GET/POST URL query string is rejected (C06-2).
    let url_leak = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/query?expr=up")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(url_leak.status(), StatusCode::BAD_REQUEST);

    // 2. Mint an elevation scoped ONLY to org_b (expires in 15m).
    let elev_resp = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/elevation")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "reason": "investigating incident 42",
                        "orgs": [env.org_b.to_string()]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(elev_resp.status(), StatusCode::OK);
    let elev_id = read_body_json(elev_resp).await["audit_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Elevation header on /api/v1/admin/read (non-query route) MUST be refused 403 (O64-1).
    let bad_route_elev = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/read")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header(&HEADER_ELEVATION, &elev_id)
                .body(Body::from(
                    serde_json::json!({"org_id": env.org_b.to_string(), "kind": "orgs"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_route_elev.status(), StatusCode::FORBIDDEN);

    // 4. Scoped elevation on POST /api/v1/query for org_b (in set) succeeds; org_a (outside set) fails!
    let q_org_b = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/query")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header(&HEADER_ELEVATION, &elev_id)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_b.to_string(),
                        "projects": [env.proj_b.to_string()],
                        "language": "promql",
                        "profile": "promql-v1",
                        "expression": "up"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(q_org_b.status(), StatusCode::OK);
    let q_org_b_json = read_body_json(q_org_b).await;
    assert_eq!(q_org_b_json["projects"][0]["value"]["elevated"], true);

    let q_org_a_wrong_elev = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/query")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header(&HEADER_ELEVATION, &elev_id)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "projects": [env.proj_a.to_string()],
                        "language": "promql",
                        "profile": "promql-v1",
                        "expression": "up"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(q_org_a_wrong_elev.status(), StatusCode::NOT_FOUND);

    // 5. Stale read behind requested cut names the stale shards (O64-1).
    *env.query.stale_mode.lock().unwrap() = true;
    let stale_strict = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/query")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "projects": [env.proj_a.to_string()],
                        "language": "promql",
                        "profile": "promql-v1",
                        "expression": "up",
                        "allow_partial": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_strict.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(stale_strict.headers().get("retry-after").is_some());
    let sjson: WireFaultEnvelope =
        serde_json::from_value(read_body_json(stale_strict).await).unwrap();
    assert_eq!(sjson.code, "stale");
    assert_eq!(sjson.stale_shards, vec!["slot-04", "slot-12"]);
    *env.query.stale_mode.lock().unwrap() = false;

    // 6. Language fault carries owned category, language_code, source_range (D8-6).
    *env.query.lang_err_mode.lock().unwrap() = true;
    let lang_resp = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/query")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "projects": [env.proj_a.to_string()],
                        "language": "promql",
                        "profile": "promql-v1",
                        "expression": "+++"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lang_resp.status(), StatusCode::BAD_REQUEST);
    let ljson = read_body_json(lang_resp).await;
    assert_eq!(ljson["code"], "language");
    assert_eq!(ljson["category"], "syntax");
    assert_eq!(ljson["language_code"], "parse_error");
    *env.query.lang_err_mode.lock().unwrap() = false;

    // 7. Pagination cursor HMAC, scope binding, 15m expiry, and deletion/epoch invalidation (C06-2).
    let scope = {
        let svc = env.auth_svc.lock().unwrap();
        let cred = svc
            .authenticate_session(&env.session_cookie, &*env.clock)
            .unwrap();
        svc.authorize(
            &cred,
            env.org_a,
            &[env.proj_a],
            Permission::TelemetryRead,
            &*env.clock,
        )
        .unwrap()
    };
    let binding = CursorBinding::from_scope(&scope, &[env.proj_a], 0, "discover");
    let token = issue_cursor(
        &env.cursor_key,
        &binding,
        50,
        "metric_z",
        env.clock.now_wall(),
        Duration::from_secs(900),
    )
    .unwrap();

    // Valid cursor succeeds on /api/v1/discover.
    let disc_ok = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/discover")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "projects": [env.proj_a.to_string()],
                        "signal": "metric",
                        "kind": "metric_names",
                        "cursor": token
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_ok.status(), StatusCode::OK);
    assert_eq!(read_body_json(disc_ok).await["items"][0], "offset_50");

    // Tampered cursor -> rejected 400.
    let tampered = format!("{token}A");
    assert!(verify_cursor(&env.cursor_key, &tampered, &binding, env.clock.now_wall()).is_err());

    // Bumping org delete_generation immediately invalidates the cursor (C06-2)!
    {
        let mut guard = env.auth_svc.lock().unwrap();
        let mut oa = guard.store().get_org(env.org_a).unwrap().unwrap();
        oa.bump_delete_generation();
        guard.store_mut().put_org(oa).unwrap();
    }
    let disc_after_del = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/discover")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "projects": [env.proj_a.to_string()],
                        "signal": "metric",
                        "kind": "metric_names",
                        "cursor": token
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disc_after_del.status(), StatusCode::BAD_REQUEST);

    // Advance clock past 15m -> BOTH elevation AND cursor expire (C06-2, O64-1)!
    env.clock
        .advance_to(env.clock.now_mono().plus(Duration::from_secs(15 * 60 + 1)));
    assert!(verify_cursor(&env.cursor_key, &token, &binding, env.clock.now_wall()).is_err());
    let expired_elev = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/query")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header(&HEADER_ELEVATION, &elev_id)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_b.to_string(),
                        "projects": [env.proj_b.to_string()],
                        "language": "promql",
                        "profile": "promql-v1",
                        "expression": "up"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_elev.status(), StatusCode::NOT_FOUND);
}

// obligation: C11-1, C11-2, C11-5, O13-1, D2-2
#[tokio::test]
async fn admin_csrf_ui_safe_text_export_quota_header_budget_and_phase45_unsupported_seams() {
    let env = setup_env(true).await;

    // 1. Missing CSRF on cookie-authenticated mutation -> 403 (C11-2).
    let no_csrf = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/commands")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    assert!(no_csrf.headers().get(&HEADER_REQUEST_ID).is_some());

    // 2. Admin restriction returns 202 Accepted with `fencing` lifecycle phase (C11-1).
    let fencing = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/commands")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "command_id": id_n(70).to_string(),
                        "expected_revision": "1",
                        "org_id": env.org_a.to_string(),
                        "kind": "set_source_policy",
                        "payload": {"enabled": false},
                        "reason": "restrict source"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fencing.status(), StatusCode::ACCEPTED);
    assert_eq!(read_body_json(fencing).await["phase"], "fencing");

    // 3. Unknown field in closed admin DTO is rejected 400 (C11-1).
    let open_dto = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/read")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({"kind": "orgs", "sql_where": "1=1"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(open_dto.status(), StatusCode::BAD_REQUEST);

    // 4. UI-safe plain-text guard & saved-view explicit action & safe export templates (C11-5).
    assert!(validate_ui_bounded_text("<script>alert(1)</script>", 128, false).is_err());
    assert!(validate_ui_bounded_text("normal safe title", 128, false).is_ok());
    let sanitized = sanitize_ui_plain_text("hello <img src=x>\x07\u{202E}world", 64);
    assert!(!sanitized.contains('<') && !sanitized.contains('>') && !sanitized.contains('\x07'));

    let implicit_save = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/saved-views")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "project": env.proj_a.to_string(),
                        "action": "save",
                        "name": "latency p99",
                        "query": "up",
                        "explicit_save": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(implicit_save.status(), StatusCode::BAD_REQUEST);

    let bad_tpl_export = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/exports")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "project": env.proj_a.to_string(),
                        "kind": "evidence",
                        "template": "arbitrary_evil_tpl"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_tpl_export.status(), StatusCode::BAD_REQUEST);

    // 5. Export concurrency cap -> 429 + Retry-After; permanent quota -> 400 without Retry-After (O13-1).
    *env.workflow.mode.lock().unwrap() = "concurrency_cap";
    let cap_resp = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/exports")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "project": env.proj_a.to_string(),
                        "kind": "evidence",
                        "template": "evidence_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cap_resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cap_resp.headers().get("retry-after").unwrap(), "2");

    *env.workflow.mode.lock().unwrap() = "permanent_quota";
    let perm_resp = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/exports")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &env.csrf_token)
                .body(Body::from(
                    serde_json::json!({
                        "org": env.org_a.to_string(),
                        "project": env.proj_a.to_string(),
                        "kind": "evidence",
                        "template": "evidence_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(perm_resp.status(), StatusCode::BAD_REQUEST);
    assert!(perm_resp.headers().get("retry-after").is_none());

    // 6. Phase 4/5 unmounted seams return typed 501 Unsupported behind closed DTO + CSRF (R-48).
    let unmounted = setup_env(false).await;
    let rules_resp = unmounted
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/rules")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(
                    "cookie",
                    format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", unmounted.session_cookie),
                )
                .header(&HEADER_CSRF_PRIMARY, &unmounted.csrf_token)
                .body(Body::from(
                    serde_json::json!({"org": unmounted.org_a.to_string(), "action": "list"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rules_resp.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(read_body_json(rules_resp).await["code"], "unsupported");

    // 7. Max header budget > 16384 bytes -> 431 Request Header Fields Too Large (D2-2).
    let oversized_val = "a".repeat(MAX_HEADER_BYTES + 128);
    let hdr_overflow = env
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .header("x-oversized", oversized_val)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        hdr_overflow.status(),
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );
}

// obligation: O33-1
#[tokio::test]
async fn ui_bundle_serves_all_22_console_routes_notices_hashed_assets_replay_frame_csp_and_404s() {
    // Build a temporary --web-dir with index.html, THIRD-PARTY-NOTICES.txt, hashed JS, and replay-frame.html.
    let tmp = std::env::temp_dir().join(format!("sp_httpapi_ui_test_{}", std::process::id()));
    let assets_dir = tmp.join("assets");
    std::fs::create_dir_all(&assets_dir).unwrap();
    std::fs::write(
        tmp.join("index.html"),
        "<!doctype html><div id=\"app\"></div>",
    )
    .unwrap();
    std::fs::write(tmp.join("THIRD-PARTY-NOTICES.txt"), "Apache-2.0 notices").unwrap();
    std::fs::write(assets_dir.join("app-A1b2C3d4.js"), "console.log('ok');").unwrap();
    std::fs::write(
        assets_dir.join("replay-frame.html"),
        "<!doctype html><style>body{margin:0}</style><script>window.r=1;</script>",
    )
    .unwrap();

    let bundle = UiBundle::from_dir(&tmp).expect("load web-dir");

    // 1. Root & all 22 console section routes return 200 HTML shell with strict UI CSP and no-store.
    let root = bundle.serve_get("/");
    assert_eq!(root.status(), StatusCode::OK);
    assert_eq!(
        root.headers().get("content-security-policy").unwrap(),
        UI_SHELL_CSP
    );
    assert_eq!(root.headers().get("cache-control").unwrap(), "no-store");

    let valid_hex = "0123456789abcdef0123456789abcdef";
    let valid_pair = format!("{valid_hex}:{valid_hex}");
    for sec in ENTITY_CONSOLE_SECTIONS {
        assert_eq!(
            bundle.serve_get(&format!("/{sec}")).status(),
            StatusCode::OK
        );
        assert_eq!(
            bundle.serve_get(&format!("/{sec}/{valid_hex}")).status(),
            StatusCode::OK
        );
        assert_eq!(
            bundle.serve_get(&format!("/{sec}/{valid_pair}")).status(),
            StatusCode::OK
        );
        // Invalid entity IDs (uppercase, too short, extra segment) MUST 404.
        assert_eq!(
            bundle.serve_get(&format!("/{sec}/NOTHEX")).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            bundle
                .serve_get(&format!("/{sec}/{valid_hex}/extra"))
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    for sec in SECTION_ONLY_CONSOLE_ROUTES {
        assert_eq!(
            bundle.serve_get(&format!("/{sec}")).status(),
            StatusCode::OK
        );
        // Section-only routes MUST NOT accept an entity segment.
        assert_eq!(
            bundle.serve_get(&format!("/{sec}/{valid_hex}")).status(),
            StatusCode::NOT_FOUND
        );
    }

    // 2. /THIRD-PARTY-NOTICES.txt -> 200 text/plain.
    let notices = bundle.serve_get(NOTICES_PATH);
    assert_eq!(notices.status(), StatusCode::OK);

    // 3. Hashed /assets/app-A1b2C3d4.js -> 200 with immutable cache.
    let asset = bundle.serve_get("/assets/app-A1b2C3d4.js");
    assert_eq!(asset.status(), StatusCode::OK);
    assert_eq!(
        asset.headers().get("cache-control").unwrap(),
        "public, max-age=31536000, immutable"
    );

    // 4. /assets/replay-frame.html -> 200 with hash-only sandboxed CSP & no-store.
    let rf = bundle.serve_get(REPLAY_FRAME_PATH);
    assert_eq!(rf.status(), StatusCode::OK);
    let rf_csp = rf
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(rf_csp.contains("sandbox allow-scripts"));
    assert!(!rf_csp.contains("allow-same-origin"));
    assert!(rf_csp.contains("'sha256-"));
    assert_eq!(rf.headers().get("cache-control").unwrap(), "no-store");

    // 5. Unknown paths and traversal attempts MUST 404.
    for unknown in [
        "/does-not-exist",
        "/api/v1/typo",
        "/assets/../index.html",
        "/assets/missing.js",
        "/incidents/",
    ] {
        assert_eq!(
            bundle.serve_get(unknown).status(),
            StatusCode::NOT_FOUND,
            "unknown path {unknown} must return 404"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

// obligation: C03-4, C11-2, D6-9, D7.1-15, O33-1, O64-1, P-ingest-5, P-ingest-9
#[tokio::test]
async fn regression_elevation_gate_oidc_accept_percent_decode_adapters_smuggling_and_strict_json() {
    use sp_httpapi::{is_hashed_asset, replay_frame_csp};

    // Custom AuthBackend recording decoded OIDC callback state/code.
    struct OidcCaptureAuth {
        seen: Mutex<Option<(String, String, String)>>,
    }
    impl AuthBackend for OidcCaptureAuth {
        fn authenticate_session<'a>(
            &'a self,
            raw: &'a str,
        ) -> BoxFuture<'a, Result<CallerIdentity, HttpFault>> {
            Box::pin(async move {
                if raw == "sess-tok" {
                    Ok(CallerIdentity {
                        principal: id_n(1),
                        session_id: Some(id_n(2)),
                        is_instance_admin: true,
                        is_server_token: false,
                        expires_at_ns: u64::MAX,
                    })
                } else {
                    Err(HttpFault::from(Cause::Unauthenticated))
                }
            })
        }
        fn verify_csrf<'a>(
            &'a self,
            _: &'a str,
            csrf: &'a str,
        ) -> BoxFuture<'a, Result<(), HttpFault>> {
            Box::pin(async move {
                if csrf == "csrf-tok" {
                    Ok(())
                } else {
                    Err(HttpFault::from(Cause::Forbidden))
                }
            })
        }
        fn authenticate_server_token<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<CallerIdentity, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unauthenticated)) })
        }
        fn authorize<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: Id,
            _: &'a [Id],
            _: Permission,
        ) -> BoxFuture<'a, Result<Scope, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::NotFound)) })
        }
        fn revalidate<'a>(&'a self, _: &'a Scope) -> BoxFuture<'a, Result<(), HttpFault>> {
            Box::pin(async { Ok(()) })
        }
        fn org_delete_generation(&self, _: Id) -> BoxFuture<'_, Result<u64, HttpFault>> {
            Box::pin(async { Ok(0) })
        }
        fn resolve_elevated_scope<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: Id,
            _: Id,
            _: &'a [Id],
        ) -> BoxFuture<'a, Result<Scope, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Forbidden)) })
        }
        fn commit_elevated_read<'a>(
            &'a self,
            _: &'a Scope,
            _: &'a str,
            _: &'a [Id],
            _: Id,
        ) -> BoxFuture<'a, Result<(), HttpFault>> {
            Box::pin(async { Ok(()) })
        }
        fn bootstrap(
            &self,
            _: AuthContext,
            _: BootstrapRequest,
        ) -> BoxFuture<'_, Result<SessionIssueResponse, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn login(
            &self,
            _: AuthContext,
            _: LoginRequest,
        ) -> BoxFuture<'_, Result<SessionIssueResponse, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn get_session<'a>(
            &'a self,
            caller: &'a CallerIdentity,
        ) -> BoxFuture<'a, Result<SessionView, HttpFault>> {
            Box::pin(async move {
                Ok(SessionView {
                    session_id: caller.session_id.unwrap_or(id_n(2)).to_string(),
                    user_id: caller.principal.to_string(),
                    csrf_token: "csrf-tok".to_owned(),
                    expires_at_ns: "9999".to_owned(),
                    is_instance_admin: true,
                    restore: None,
                })
            })
        }
        fn logout<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: &'a str,
        ) -> BoxFuture<'a, Result<(), HttpFault>> {
            Box::pin(async { Ok(()) })
        }
        fn reauthenticate<'a>(
            &'a self,
            _: AuthContext,
            _: &'a CallerIdentity,
            _: &'a str,
            _: ReauthRequest,
        ) -> BoxFuture<'a, Result<SessionIssueResponse, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn totp_start<'a>(
            &'a self,
            _: &'a CallerIdentity,
        ) -> BoxFuture<'a, Result<TotpStartResponse, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn totp_confirm<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: TotpConfirmRequest,
        ) -> BoxFuture<'a, Result<TotpConfirmResponse, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn elevate<'a>(
            &'a self,
            _: AuthContext,
            _: &'a CallerIdentity,
            _: ElevationRequest,
        ) -> BoxFuture<'a, Result<ElevationResponse, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn oidc_start<'a>(
            &'a self,
            _: AuthContext,
            _: OidcStartRequest,
            _: &'a str,
        ) -> BoxFuture<'a, Result<OidcStartResponse, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn oidc_callback<'a>(
            &'a self,
            _: AuthContext,
            state: &'a str,
            code: &'a str,
            binding: &'a str,
        ) -> BoxFuture<'a, Result<SessionIssueResponse, HttpFault>> {
            Box::pin(async move {
                *self.seen.lock().unwrap() =
                    Some((state.to_owned(), code.to_owned(), binding.to_owned()));
                Ok(SessionIssueResponse {
                    session_cookie_value: "new-oidc-sess".to_owned(),
                    max_age_secs: 3600,
                    view: SessionView {
                        session_id: id_n(9).to_string(),
                        user_id: id_n(1).to_string(),
                        csrf_token: "oidc-csrf".to_owned(),
                        expires_at_ns: "999999".to_owned(),
                        is_instance_admin: false,
                        restore: None,
                    },
                })
            })
        }
        fn issue_token<'a>(
            &'a self,
            _: AuthContext,
            _: &'a CallerIdentity,
            _: TokenIssueRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn revoke_token<'a>(
            &'a self,
            _: AuthContext,
            _: &'a CallerIdentity,
            _: TokenRevokeRequest,
        ) -> BoxFuture<'a, Result<(), HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn list_tokens<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: TokenListRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn restore_items<'a>(
            &'a self,
            _: &'a CallerIdentity,
        ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
        fn restore_reconcile<'a>(
            &'a self,
            _: AuthContext,
            _: &'a CallerIdentity,
            _: RestoreReconcileRequest,
        ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
        fn control_authorize<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: ControlAuthorizeRequest,
        ) -> BoxFuture<'a, Result<ControlAuthorizeResponse, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }
        fn capabilities<'a>(
            &'a self,
            _: &'a CallerIdentity,
            _: CapabilitiesQuery,
        ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
            Box::pin(async { Ok(serde_json::json!({"sources":[]})) })
        }
    }

    // Deliberately unnormalized ReadyzReport to prove handle_readyz enforces closed R-46 shape.
    struct UnnormalizedHealth;
    impl HealthBackend for UnnormalizedHealth {
        fn readiness(&self) -> BoxFuture<'_, ReadyzReport> {
            Box::pin(async {
                ReadyzReport {
                    ready: false,
                    version: Some("leaked-version".to_owned()),
                    applied_cursor: Some("leaked-cursor".to_owned()),
                    reason: None,
                    latched_domains: None,
                }
            })
        }
    }

    let auth = Arc::new(OidcCaptureAuth {
        seen: Mutex::new(None),
    });
    let ingest = Arc::new(MockIngest {
        allowed_origin: "https://app.example.test".to_owned(),
        mixed_slot_mode: Mutex::new(false),
    });
    let backends = Arc::new(ApiBackends::phase3(
        Arc::new(UnnormalizedHealth),
        auth.clone(),
        Arc::new(MockAdmin),
        ingest,
        Arc::new(MockLive),
    ));
    let app = build_router(
        backends,
        ApiRouterConfig::new(CursorKey::from_bytes([7; 32])),
    );
    let elev_id = id_n(44).to_string();

    // 1. O64-1: X-Soundpost-Elevation MUST be rejected (403) on EVERY non-query route.
    for (method, path) in [
        ("GET", "/api/v1/session"),
        ("GET", "/api/v1/admin/scrape/targets"),
        ("GET", &format!("/api/v1/operations/{}", id_n(50))),
        ("POST", "/api/v1/admin/deletions"),
        ("POST", "/api/v1/sources"),
        ("POST", "/ingest/v1/batches"),
        ("POST", "/adapters/v1/prometheus/write"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("host", "sp.example.test")
                    .header("origin", "https://sp.example.test")
                    .header(HEADER_CSRF_PRIMARY, "csrf-tok")
                    .header("cookie", format!("{DEFAULT_HTTP_SESSION_COOKIE}=sess-tok"))
                    .header(HEADER_ELEVATION, &elev_id)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "X-Soundpost-Elevation must be rejected with 403 on {method} {path}"
        );
    }

    // 2. OIDC callback: Accept: text/html;q=0 MUST return JSON (not 303!), and percent-encoded
    //    state/code MUST be decoded before reaching AuthBackend::oidc_callback.
    let oidc_q0 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/oidc/callback?state=abc%2B123&code=foo%2Fbar%3D%3D")
                .header("accept", "text/html;q=0, application/json")
                .header("cookie", "__Host-soundpost-oidc=bind-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        oidc_q0.status(),
        StatusCode::OK,
        "text/html;q=0 must yield JSON 200, not 303 redirect"
    );
    assert_eq!(
        *auth.seen.lock().unwrap(),
        Some((
            "abc+123".to_owned(),
            "foo/bar==".to_owned(),
            "bind-1".to_owned()
        ))
    );

    // Accept: text/html-custom MUST NOT match text/html.
    let oidc_fake_html = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/oidc/callback?state=s1&code=c1")
                .header("accept", "text/html-custom")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oidc_fake_html.status(), StatusCode::OK);

    // Positive-quality Accept: text/html;q=0.8 MUST return 303 See Other -> /.
    let oidc_html = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/oidc/callback?state=s2&code=c2")
                .header("accept", "application/json;q=0.5, text/html;q=0.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oidc_html.status(), StatusCode::SEE_OTHER);
    assert_eq!(oidc_html.headers().get("location").unwrap(), "/");

    // 3. Input adapters (/adapters/v1/*): reject browser key, Origin, Cookie with 403;
    //    reject compressed > 1 MiB with 413; accept Bearer-only.
    let adapter_browser = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/adapters/v1/prometheus/write")
                .header(HEADER_INGEST_SOURCE, "sp_pub_valid")
                .header("origin", "https://app.example.test")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adapter_browser.status(), StatusCode::FORBIDDEN);

    let adapter_with_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/adapters/v1/loki/push")
                .header("authorization", "Bearer sp_src_valid")
                .header("origin", "https://evil.example.test")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adapter_with_origin.status(), StatusCode::FORBIDDEN);

    let adapter_big_gzip = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/adapters/v1/prometheus/write")
                .header("authorization", "Bearer sp_src_valid")
                .header("content-encoding", "gzip")
                .body(Body::from(vec![0u8; MAX_INGEST_COMPRESSED_BYTES + 1]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adapter_big_gzip.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let adapter_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/adapters/v1/conditions")
                .header("authorization", "Bearer sp_src_valid")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adapter_ok.status(), StatusCode::OK);

    // 4. Multi-header smuggling checks:
    //    4a. Duplicate Access-Control-Request-Headers (second header is disallowed) -> 403.
    let smuggle_acrh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/ingest/v1/batches")
                .header("origin", "https://app.example.test")
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "Content-Type")
                .header("access-control-request-headers", "X-Evil-Header")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(smuggle_acrh.status(), StatusCode::FORBIDDEN);

    //    4b. Duplicate Access-Control-Request-Method -> 403.
    let smuggle_acrm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/ingest/v1/batches")
                .header("origin", "https://app.example.test")
                .header("access-control-request-method", "POST")
                .header("access-control-request-method", "DELETE")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(smuggle_acrm.status(), StatusCode::FORBIDDEN);

    //    4c. Duplicate Content-Encoding on /ingest/v1/batches -> 415.
    let dup_ce = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/batches")
                .header("authorization", "Bearer sp_src_valid")
                .header("content-encoding", "gzip")
                .header("content-encoding", "br")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_ce.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    //    4d. Unsupported Content-Type on /ingest/v1/receipts -> 415.
    let bad_receipt_ct = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ingest/v1/receipts")
                .header("authorization", "Bearer sp_src_valid")
                .header("content-type", "text/plain")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_receipt_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    //    4e. Duplicate Host header on cookie-protected mutation -> 403.
    let dup_host = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/logout")
                .header("host", "sp.example.test")
                .header("host", "evil.example.test")
                .header("origin", "https://sp.example.test")
                .header(HEADER_CSRF_PRIMARY, "csrf-tok")
                .header("cookie", format!("{DEFAULT_HTTP_SESSION_COOKIE}=sess-tok"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_host.status(), StatusCode::FORBIDDEN);

    // 5. Readyz closed R-46 shape normalization: unready drops version/applied_cursor and sets
    //    bounded reason + latched_domains array.
    let readyz = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(readyz.status(), StatusCode::SERVICE_UNAVAILABLE);
    let rj = read_body_json(readyz).await;
    assert_eq!(rj["ready"], false);
    assert_eq!(rj["reason"], "unavailable");
    assert_eq!(rj["latched_domains"], serde_json::json!([]));
    assert!(rj.get("version").is_none());
    assert!(rj.get("applied_cursor").is_none());

    // 6. Strict JSON decoding rejects duplicate keys inside nested serde_json::Value payloads.
    let dup_json_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/commands")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header(HEADER_CSRF_PRIMARY, "csrf-tok")
                .header("cookie", format!("{DEFAULT_HTTP_SESSION_COOKIE}=sess-tok"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"command_id":"11111111111111111111111111111111","expected_revision":"1","kind":"create_org","payload":{"k":1,"k":2}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_json_resp.status(), StatusCode::BAD_REQUEST);

    // 7. UI bundle regressions:
    //    7a. Vite base64url hash containing `-` IS recognized as hashed immutable asset.
    assert!(is_hashed_asset("/assets/index-Ab12-Cd34.js"));
    assert!(!is_hashed_asset("/assets/plain-lowercase.js"));
    //    7b. Uppercase <SCRIPT> injection in replay-frame.html MUST be refused (None).
    assert!(
        replay_frame_csp(
            "<html><head><style>body{}</style><script>ok()</script><SCRIPT>evil()</SCRIPT></head></html>"
        )
        .is_none()
    );
    //    7c. POST /completely-unknown -> 404; POST /incidents (known UI route) -> 405.
    let post_unknown = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/completely-unknown-path")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_unknown.status(), StatusCode::NOT_FOUND);
    let post_known_ui = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/incidents")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_known_ui.status(), StatusCode::METHOD_NOT_ALLOWED);
}

struct VecChunkStream {
    chunks: std::collections::VecDeque<Result<Bytes, HttpFault>>,
}

impl sp_httpapi::ByteChunkStream for VecChunkStream {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, HttpFault>> {
        let item = self.chunks.pop_front();
        Box::pin(async move {
            match item {
                Some(Ok(b)) => Ok(Some(b)),
                Some(Err(e)) => Err(e),
                None => Ok(None),
            }
        })
    }
}

struct StreamingTestArtifacts {
    abort_on_second: bool,
}

impl sp_httpapi::ArtifactsBackend for StreamingTestArtifacts {
    fn upload_artifact<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: String,
        _: Bytes,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"artifact_id": id_n(99).to_string()})) })
    }

    fn read_artifact<'a>(
        &'a self,
        _: &'a CallerIdentity,
        req: sp_httpapi::ArtifactReadRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::ArtifactDownloadResponse, HttpFault>> {
        let abort_on_second = self.abort_on_second;
        Box::pin(async move {
            let mut chunks = std::collections::VecDeque::new();
            chunks.push_back(Ok(Bytes::from_static(b"chunk-one-")));
            if abort_on_second {
                chunks.push_back(Err(HttpFault::from(Cause::Forbidden)));
            } else {
                chunks.push_back(Ok(Bytes::from_static(b"chunk-two")));
            }
            let content_type = match req.operation {
                sp_httpapi::ArtifactReadOp::Read => "application/octet-stream".to_owned(),
                sp_httpapi::ArtifactReadOp::Sources => "application/json".to_owned(),
            };
            Ok(sp_httpapi::ArtifactDownloadResponse {
                content_type,
                etag: "\"sha256-deadbeef\"".to_owned(),
                content_length: 19,
                content_disposition: "attachment; filename=\"bundle.map\"".to_owned(),
                stream: Box::new(VecChunkStream { chunks }),
            })
        })
    }
}

struct StreamingTestWorkflow;

impl sp_httpapi::WorkflowBackend for StreamingTestWorkflow {
    fn investigate<'a>(
        &'a self,
        _: &'a CallerIdentity,
        _: sp_httpapi::InvestigateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn action<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: sp_httpapi::ActionRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn policies<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: sp_httpapi::PolicyMutationRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn exports<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        _: sp_httpapi::ExportRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn lifecycle_operation<'a>(
        &'a self,
        _: &'a CallerIdentity,
        id: Id,
        _: Option<Id>,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            Ok(LifecycleOperationView {
                id: id.to_string(),
                kind: "op".to_owned(),
                phase: "complete".to_owned(),
                generation: "1".to_owned(),
                progress: 100,
                safe_reason: None,
                operation: Some(id.to_string()),
                source: None,
                org: None,
                ..Default::default()
            })
        })
    }

    fn handle_workflow_route<'a>(
        &'a self,
        _: AuthContext,
        _: &'static str,
        _: &'a CallerIdentity,
        _: sp_httpapi::ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Ok(serde_json::json!({"ok": true})) })
    }

    fn stream_replay<'a>(
        &'a self,
        _: AuthContext,
        _: &'a CallerIdentity,
        req: sp_httpapi::ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<sp_httpapi::ReplayStreamResponse, HttpFault>> {
        Box::pin(async move {
            if req.probe == Some(true) {
                return Ok(sp_httpapi::ReplayStreamResponse::ProbeOk(
                    serde_json::json!({"ok": true, "replay": req.replay}),
                ));
            }
            let mut chunks = std::collections::VecDeque::new();
            chunks.push_back(Ok(Bytes::from_static(b"{\"kind\":\"open\"}\n")));
            chunks.push_back(Ok(Bytes::from_static(b"{\"kind\":\"end\"}\n")));
            Ok(sp_httpapi::ReplayStreamResponse::Ndjson(Box::new(
                VecChunkStream { chunks },
            )))
        })
    }
}

#[tokio::test]
async fn phase5_streaming_artifacts_replays_admin_kinds_and_version_conflict() {
    // 1. Singular admin/read kinds deserialize to canonical variants.
    for (wire, expected) in [
        ("organization", sp_httpapi::AdminReadKind::Orgs),
        ("team", sp_httpapi::AdminReadKind::Teams),
        ("sso", sp_httpapi::AdminReadKind::SsoProviders),
        ("source", sp_httpapi::AdminReadKind::Sources),
        ("source_policy", sp_httpapi::AdminReadKind::SourcePolicies),
        ("destination", sp_httpapi::AdminReadKind::Destinations),
        ("retention", sp_httpapi::AdminReadKind::Retention),
        ("audit", sp_httpapi::AdminReadKind::Audit),
    ] {
        let parsed: sp_httpapi::AdminReadKind =
            serde_json::from_str(&format!("\"{wire}\"")).unwrap();
        assert_eq!(parsed, expected);
    }

    // 2. VersionConflict maps to 409 Conflict with current_version.
    let mapping = sp_httpapi::HttpFault::VersionConflict {
        detail: "incident_version_conflict",
        current_version: 7,
    }
    .to_mapping(
        sp_httpapi::OperationKind::Api,
        id_n(99),
        &sp_httpapi::FixedRetryAfter::new(1),
    )
    .expect("version conflict mapping");
    assert_eq!(mapping.status, StatusCode::CONFLICT);
    assert_eq!(mapping.envelope.code, "conflict");
    assert_eq!(mapping.envelope.detail, "incident_version_conflict");
    assert_eq!(mapping.envelope.current_version.as_deref(), Some("7"));

    // 3. Streaming artifact read + ETag + query rejection + mid-stream abort.
    let env = setup_env(false).await;
    let make_app = |abort_on_second: bool| {
        let mut backends = ApiBackends::phase3(
            env.health.clone(),
            Arc::new(RealAuthAdapter::new(
                env.auth_svc.clone(),
                env.clock.clone(),
            )),
            Arc::new(MockAdmin),
            env.ingest.clone(),
            Arc::new(MockLive),
        );
        backends.artifacts = Arc::new(StreamingTestArtifacts { abort_on_second });
        backends.workflow = Arc::new(StreamingTestWorkflow);
        let mut cfg = ApiRouterConfig::new(env.cursor_key.clone());
        cfg.clock = env.clock.clone();
        build_router(Arc::new(backends), cfg)
    };
    let app = make_app(false);
    let cookie_hdr = format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie);

    let query_rejected = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/artifacts?id=11111111111111111111111111111111")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header("cookie", &cookie_hdr)
                .header(HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"operation":"read","org":"11111111111111111111111111111111","project":"22222222222222222222222222222222","id":"33333333333333333333333333333333"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(query_rejected.status(), StatusCode::BAD_REQUEST);

    let read_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/artifacts")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header("cookie", &cookie_hdr)
                .header(HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"operation":"read","org":"11111111111111111111111111111111","project":"22222222222222222222222222222222","id":"33333333333333333333333333333333"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_ok.status(), StatusCode::OK);
    assert_eq!(
        read_ok.headers().get("etag").unwrap(),
        "\"sha256-deadbeef\""
    );
    assert_eq!(read_ok.headers().get("content-length").unwrap(), "19");
    assert_eq!(
        read_ok.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let body_bytes = read_ok.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body_bytes[..], b"chunk-one-chunk-two");

    // 4. Mid-stream revocation aborts body read cleanly with an error.
    let abort_app = make_app(true);
    let read_abort = abort_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/artifacts")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header("cookie", &cookie_hdr)
                .header(HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"operation":"read","org":"11111111111111111111111111111111","project":"22222222222222222222222222222222","id":"33333333333333333333333333333333"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_abort.status(), StatusCode::OK);
    assert!(read_abort.into_body().collect().await.is_err());

    // 5. Replay stream probe + NDJSON stream + query rejection.
    let replay_query_rejected = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/replays/stream?session=abc")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header("cookie", &cookie_hdr)
                .header(HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"org":"11111111111111111111111111111111","project":"22222222222222222222222222222222","replay":"33333333333333333333333333333333"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_query_rejected.status(), StatusCode::BAD_REQUEST);

    let replay_probe = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/replays/stream")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header("cookie", &cookie_hdr)
                .header(HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"org":"11111111111111111111111111111111","project":"22222222222222222222222222222222","replay":"33333333333333333333333333333333","probe":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_probe.status(), StatusCode::OK);
    let probe_json = read_body_json(replay_probe).await;
    assert_eq!(probe_json["ok"], true);

    let replay_stream = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/replays/stream")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header("cookie", &cookie_hdr)
                .header(HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"org":"11111111111111111111111111111111","project":"22222222222222222222222222222222","replay":"33333333333333333333333333333333"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_stream.status(), StatusCode::OK);
    assert_eq!(
        replay_stream.headers().get("content-type").unwrap(),
        "application/x-ndjson"
    );
    let ndjson_bytes = replay_stream
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        &ndjson_bytes[..],
        b"{\"kind\":\"open\"}\n{\"kind\":\"end\"}\n"
    );
}

#[tokio::test]
async fn streaming_body_is_strictly_demand_driven_zero_prefetch_on_mid_stream_revocation() {
    use sp_httpapi::{
        ArtifactDownloadResponse, ArtifactReadRequest, ArtifactsBackend, ByteChunkStream,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct LiveFenceStream {
        step: usize,
        revoked: Arc<AtomicBool>,
        pulls: Arc<AtomicUsize>,
    }

    impl ByteChunkStream for LiveFenceStream {
        fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, HttpFault>> {
            Box::pin(async move {
                self.pulls.fetch_add(1, Ordering::SeqCst);
                if self.revoked.load(Ordering::SeqCst) {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                match self.step {
                    0 => {
                        self.step = 1;
                        Ok(Some(Bytes::from_static(b"chunk-zero")))
                    }
                    1 => {
                        self.step = 2;
                        Ok(Some(Bytes::from_static(b"chunk-one")))
                    }
                    _ => Ok(None),
                }
            })
        }
    }

    struct FenceArtifacts {
        revoked: Arc<AtomicBool>,
        pulls: Arc<AtomicUsize>,
    }

    impl ArtifactsBackend for FenceArtifacts {
        fn upload_artifact<'a>(
            &'a self,
            _ctx: AuthContext,
            _caller: &'a CallerIdentity,
            _content_type: String,
            _body: Bytes,
        ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
            Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
        }

        fn read_artifact<'a>(
            &'a self,
            _caller: &'a CallerIdentity,
            _req: ArtifactReadRequest,
        ) -> BoxFuture<'a, Result<ArtifactDownloadResponse, HttpFault>> {
            let revoked = self.revoked.clone();
            let pulls = self.pulls.clone();
            Box::pin(async move {
                Ok(ArtifactDownloadResponse {
                    content_type: "application/json".to_owned(),
                    content_length: 19,
                    etag: "\"sha256-livefence\"".to_owned(),
                    content_disposition: "attachment; filename=\"a.map\"".to_owned(),
                    stream: Box::new(LiveFenceStream {
                        step: 0,
                        revoked,
                        pulls,
                    }),
                })
            })
        }
    }

    let env = setup_env(false).await;
    let revoked = Arc::new(AtomicBool::new(false));
    let pulls = Arc::new(AtomicUsize::new(0));
    let mut backends = ApiBackends::phase3(
        env.health.clone(),
        Arc::new(RealAuthAdapter::new(
            env.auth_svc.clone(),
            env.clock.clone(),
        )),
        Arc::new(MockAdmin),
        env.ingest.clone(),
        Arc::new(MockLive),
    );
    backends.artifacts = Arc::new(FenceArtifacts {
        revoked: revoked.clone(),
        pulls: pulls.clone(),
    });
    let mut cfg = ApiRouterConfig::new(env.cursor_key.clone());
    cfg.clock = env.clock.clone();
    let app = build_router(Arc::new(backends), cfg);
    let cookie_hdr = format!("{DEFAULT_HTTP_SESSION_COOKIE}={}", env.session_cookie);

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/artifacts")
                .header("host", "sp.example.test")
                .header("origin", "https://sp.example.test")
                .header("cookie", &cookie_hdr)
                .header(HEADER_CSRF_PRIMARY, &env.csrf_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"operation":"read","org":"11111111111111111111111111111111","project":"22222222222222222222222222222222","id":"33333333333333333333333333333333"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        0,
        "must not prefetch chunk 0 before body is polled"
    );

    let mut body = resp.into_body();
    let first = body
        .frame()
        .await
        .expect("first frame")
        .expect("ok frame")
        .into_data()
        .expect("data");
    assert_eq!(&first[..], b"chunk-zero");
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        1,
        "must not prefetch chunk 1 before caller polls again"
    );

    // Revoke BEFORE chunk 1 is pulled -> next poll MUST abort cleanly!
    revoked.store(true, Ordering::SeqCst);
    let second = body.frame().await.expect("abort frame");
    assert!(
        second.is_err(),
        "mid-stream revocation must abort chunk 1 without releasing bytes"
    );
}
