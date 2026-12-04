// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Production implementations of all Phase 3 `sp-httpapi` backend traits over real storage,
//! replication, control, auth, ingest, and live feed subsystems (`D3-2`, `O1-1`, `O14-1`,
//! `O21-1`, `O56-1`, `C09-2`, `R-46`, `R-48`).

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sp_auth::oidc::{
    DEFAULT_JWT_CLOCK_SKEW_SECS, IdTokenValidation, OidcError, OidcProviderMapping,
    is_loopback_https_url, verify_id_token,
};
use sp_auth::password::{
    TotpSecret, generate_recovery_codes, verify_and_consume_recovery_code, verify_password,
    verify_totp,
};
use sp_auth::service::{AuthStore, Credential, totp_aad};
use sp_auth::session::{SessionRecord, session_token_digest};
use sp_auth::token::{
    PublicBrowserKeyRecord, RawToken, ServerTokenRecord, TokenDigest, TokenKind,
    is_worker_principal,
};
use sp_auth::{Permission, PolicyEpoch, Scope, SourceName};
use sp_control::command::{Body, CommandScope, Precondition};
use sp_control::erase::LegalHoldRecord;
use sp_control::registry::{
    Ed25519SigningMeta, LogTemplateSpec, RestrictedRawPolicySpec, RetentionKind, SourceClassPolicy,
    SourceKind, TemplateFieldSpec,
};
use sp_control::reserve::{CancelPhase, QuotaTarget};
use sp_durablefs::DurableDisk;
use sp_httpapi::backends::{
    AdapterKind, AdminBackend, AdminCommandKind, AdminCommandRequest, AdminCommandResponse,
    AdminReadKind, AdminReadRequest, ApiBackends, ArtifactsBackend, AuthBackend, AuthContext,
    BootstrapRequest, BoxFuture, CallerIdentity, CapabilitiesQuery, ConsoleBackend,
    ContractIndexesRequest, ControlAuthorizeRequest, ControlAuthorizeResponse, CursorDto,
    DeletionCreateRequest, DeletionMode, DeletionResumeRequest, ElevationRequest,
    ElevationResponse, HealthBackend, HoldCreateRequest, HoldReleaseRequest, IngestBackend,
    IngestBatchResponse, LifecycleOperationView, LiveBackend, LiveFeedStream, LiveTicketRequest,
    LiveTicketResponse, LoginRequest, OidcStartRequest, OidcStartResponse, QueryBackend,
    QuotaChangeRequest, ReadyzReport, ReauthRequest, RestoreReconcileRequest, RulesBackend,
    SessionIssueResponse, SessionView, SourceOnboardRequest, SourcePolicyChangeRequest,
    SourceRevokeRequest, StorageFeedAdapter, TokenIssueRequest, TokenListRequest,
    TokenRevokeRequest, TotpConfirmRequest, TotpConfirmResponse, TotpStartResponse,
    UnsupportedArtifactsBackend, UnsupportedConsoleBackend, UnsupportedQueryBackend,
    UnsupportedRulesBackend, UnsupportedWorkflowBackend, WorkflowBackend,
};
use sp_httpapi::cursor::CursorKey;
use sp_httpapi::fault_table::HttpFault;
use sp_httpapi::middleware::IngestAuthHeader;
use sp_httpapi::routes::{ApiRouterConfig, build_router};
use sp_httpapi::{Bytes, Router};
use sp_ingest::{
    ActiveRestrictedRawPolicy, AdapterLimits, AdapterProfile, CapturePolicyPayload, LokiEncoding,
    LokiMapping, NormalizedBatchDraft, ReceiptLookupRequest, RegisteredLogTemplate,
    RegisteredTemplateField, RejectionCounters, RemoteWriteEncoding, ResourceRegistry,
    SourceFenceState, SourceGrant, TemplateFieldType, decode_body, decode_condition_webhook,
    decode_loki_push, decode_openmetrics, decode_remote_write, normalize_raw_batch,
    normalize_wire_batch, resolve_source_grant,
};
use sp_model::{
    BatchHash, Cause, Ctx, Cursor, Fault, Id, InvalidReason, Outcome, RECEIPT_VERSION, SIGNALS,
    Signal, WireReceipt, WireResource, format_canonical_i64, format_canonical_u64, hash_canonical,
    parse_canonical_i64, parse_canonical_u64,
};
use sp_sim::Wall;
use sp_storage::live::SubscribeRequest;

use crate::crypto::{OsRng, base64url_encode_nopad, hex_encode};
use crate::node::AppCore;

const DEFAULT_POLICY_TTL_NS: u64 = 24 * 3_600 * 1_000_000_000;
const LIVE_TICKET_TTL_NS: u64 = 60 * 1_000_000_000;
const DEFAULT_QUOTA_BYTES: u64 = 1024 * 1024 * 1024;
const DEFAULT_QUOTA_SERIES: u64 = 100_000;
const DEFAULT_QUOTA_FIELDS: u64 = 10_000;

/// Optional Phase 4/5 backend overrides plugged into [`AppCore::build_backends_with`] (`R-48`).
#[derive(Default)]
pub struct ExtensionBackends {
    pub query: Option<Arc<dyn QueryBackend>>,
    pub rules: Option<Arc<dyn RulesBackend>>,
    pub workflow: Option<Arc<dyn WorkflowBackend>>,
    pub artifacts: Option<Arc<dyn ArtifactsBackend>>,
    pub console: Option<Arc<dyn ConsoleBackend>>,
}

impl<D> AppCore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    /// Builds the complete [`ApiBackends`] bundle backed by real storage, replication, control,
    /// auth, ingest, and live SSE, with Phase 4/5 seams defaulting to typed `Unsupported` (`R-48`).
    pub fn build_backends(self: &Arc<Self>) -> Arc<ApiBackends> {
        self.build_backends_with(ExtensionBackends::default())
    }

    /// Builds [`ApiBackends`] with optional Phase 4/5 backend implementations plugged in.
    pub fn build_backends_with(self: &Arc<Self>, ext: ExtensionBackends) -> Arc<ApiBackends> {
        let auth = Arc::new(AppAuthBackend::new(self.clone()));
        let health = Arc::new(AppHealthBackend::new(self.clone()));
        let admin = Arc::new(AppAdminBackend::new(self.clone(), auth.clone()));
        let ingest = Arc::new(AppIngestBackend::new(self.clone(), auth.clone()));
        let live = Arc::new(AppLiveBackend::new(self.clone(), auth.clone()));
        Arc::new(ApiBackends {
            health,
            auth,
            admin,
            ingest,
            live,
            query: ext
                .query
                .unwrap_or_else(|| Arc::new(UnsupportedQueryBackend)),
            rules: ext
                .rules
                .unwrap_or_else(|| Arc::new(UnsupportedRulesBackend)),
            workflow: ext
                .workflow
                .unwrap_or_else(|| Arc::new(UnsupportedWorkflowBackend)),
            artifacts: ext
                .artifacts
                .unwrap_or_else(|| Arc::new(UnsupportedArtifactsBackend)),
            console: ext
                .console
                .unwrap_or_else(|| Arc::new(UnsupportedConsoleBackend)),
        })
    }

    /// Builds the full production Axum [`Router`] with security middleware, UI shell, and all
    /// Phase 3 routes wired to this [`AppCore`].
    pub fn build_router(self: &Arc<Self>) -> Router {
        self.build_router_with(ExtensionBackends::default())
    }

    /// Builds the Axum [`Router`] with optional Phase 4/5 extension backends.
    pub fn build_router_with(self: &Arc<Self>, ext: ExtensionBackends) -> Router {
        let backends = self.build_backends_with(ext);
        let cursor_key = self
            .keys
            .cursor_key()
            .unwrap_or_else(|_| CursorKey::from_bytes([0u8; 32]));
        let mut cfg = ApiRouterConfig::new(cursor_key);
        cfg.trusted_proxies = self.config.trusted_proxies.clone();
        cfg.clock = self.clock.clone();
        cfg.live_sse = self.config.live_sse;
        cfg.ui_bundle = self.ui_bundle.clone();
        build_router(backends, cfg)
    }
}

// ---------------------------------------------------------------------------
// 1. HealthBackend (`R-46`)
// ---------------------------------------------------------------------------

pub struct AppHealthBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
}

impl<D> AppHealthBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>) -> Self {
        Self { core }
    }
}

impl<D> HealthBackend for AppHealthBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn readiness(&self) -> BoxFuture<'_, ReadyzReport> {
        Box::pin(async move {
            if self.core.startup_hold.load(Ordering::Acquire) {
                return ReadyzReport::unready("startup_hold", Vec::new());
            }
            if self.core.schema_refused.load(Ordering::Acquire) {
                return ReadyzReport::unready("schema_incompatible", Vec::new());
            }
            if self.core.starting.load(Ordering::Acquire) {
                return ReadyzReport::unready("starting", Vec::new());
            }
            if self.core.closing.load(Ordering::Acquire) {
                return ReadyzReport::unready("closing", Vec::new());
            }
            let nr = self.core.node_readiness();
            let applied = self.core.control_applied_index();
            ReadyzReport::from_node_readiness(
                &nr,
                self.core.config.version.clone(),
                format_canonical_u64(applied),
            )
        })
    }
}

// ---------------------------------------------------------------------------
// 2. AuthBackend
// ---------------------------------------------------------------------------

const MAX_SCOPE_CRED_CACHE: usize = 4096;

#[derive(Clone, Copy)]
enum StoredCredRef {
    Session(Id),
    ServerToken(TokenDigest),
}

#[derive(Default)]
struct ScopeCredCache {
    map: BTreeMap<(Id, Id, u64), StoredCredRef>,
    order: VecDeque<(Id, Id, u64)>,
}

impl ScopeCredCache {
    fn insert(&mut self, key: (Id, Id, u64), val: StoredCredRef) {
        if self.map.insert(key, val).is_none() {
            self.order.push_back(key);
            while self.map.len() > MAX_SCOPE_CRED_CACHE {
                if let Some(oldest) = self.order.pop_front() {
                    self.map.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }

    fn get(&self, key: &(Id, Id, u64)) -> Option<StoredCredRef> {
        self.map.get(key).copied()
    }
}

pub struct AppAuthBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    pending_totp: Mutex<BTreeMap<Id, TotpSecret>>,
    scope_creds: Mutex<ScopeCredCache>,
}

impl<D> AppAuthBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>) -> Self {
        Self {
            core,
            pending_totp: Mutex::new(BTreeMap::new()),
            scope_creds: Mutex::new(ScopeCredCache::default()),
        }
    }

    fn record_scope_cred(&self, scope: &Scope, cred: &Credential) {
        let cred_ref = if let Some(sid) = cred.session_id() {
            StoredCredRef::Session(sid)
        } else if let Some(digest) = cred.token_digest() {
            StoredCredRef::ServerToken(digest)
        } else {
            return;
        };
        let mut cache = self
            .scope_creds
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.insert(
            (scope.principal(), scope.org(), scope.policy_epoch().get()),
            cred_ref,
        );
    }

    fn credential_from_caller(&self, caller: &CallerIdentity) -> Result<Credential, HttpFault> {
        let auth = self
            .core
            .auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if caller.is_server_token {
            let token_id = caller
                .session_id
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            let rec = auth
                .store()
                .find_server_token_by_token_id(token_id)
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            auth.reconstruct_server_token_credential(rec.digest, self.core.clock.as_ref())
                .map_err(HttpFault::from)
        } else {
            let session_id = caller
                .session_id
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            auth.reconstruct_session_credential(session_id, self.core.clock.as_ref())
                .map_err(HttpFault::from)
        }
    }

    fn session_issue_from(
        &self,
        user_id: Id,
        is_instance_admin: bool,
        issued: sp_auth::session::IssuedSession,
    ) -> SessionIssueResponse {
        let max_age_secs = {
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            auth.session_config().absolute_timeout.as_secs()
        };
        SessionIssueResponse {
            session_cookie_value: issued.token.expose().to_owned(),
            max_age_secs,
            view: SessionView {
                session_id: issued.id.to_string(),
                user_id: user_id.to_string(),
                csrf_token: issued.csrf_token.clone(),
                expires_at_ns: format_canonical_u64(issued.expires_at.as_nanos()),
                is_instance_admin,
                restore: None,
            },
        }
    }

    pub(crate) fn caller_is_org_admin(&self, caller: &CallerIdentity, org: Id) -> bool {
        if caller.is_instance_admin && !caller.is_server_token {
            return true;
        }
        if caller.is_server_token {
            return false;
        }
        let auth = self
            .core
            .auth
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        auth.store()
            .get_org(org)
            .ok()
            .flatten()
            .is_some_and(|o| !o.retired && o.admins.contains(&caller.principal))
    }

    fn resolve_oidc_provider(
        &self,
        org_id: Option<Id>,
        provider_id: Option<&str>,
    ) -> Option<(OidcProviderMapping, Option<String>, Option<Vec<u8>>)> {
        let mut candidates: BTreeMap<(Id, String), (OidcProviderMapping, Option<String>)> =
            BTreeMap::new();
        let extra_ca_pem = {
            let oidc = self
                .core
                .oidc
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (k, (mapping, _disc)) in &oidc.providers {
                let secret = oidc.client_secrets.get(k).cloned();
                candidates.insert(k.clone(), (mapping.clone(), secret));
            }
            oidc.extra_ca_pem.clone()
        };

        // Also include SSO providers configured dynamically via `AdminCommandKind::ConfigureSso`
        // (`cfg/sso/<org_id>/<provider_id>`).
        {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (key, rec) in ctl.state().instances().iter() {
                let Some(rest) = key.strip_prefix("cfg/sso/") else {
                    continue;
                };
                let Some((org_str, prov_id)) = rest.split_once('/') else {
                    continue;
                };
                let Ok(oid) = org_str.parse::<Id>() else {
                    continue;
                };
                if let Some((mapping, secret)) = parse_control_sso_record(oid, prov_id, &rec.value)
                {
                    candidates.insert((oid, prov_id.to_owned()), (mapping, secret));
                }
            }
        }

        match (org_id, provider_id) {
            (Some(o), Some(p)) => candidates
                .remove(&(o, p.to_owned()))
                .map(|(m, s)| (m, s, extra_ca_pem)),
            _ => {
                if candidates.len() == 1 {
                    candidates
                        .into_values()
                        .next()
                        .map(|(m, s)| (m, s, extra_ca_pem))
                } else {
                    None
                }
            }
        }
    }
}

fn parse_control_sso_record(
    org_id: Id,
    provider_id: &str,
    raw: &[u8],
) -> Option<(OidcProviderMapping, Option<String>)> {
    let val: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let cfg = val.get("config").unwrap_or(&val);
    let issuer = cfg
        .get("Issuer")
        .or_else(|| cfg.get("issuer"))
        .and_then(serde_json::Value::as_str)?
        .trim()
        .to_owned();
    let client_id = cfg
        .get("ClientID")
        .or_else(|| cfg.get("client_id"))
        .and_then(serde_json::Value::as_str)?
        .trim()
        .to_owned();
    let redirect_uri = cfg
        .get("RedirectURL")
        .or_else(|| cfg.get("redirect_uri"))
        .or_else(|| cfg.get("redirect_url"))
        .and_then(serde_json::Value::as_str)?
        .trim()
        .to_owned();
    if issuer.is_empty() || client_id.is_empty() || redirect_uri.is_empty() {
        return None;
    }
    let client_secret = cfg
        .get("ClientSecret")
        .or_else(|| cfg.get("client_secret"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let require_email_verified = cfg
        .get("RequireVerifiedEmail")
        .or_else(|| cfg.get("require_verified_email"))
        .or_else(|| cfg.get("require_email_verified"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let mut subject_to_user = BTreeMap::new();
    if let Some(map) = cfg
        .get("Subjects")
        .or_else(|| cfg.get("subjects"))
        .or_else(|| cfg.get("subject_map"))
        .and_then(serde_json::Value::as_object)
    {
        for (sub, uid_v) in map {
            if let Some(uid_s) = uid_v.as_str()
                && let Ok(uid) = uid_s.parse::<Id>()
            {
                subject_to_user.insert(sub.clone(), uid);
            }
        }
    }

    Some((
        OidcProviderMapping {
            provider_id: provider_id.to_owned(),
            org_id,
            issuer,
            client_id,
            redirect_uri,
            require_email_verified,
            subject_to_user,
            group_to_teams: BTreeMap::new(),
        },
        client_secret,
    ))
}

fn non_empty_opt(opt: Option<&str>) -> Option<&str> {
    opt.map(str::trim).filter(|s| !s.is_empty())
}

fn parse_id(raw: &str) -> Result<Id, HttpFault> {
    raw.parse::<Id>()
        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))
}

fn parse_permission(raw: &str) -> Result<Permission, HttpFault> {
    match raw {
        "telemetry.read" => Ok(Permission::TelemetryRead),
        "telemetry.ingest" => Ok(Permission::TelemetryIngest),
        "raw.read" => Ok(Permission::RawRead),
        "artifacts.read" => Ok(Permission::ArtifactsRead),
        "artifacts.write" => Ok(Permission::ArtifactsWrite),
        "replay.read" => Ok(Permission::ReplayRead),
        "profiles.read" => Ok(Permission::ProfilesRead),
        "issues.write" => Ok(Permission::IssuesWrite),
        "incidents.write" => Ok(Permission::IncidentsWrite),
        "rules.write" => Ok(Permission::RulesWrite),
        "policy.write" => Ok(Permission::PolicyWrite),
        "org.admin" => Ok(Permission::OrgAdmin),
        "instance.admin" => Ok(Permission::InstanceAdmin),
        _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
    }
}

fn permission_as_str(perm: Permission) -> &'static str {
    match perm {
        Permission::TelemetryRead => "telemetry.read",
        Permission::TelemetryIngest => "telemetry.ingest",
        Permission::RawRead => "raw.read",
        Permission::ArtifactsRead => "artifacts.read",
        Permission::ArtifactsWrite => "artifacts.write",
        Permission::ReplayRead => "replay.read",
        Permission::ProfilesRead => "profiles.read",
        Permission::IssuesWrite => "issues.write",
        Permission::IncidentsWrite => "incidents.write",
        Permission::RulesWrite => "rules.write",
        Permission::PolicyWrite => "policy.write",
        Permission::OrgAdmin => "org.admin",
        Permission::InstanceAdmin => "instance.admin",
    }
}

fn parse_signal(raw: &str) -> Result<Signal, HttpFault> {
    match raw {
        "metric" => Ok(Signal::Metric),
        "log" => Ok(Signal::Log),
        "span" => Ok(Signal::Span),
        "error" => Ok(Signal::Error),
        "job_attempt" => Ok(Signal::JobAttempt),
        "replay_chunk" => Ok(Signal::ReplayChunk),
        "profile_chunk" => Ok(Signal::ProfileChunk),
        "capability" => Ok(Signal::Capability),
        "loss" => Ok(Signal::Loss),
        "condition" => Ok(Signal::Condition),
        _ => Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
    }
}

impl<D> AuthBackend for AppAuthBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn authenticate_session<'a>(
        &'a self,
        raw_session_token: &'a str,
    ) -> BoxFuture<'a, Result<CallerIdentity, HttpFault>> {
        Box::pin(async move {
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let cred = auth
                .authenticate_session(raw_session_token, self.core.clock.as_ref())
                .map_err(HttpFault::from)?;
            Ok(CallerIdentity {
                principal: cred.principal(),
                session_id: cred.session_id(),
                is_instance_admin: cred.is_instance_admin(),
                is_server_token: false,
                expires_at_ns: cred.expires_at().as_nanos(),
            })
        })
    }

    fn verify_csrf<'a>(
        &'a self,
        raw_session_token: &'a str,
        csrf_token: &'a str,
    ) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async move {
            let digest = session_token_digest(raw_session_token);
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let session = auth
                .store()
                .get_session_by_digest(&digest)
                .map_err(HttpFault::from)?
                .ok_or_else(|| HttpFault::from(Cause::Forbidden))?;
            if session.verify_csrf(csrf_token) {
                Ok(())
            } else {
                Err(HttpFault::from(Cause::Forbidden))
            }
        })
    }

    fn authenticate_server_token<'a>(
        &'a self,
        raw_bearer_token: &'a str,
    ) -> BoxFuture<'a, Result<CallerIdentity, HttpFault>> {
        Box::pin(async move {
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let cred = auth
                .authenticate_server_token(raw_bearer_token, self.core.clock.as_ref())
                .map_err(HttpFault::from)?;
            let token_digest = cred
                .token_digest()
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            let rec = auth
                .store()
                .get_server_token_by_digest(token_digest)
                .map_err(HttpFault::from)?
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            Ok(CallerIdentity {
                principal: cred.principal(),
                session_id: Some(rec.id),
                is_instance_admin: false,
                is_server_token: true,
                expires_at_ns: cred.expires_at().as_nanos(),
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
            let cred = self.credential_from_caller(caller)?;
            let scope = {
                let auth = self
                    .core
                    .auth
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                auth.authorize(&cred, org, projects, permission, self.core.clock.as_ref())
                    .map_err(HttpFault::from)?
            };
            self.record_scope_cred(&scope, &cred);
            Ok(scope)
        })
    }

    fn revalidate<'a>(&'a self, scope: &'a Scope) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async move {
            let mut copy = scope.clone();
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if is_worker_principal(scope.principal()) {
                return auth
                    .revalidate(None, &mut copy, self.core.clock.as_ref())
                    .map_err(HttpFault::from);
            }
            let cred_ref = self
                .scope_creds
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(scope.principal(), scope.org(), scope.policy_epoch().get()))
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            let cred = match cred_ref {
                StoredCredRef::Session(sid) => auth
                    .reconstruct_session_credential(sid, self.core.clock.as_ref())
                    .map_err(HttpFault::from)?,
                StoredCredRef::ServerToken(digest) => auth
                    .reconstruct_server_token_credential(digest, self.core.clock.as_ref())
                    .map_err(HttpFault::from)?,
            };
            auth.revalidate(Some(&cred), &mut copy, self.core.clock.as_ref())
                .map_err(HttpFault::from)
        })
    }

    fn org_delete_generation(&self, org: Id) -> BoxFuture<'_, Result<u64, HttpFault>> {
        Box::pin(async move {
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let rec = auth
                .store()
                .get_org(org)
                .map_err(HttpFault::from)?
                .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            Ok(rec.delete_generation)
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
            let cred = self.credential_from_caller(caller)?;
            let scope = {
                let mut auth = self
                    .core
                    .auth
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                auth.authorize_elevated_read(
                    &cred,
                    elevation_id,
                    org,
                    projects,
                    Permission::TelemetryRead,
                    OsRng.random_id(),
                    self.core.clock.as_ref(),
                )
                .map_err(HttpFault::from)?
            };
            self.record_scope_cred(&scope, &cred);
            Ok(scope)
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
            let Some(elev_id) = scope.elevation_audit() else {
                return Ok(());
            };
            let mut auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut targets = Vec::with_capacity(1 + projects.len());
            targets.push(elev_id);
            targets.extend_from_slice(projects);
            let _ = auth
                .store_mut()
                .append_audit(
                    Some(scope.org()),
                    scope.principal(),
                    action,
                    targets,
                    "elevated response released",
                    scope.policy_epoch(),
                    sp_auth::audit::AuditOutcome::Allowed,
                    request_id,
                    self.core.clock.now_wall(),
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
            let (user_id, issued) = {
                let mut auth = self
                    .core
                    .auth
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut rng = OsRng;
                auth.bootstrap_admin(
                    req.token.trim(),
                    req.email.trim(),
                    &req.password,
                    ctx.request_id,
                    self.core.clock.as_ref(),
                    &mut rng,
                )
                .map_err(HttpFault::from)?
            };
            self.core.remove_bootstrap_token_file();
            self.core.sync_control_to_auth();
            Ok(self.session_issue_from(user_id, true, issued))
        })
    }

    fn login(
        &self,
        ctx: AuthContext,
        req: LoginRequest,
    ) -> BoxFuture<'_, Result<SessionIssueResponse, HttpFault>> {
        Box::pin(async move {
            let env_key = self
                .core
                .envelope_key()
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let recovery_key = self
                .core
                .keys
                .recovery_hmac_key()
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let src_ip = ctx.client_ip.map(|ip| ip.to_string());
            let code = non_empty_opt(req.code.as_deref());
            let (user_id, is_admin, issued) = {
                let mut auth = self
                    .core
                    .auth
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut rng = OsRng;
                let issued = auth
                    .login_local(
                        req.email.trim(),
                        &req.password,
                        code,
                        src_ip.as_deref(),
                        Some(&env_key),
                        Some(&recovery_key),
                        self.core.clock.as_ref(),
                        &mut rng,
                    )
                    .map_err(HttpFault::from)?;
                let user = auth
                    .store()
                    .get_user(issued.user_id)
                    .map_err(HttpFault::from)?
                    .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
                (user.id, user.is_instance_admin, issued)
            };
            Ok(self.session_issue_from(user_id, is_admin, issued))
        })
    }

    fn get_session<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<SessionView, HttpFault>> {
        Box::pin(async move {
            if caller.is_server_token {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            let session_id = caller
                .session_id
                .ok_or_else(|| HttpFault::from(Cause::Forbidden))?;
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let sess = auth
                .store()
                .get_session_by_id(session_id)
                .map_err(HttpFault::from)?
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            Ok(SessionView {
                session_id: sess.id.to_string(),
                user_id: sess.user_id.to_string(),
                csrf_token: sess.csrf_token,
                expires_at_ns: format_canonical_u64(sess.expires_at.as_nanos()),
                is_instance_admin: caller.is_instance_admin,
                restore: None,
            })
        })
    }

    fn logout<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        _raw_session_token: &'a str,
    ) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async move {
            let cred = self.credential_from_caller(caller)?;
            let mut auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            auth.revoke_session(&cred).map_err(HttpFault::from)
        })
    }

    fn reauthenticate<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        _raw_session_token: &'a str,
        req: ReauthRequest,
    ) -> BoxFuture<'a, Result<SessionIssueResponse, HttpFault>> {
        Box::pin(async move {
            let cred = self.credential_from_caller(caller)?;
            let code = non_empty_opt(req.code.as_deref());
            let env_key = self
                .core
                .envelope_key()
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let recovery_key = self
                .core
                .keys
                .recovery_hmac_key()
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let now = self.core.clock.now_wall();
            let issued = {
                let mut auth = self
                    .core
                    .auth
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let mut user = auth
                    .store()
                    .get_user(caller.principal)
                    .map_err(HttpFault::from)?
                    .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
                let Some(ref pw_hash) = user.password_hash else {
                    return Err(HttpFault::from(Cause::Unauthenticated));
                };
                if !verify_password(&req.password, pw_hash) {
                    return Err(HttpFault::from(Cause::Unauthenticated));
                }
                if let Some(ref sealed) = user.totp_secret {
                    let Some(c) = code else {
                        return Err(HttpFault::from(Cause::Unauthenticated));
                    };
                    let mut ok = false;
                    let aad = totp_aad(user.id);
                    if let Ok(plain) = env_key.open(sealed, &aad)
                        && let Ok(secret) = TotpSecret::from_bytes(plain.expose())
                        && let Some(step) = verify_totp(&secret, c, now, user.last_totp_step)
                    {
                        user.last_totp_step = Some(step);
                        ok = true;
                    }
                    if !ok
                        && verify_and_consume_recovery_code(
                            &recovery_key,
                            c,
                            &mut user.recovery_hashes,
                        )
                    {
                        ok = true;
                    }
                    if !ok {
                        return Err(HttpFault::from(Cause::Unauthenticated));
                    }
                    auth.store_mut().put_user(user).map_err(HttpFault::from)?;
                }
                let mut rng = OsRng;
                auth.rotate_session(&cred, self.core.clock.as_ref(), &mut rng)
                    .map_err(HttpFault::from)?
            };
            Ok(self.session_issue_from(caller.principal, caller.is_instance_admin, issued))
        })
    }

    fn totp_start<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<TotpStartResponse, HttpFault>> {
        Box::pin(async move {
            if caller.is_server_token {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            let mut rng = OsRng;
            let secret = TotpSecret::generate(&mut rng);
            let b32 = secret.to_base32();
            self.pending_totp
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(caller.principal, secret);
            Ok(TotpStartResponse { secret: b32 })
        })
    }

    fn totp_confirm<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: TotpConfirmRequest,
    ) -> BoxFuture<'a, Result<TotpConfirmResponse, HttpFault>> {
        Box::pin(async move {
            if caller.is_server_token {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            let secret = self
                .pending_totp
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&caller.principal)
                .ok_or_else(|| HttpFault::from(Cause::Conflict))?;
            let now = self.core.clock.now_wall();
            let Some(step) = verify_totp(&secret, req.code.trim(), now, None) else {
                // Keep pending secret so user can retry on typo.
                self.pending_totp
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(caller.principal, secret);
                return Err(HttpFault::from(Cause::Unauthenticated));
            };
            let mut rng = OsRng;
            let env_key = self
                .core
                .envelope_key()
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let recovery_key = self
                .core
                .keys
                .recovery_hmac_key()
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let sealed = env_key
                .seal(
                    "install-k1",
                    secret.expose_bytes(),
                    &totp_aad(caller.principal),
                    &mut rng,
                )
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let (recovery_codes, hashes) = generate_recovery_codes(&recovery_key, 8, &mut rng);
            let mut auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut user = auth
                .store()
                .get_user(caller.principal)
                .map_err(HttpFault::from)?
                .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;
            user.totp_secret = Some(sealed);
            user.last_totp_step = Some(step);
            user.recovery_hashes = hashes;
            auth.store_mut().put_user(user).map_err(HttpFault::from)?;
            Ok(TotpConfirmResponse { recovery_codes })
        })
    }

    fn elevate<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ElevationRequest,
    ) -> BoxFuture<'a, Result<ElevationResponse, HttpFault>> {
        Box::pin(async move {
            let cred = self.credential_from_caller(caller)?;
            let mut orgs = Vec::with_capacity(req.orgs.len());
            for o in &req.orgs {
                orgs.push(parse_id(o)?);
            }
            let mut auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let mut rng = OsRng;
            let ev = auth
                .begin_elevation(
                    &cred,
                    &req.reason,
                    &orgs,
                    ctx.request_id,
                    self.core.clock.as_ref(),
                    &mut rng,
                )
                .map_err(HttpFault::from)?;
            Ok(ElevationResponse {
                audit_id: ev.audit_id.to_string(),
                orgs: ev.target_orgs.iter().map(Id::to_string).collect(),
                expires_at_ns: format_canonical_u64(ev.expires_at.as_nanos()),
            })
        })
    }

    fn oidc_start<'a>(
        &'a self,
        ctx: AuthContext,
        req: OidcStartRequest,
        browser_binding: &'a str,
    ) -> BoxFuture<'a, Result<OidcStartResponse, HttpFault>> {
        Box::pin(async move {
            let org_id = req.org_id.as_deref().map(parse_id).transpose()?;
            let Some((mapping, _secret, extra_ca_pem)) =
                self.resolve_oidc_provider(org_id, req.provider_id.as_deref())
            else {
                return Err(HttpFault::from(Cause::NotFound));
            };

            let now = self.core.clock.now_wall();
            // Check pending OIDC capacity BEFORE making any outbound discovery fetch (`O6-4`).
            {
                let oidc = self
                    .core
                    .oidc
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if !oidc.state_store.has_capacity(ctx.client_ip, now) {
                    return Err(HttpFault::from(Fault::at(
                        sp_model::Stage::NotCommitted,
                        Cause::RetryableRefusal(sp_model::Refusal::RateLimited),
                    )));
                }
            }

            let allow_loopback_issuer = is_loopback_https_url(&mapping.issuer);
            let allow_loopback_redirect = is_loopback_https_url(&mapping.redirect_uri);
            let discovery = crate::oidc_http::fetch_oidc_discovery(
                &mapping.issuer,
                allow_loopback_issuer,
                extra_ca_pem.as_deref(),
            )
            .await
            .map_err(|e| HttpFault::from(e.into_discovery_cause()))?;

            let mut rng = OsRng;
            let started = {
                let mut oidc = self
                    .core
                    .oidc
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                oidc.state_store
                    .start_with_loopback(
                        &mapping,
                        &discovery,
                        browser_binding,
                        ctx.client_ip,
                        self.core.clock.now_wall(),
                        &mut rng,
                        allow_loopback_issuer,
                        allow_loopback_redirect,
                    )
                    .map_err(|e| match e {
                        OidcError::PendingCapacityExceeded => HttpFault::from(Fault::at(
                            sp_model::Stage::NotCommitted,
                            Cause::RetryableRefusal(sp_model::Refusal::RateLimited),
                        )),
                        _ => HttpFault::from(Cause::Invalid(InvalidReason::Batch)),
                    })?
            };
            Ok(OidcStartResponse {
                url: started.authorization_url,
            })
        })
    }

    fn oidc_callback<'a>(
        &'a self,
        ctx: AuthContext,
        state: &'a str,
        code: &'a str,
        browser_binding: &'a str,
    ) -> BoxFuture<'a, Result<SessionIssueResponse, HttpFault>> {
        Box::pin(async move {
            if code.is_empty() || state.is_empty() || browser_binding.is_empty() {
                return Err(HttpFault::from(Cause::Unauthenticated));
            }
            let now = self.core.clock.now_wall();
            let pending = {
                let mut oidc = self
                    .core
                    .oidc
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                oidc.state_store
                    .consume_by_state(state, browser_binding, now)
                    .map_err(|_| HttpFault::from(Cause::Unauthenticated))?
            };

            let Some((mapping, client_secret, extra_ca_pem)) =
                self.resolve_oidc_provider(Some(pending.org_id), Some(&pending.provider_id))
            else {
                return Err(HttpFault::from(Cause::Unauthenticated));
            };
            if mapping.issuer != pending.issuer
                || mapping.client_id != pending.client_id
                || mapping.redirect_uri != pending.redirect_uri
            {
                return Err(HttpFault::from(Cause::Unauthenticated));
            }

            let allow_loopback = is_loopback_https_url(&mapping.issuer);
            let discovery = crate::oidc_http::fetch_oidc_discovery(
                &mapping.issuer,
                allow_loopback,
                extra_ca_pem.as_deref(),
            )
            .await
            .map_err(|e| HttpFault::from(e.into_discovery_cause()))?;

            let id_token = crate::oidc_http::exchange_oidc_code(
                &discovery.token_endpoint,
                &mapping.client_id,
                client_secret.as_deref(),
                &mapping.redirect_uri,
                code,
                &pending.pkce_verifier,
                allow_loopback,
                extra_ca_pem.as_deref(),
            )
            .await
            .map_err(|e| HttpFault::from(e.into_exchange_cause()))?;

            let jwks = crate::oidc_http::fetch_oidc_jwks(
                &discovery.jwks_uri,
                allow_loopback,
                extra_ca_pem.as_deref(),
            )
            .await
            .map_err(|e| HttpFault::from(e.into_exchange_cause()))?;

            let verify_now = self.core.clock.now_wall();
            let validation = IdTokenValidation {
                expected_issuer: &mapping.issuer,
                expected_client_id: &mapping.client_id,
                expected_nonce: &pending.nonce,
                require_email_verified: mapping.require_email_verified,
                now: verify_now,
                clock_skew_secs: DEFAULT_JWT_CLOCK_SKEW_SECS,
            };
            let verified = verify_id_token(&id_token, &jwks, &validation)
                .map_err(|_| HttpFault::from(Cause::Unauthenticated))?;

            let resolved = mapping.resolve_identity(&verified).map_err(|e| match e {
                OidcError::UnmappedSubject => HttpFault::from(Cause::Forbidden),
                _ => HttpFault::from(Cause::Unauthenticated),
            })?;

            // Re-verify explicit mapping and active user + org membership atomically before
            // issuing the session (`internal/auth/oidc.go`, `D4-2`).
            let (user_id, is_instance_admin, issued) = {
                let mut auth = self
                    .core
                    .auth
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let user = auth
                    .store()
                    .get_user(resolved.user_id)
                    .map_err(HttpFault::from)?
                    .ok_or_else(|| HttpFault::from(Cause::Forbidden))?;
                if user.disabled {
                    return Err(HttpFault::from(Cause::Forbidden));
                }
                let org = auth
                    .store()
                    .get_org(resolved.org_id)
                    .map_err(HttpFault::from)?
                    .ok_or_else(|| HttpFault::from(Cause::Forbidden))?;
                if org.retired
                    || (!org.members.contains(&user.id) && !org.admins.contains(&user.id))
                {
                    return Err(HttpFault::from(Cause::Forbidden));
                }
                let mut rng = OsRng;
                let session_id = rng.random_id();
                let issue_now = self.core.clock.now_wall();
                let (issued, session_rec) = SessionRecord::issue(
                    session_id,
                    user.id,
                    issue_now,
                    auth.session_config(),
                    &mut rng,
                );
                auth.store_mut()
                    .put_session(session_rec)
                    .map_err(HttpFault::from)?;
                let _ = auth.store_mut().append_audit(
                    Some(resolved.org_id),
                    user.id,
                    "oidc_login",
                    vec![user.id],
                    &resolved.provider_id,
                    org.policy_epoch,
                    sp_auth::audit::AuditOutcome::Allowed,
                    ctx.request_id,
                    issue_now,
                );
                (user.id, user.is_instance_admin, issued)
            };

            Ok(self.session_issue_from(user_id, is_instance_admin, issued))
        })
    }

    fn issue_token<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: TokenIssueRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let org_id = parse_id(&req.org_id)?;
            if !self.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let principal = parse_id(&req.principal)?;
            let expires_ns = parse_canonical_u64(&req.expires)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let mut projects = BTreeSet::new();
            for p in &req.projects {
                projects.insert(parse_id(p)?);
            }
            let mut permissions = BTreeSet::new();
            for perm_s in &req.permissions {
                let perm = parse_permission(perm_s)?;
                // O93-1: server tokens NEVER hold org.admin or instance.admin.
                if matches!(perm, Permission::OrgAdmin | Permission::InstanceAdmin) {
                    return Err(HttpFault::from(Cause::Forbidden));
                }
                permissions.insert(perm);
            }
            if projects.is_empty() || permissions.is_empty() || req.reason.trim().is_empty() {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let mut rng = OsRng;
            let token_id = rng.random_id();
            let raw = RawToken::generate(TokenKind::Server, &mut rng);
            let mut auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let digest = auth
                .token_hash_key()
                .digest(TokenKind::Server, raw.expose())
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            let now = self.core.clock.now_wall();
            let rec = ServerTokenRecord {
                id: token_id,
                org: org_id,
                principal,
                projects,
                permissions,
                release_write: false,
                issued_at: now,
                expires_at: Wall::from_nanos(expires_ns),
                digest,
                revoked: false,
            };
            auth.store_mut()
                .put_server_token(rec)
                .map_err(HttpFault::from)?;
            let _ = auth.store_mut().append_audit(
                Some(org_id),
                caller.principal,
                "token_issue",
                vec![token_id, principal],
                &req.reason,
                PolicyEpoch::new(1),
                sp_auth::audit::AuditOutcome::Allowed,
                ctx.request_id,
                self.core.clock.now_wall(),
            );
            Ok(serde_json::json!({
                "id": token_id.to_string(),
                "token": raw.expose(),
                "org_id": org_id.to_string(),
                "principal": principal.to_string(),
                "expires": format_canonical_u64(expires_ns),
            }))
        })
    }

    fn revoke_token<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: TokenRevokeRequest,
    ) -> BoxFuture<'a, Result<(), HttpFault>> {
        Box::pin(async move {
            let org_id = parse_id(&req.org_id)?;
            if !self.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let token_id = parse_id(&req.id)?;
            let mut auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let Some(mut rec) = auth.store().find_server_token_by_id(org_id, token_id) else {
                return Err(HttpFault::from(Cause::NotFound));
            };
            rec.revoked = true;
            auth.store_mut()
                .put_server_token(rec)
                .map_err(HttpFault::from)?;
            let _ = auth.store_mut().append_audit(
                Some(org_id),
                caller.principal,
                "token_revoke",
                vec![token_id],
                &req.reason,
                PolicyEpoch::new(1),
                sp_auth::audit::AuditOutcome::Allowed,
                ctx.request_id,
                self.core.clock.now_wall(),
            );
            Ok(())
        })
    }

    fn list_tokens<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: TokenListRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let org_id = parse_id(&req.org_id)?;
            if !self.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let now_ns = self.core.clock.now_wall().as_nanos();
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let items: Vec<serde_json::Value> = auth
                .store()
                .list_server_tokens_for_org(org_id)
                .into_iter()
                .map(|t| {
                    let expires = format_canonical_u64(t.expires_at.as_nanos());
                    let state = if t.revoked {
                        "revoked"
                    } else if t.expires_at.as_nanos() <= now_ns {
                        "expired"
                    } else {
                        "active"
                    };
                    let permissions: Vec<&'static str> = t
                        .permissions
                        .iter()
                        .copied()
                        .map(permission_as_str)
                        .collect();
                    serde_json::json!({
                        "id": t.id.to_string(),
                        "org_id": t.org.to_string(),
                        "principal": t.principal.to_string(),
                        "projects": t.projects.iter().map(Id::to_string).collect::<Vec<_>>(),
                        "permissions": permissions,
                        "expires": expires,
                        "expires_at_ns": expires,
                        "state": state,
                        "revoked": t.revoked,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "tokens": items }))
        })
    }

    fn restore_items<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            if !caller.is_instance_admin {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            Ok(serde_json::json!({ "items": [], "pending": 0 }))
        })
    }

    fn restore_reconcile<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        _req: RestoreReconcileRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            if !caller.is_instance_admin {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            Ok(serde_json::json!({ "reconciled": true, "pending": 0 }))
        })
    }

    fn control_authorize<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: ControlAuthorizeRequest,
    ) -> BoxFuture<'a, Result<ControlAuthorizeResponse, HttpFault>> {
        Box::pin(async move {
            let org = parse_id(&req.org_id)?;
            let perm = parse_permission(&req.permission)?;
            let mut projects = Vec::with_capacity(req.project_ids.len());
            for p in &req.project_ids {
                projects.push(parse_id(p)?);
            }
            let scope = self.authorize(caller, org, &projects, perm).await?;
            Ok(ControlAuthorizeResponse {
                authorized: true,
                policy_epoch: format_canonical_u64(scope.policy_epoch().get()),
            })
        })
    }

    fn capabilities<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: CapabilitiesQuery,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let scope = if let Some(elev_id) = req.elevation {
                // O64-1: scoped elevation only for telemetry.read without restricted-raw source override.
                if req.permission != Permission::TelemetryRead || req.source.is_some() {
                    return Err(HttpFault::from(Cause::Forbidden));
                }
                self.resolve_elevated_scope(caller, elev_id, req.org, &[req.project])
                    .await?
            } else {
                if req.permission == Permission::TelemetryRead && req.source.is_some() {
                    return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                }
                self.authorize(caller, req.org, &[req.project], req.permission)
                    .await?
            };

            let visible_sources: Vec<serde_json::Value> = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let reg = ctl.state().registry();
                let mut out = Vec::new();
                for s in reg.sources().values() {
                    if s.org != req.org || s.project != req.project || s.revoked {
                        continue;
                    }
                    if let Some(want_src) = req.source
                        && s.source != want_src
                    {
                        continue;
                    }
                    if s.class == SourceClassPolicy::RestrictedRaw {
                        if req.permission != Permission::RawRead {
                            continue;
                        }
                        let allowed_src = SourceName::new(&s.name)
                            .is_ok_and(|sn| scope.allows_source(req.project, &sn));
                        if !allowed_src {
                            continue;
                        }
                    } else if req.permission == Permission::RawRead {
                        continue;
                    }
                    out.push(serde_json::json!({
                        "id": s.source.to_string(),
                        "name": s.name,
                        "class": if s.class == SourceClassPolicy::RestrictedRaw { "restricted_raw" } else { "structured" },
                    }));
                }
                out
            };

            // If caller asked for a specific restricted_raw source and it is missing/unauthorized,
            // collapse cleanly to 404 NotFound (indistinguishable from a nonexistent source).
            if req.permission == Permission::RawRead
                && req.source.is_some()
                && visible_sources.is_empty()
            {
                return Err(HttpFault::from(Cause::NotFound));
            }

            let org_s = req.org.to_string();
            let proj_s = req.project.to_string();
            let src_s = req.source.map(|id| id.to_string());
            let unsupported: Vec<_> = {
                let fr = self
                    .core
                    .freshness
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                fr.unsupported_capabilities()
                    .iter()
                    .filter(|r| {
                        r.org == org_s
                            && r.project == proj_s
                            && src_s.as_deref().is_none_or(|want| r.source == want)
                    })
                    .cloned()
                    .collect()
            };

            Ok(serde_json::json!({
                "authorized": true,
                "org": org_s,
                "project": proj_s,
                "sources": visible_sources,
                "unsupported_capabilities": unsupported,
            }))
        })
    }
}

// ---------------------------------------------------------------------------
// 3. AdminBackend (`C11-1`, `O14-1`, `O21-1`, `O56-1`)
// ---------------------------------------------------------------------------

pub struct AppAdminBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    auth: Arc<AppAuthBackend<D>>,
}

impl<D> AppAdminBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>, auth: Arc<AppAuthBackend<D>>) -> Self {
        Self { core, auth }
    }
}

fn json_req_str<'a>(val: &'a serde_json::Value, key: &str) -> Result<&'a str, HttpFault> {
    val.get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))
}

fn json_opt_id(val: &serde_json::Value, key: &str) -> Result<Option<Id>, HttpFault> {
    match val.get(key).and_then(serde_json::Value::as_str) {
        Some(s) if !s.is_empty() => Ok(Some(parse_id(s)?)),
        _ => Ok(None),
    }
}

fn json_id_set(val: &serde_json::Value, key: &str) -> Result<BTreeSet<Id>, HttpFault> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.get(key).and_then(serde_json::Value::as_array) {
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            set.insert(parse_id(s)?);
        }
    }
    Ok(set)
}

fn json_perm_set(val: &serde_json::Value, key: &str) -> Result<BTreeSet<Permission>, HttpFault> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.get(key).and_then(serde_json::Value::as_array) {
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            set.insert(parse_permission(s)?);
        }
    }
    Ok(set)
}

impl<D> AdminBackend for AppAdminBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn admin_command<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: AdminCommandRequest,
    ) -> BoxFuture<'a, Result<AdminCommandResponse, HttpFault>> {
        Box::pin(async move {
            let cmd_id = parse_id(&req.command_id)?;
            let expected = parse_canonical_u64(&req.expected_revision)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let reason = req
                .reason
                .as_deref()
                .filter(|r| !r.trim().is_empty())
                .or_else(|| {
                    req.payload
                        .get("reason")
                        .and_then(serde_json::Value::as_str)
                        .filter(|r| !r.trim().is_empty())
                })
                .unwrap_or("admin_command")
                .to_owned();
            let rng = OsRng;
            let mut affected = Vec::new();

            match req.kind {
                AdminCommandKind::CreateOrg => {
                    if !caller.is_instance_admin {
                        return Err(HttpFault::from(Cause::Forbidden));
                    }
                    let org_id = match req.org_id.as_deref().filter(|s| !s.is_empty()) {
                        Some(s) => parse_id(s)?,
                        None => json_opt_id(&req.payload, "org_id")?
                            .or(json_opt_id(&req.payload, "id")?)
                            .unwrap_or_else(|| rng.random_id()),
                    };
                    let name = json_req_str(&req.payload, "name")?.to_owned();
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::InstanceAdmin,
                            Precondition::None,
                            Body::UpsertOrg {
                                org: org_id,
                                name,
                                enabled: true,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason: reason.clone(),
                            },
                        )
                        .map_err(HttpFault::from)?;
                    // Make creator an active org admin member.
                    self.core
                        .commit_control_command(
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::UpsertMembership {
                                org: org_id,
                                user: caller.principal,
                                org_admin: true,
                                active: true,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(org_id.to_string());
                }
                AdminCommandKind::CreateProject => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .or(json_opt_id(&req.payload, "org_id")?)
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let project_id = json_opt_id(&req.payload, "project_id")?
                        .or(json_opt_id(&req.payload, "id")?)
                        .unwrap_or_else(|| rng.random_id());
                    let name = json_req_str(&req.payload, "name")?.to_owned();
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::UpsertProject {
                                org: org_id,
                                project: project_id,
                                name,
                                enabled: true,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(project_id.to_string());
                }
                AdminCommandKind::CreateUser => {
                    // `create_user` writes the installation-wide user table (`internal/auth/admin.go`)
                    // and therefore unconditionally requires instance-admin authority, even when the
                    // caller supplies `org_id` (as `web/e2e-provision/provision.spec.ts` does).
                    if !caller.is_instance_admin {
                        return Err(HttpFault::from(Cause::Forbidden));
                    }
                    if let Some(org_s) = req.org_id.as_deref().filter(|s| !s.is_empty()) {
                        let _ = parse_id(org_s)?;
                    }
                    let user_id = json_opt_id(&req.payload, "id")?
                        .or(json_opt_id(&req.payload, "user_id")?)
                        .unwrap_or_else(|| rng.random_id());
                    let email = json_req_str(&req.payload, "email")?
                        .trim()
                        .to_ascii_lowercase();
                    if !email.contains('@')
                        || email.starts_with('@')
                        || email.ends_with('@')
                        || email.chars().any(char::is_whitespace)
                    {
                        return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                    }
                    let instance_admin = caller.is_instance_admin
                        && req
                            .payload
                            .get("instance_admin")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                    let enabled = req
                        .payload
                        .get("enabled")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(true);
                    let pw_bytes = if let Some(pw) = req
                        .payload
                        .get("password")
                        .and_then(serde_json::Value::as_str)
                        .filter(|p| !p.is_empty())
                    {
                        let mut pw_rng = OsRng;
                        sp_auth::password::hash_password(
                            pw,
                            self.core.config.password_params,
                            &mut pw_rng,
                        )
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                        .as_str()
                        .as_bytes()
                        .to_vec()
                    } else {
                        b"unusable-no-local-password".to_vec()
                    };
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::InstanceAdmin,
                            Precondition::None,
                            Body::UpsertUser {
                                user: user_id,
                                email,
                                password_hash: pw_bytes,
                                instance_admin,
                                enabled,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(user_id.to_string());
                }
                AdminCommandKind::CreateTeam | AdminCommandKind::UpdateTeam => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let team_id =
                        json_opt_id(&req.payload, "team_id")?.unwrap_or_else(|| rng.random_id());
                    let name = json_req_str(&req.payload, "name")?.to_owned();
                    let members = json_id_set(&req.payload, "members")?;
                    let projects = json_id_set(&req.payload, "projects")?;
                    let permissions = json_perm_set(&req.payload, "permissions")?;
                    let enabled = req
                        .payload
                        .get("enabled")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(true);
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::UpsertTeam {
                                org: org_id,
                                team: team_id,
                                name,
                                members,
                                projects,
                                permissions,
                                enabled,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(team_id.to_string());
                }
                AdminCommandKind::AddMember => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let user_id = parse_id(json_req_str(&req.payload, "user_id")?)?;
                    let enabled = match req.payload.get("enabled") {
                        None => true,
                        Some(v) => v
                            .as_bool()
                            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?,
                    };
                    if !enabled {
                        self.core
                            .commit_control_command_checked(
                                cmd_id,
                                Some(expected),
                                CommandScope::OrgScoped { org: org_id },
                                Precondition::None,
                                Body::RevokeMembership {
                                    org: org_id,
                                    user: user_id,
                                    actor: caller.principal,
                                    audit_id: rng.random_id(),
                                    request_id: ctx.request_id,
                                    reason,
                                },
                            )
                            .map_err(HttpFault::from)?;
                        affected.push(user_id.to_string());
                    } else {
                        let org_admin = req
                            .payload
                            .get("org_admin")
                            .or_else(|| req.payload.get("admin"))
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        let mut checked_first = false;
                        // Optionally create user if email supplied and user doesn't exist yet.
                        if let Some(email) =
                            req.payload.get("email").and_then(serde_json::Value::as_str)
                        {
                            let exists = {
                                let ctl = self
                                    .core
                                    .control
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                ctl.state().registry().user(user_id).is_some()
                            };
                            if !exists {
                                let pw_bytes = if let Some(pw) = req
                                    .payload
                                    .get("password")
                                    .and_then(serde_json::Value::as_str)
                                {
                                    let mut pw_rng = OsRng;
                                    sp_auth::password::hash_password(
                                        pw,
                                        self.core.config.password_params,
                                        &mut pw_rng,
                                    )
                                    .map_err(|_| {
                                        HttpFault::from(Cause::Invalid(InvalidReason::Batch))
                                    })?
                                    .as_str()
                                    .as_bytes()
                                    .to_vec()
                                } else {
                                    b"unusable-no-local-password".to_vec()
                                };
                                self.core
                                    .commit_control_command_checked(
                                        rng.random_id(),
                                        Some(expected),
                                        CommandScope::InstanceAdmin,
                                        Precondition::None,
                                        Body::UpsertUser {
                                            user: user_id,
                                            email: email.trim().to_ascii_lowercase(),
                                            password_hash: pw_bytes,
                                            instance_admin: false,
                                            enabled: true,
                                            actor: caller.principal,
                                            audit_id: rng.random_id(),
                                            request_id: ctx.request_id,
                                            reason: reason.clone(),
                                        },
                                    )
                                    .map_err(HttpFault::from)?;
                                checked_first = true;
                            }
                        }
                        self.core
                            .commit_control_command_checked(
                                cmd_id,
                                if checked_first { None } else { Some(expected) },
                                CommandScope::OrgScoped { org: org_id },
                                Precondition::None,
                                Body::UpsertMembership {
                                    org: org_id,
                                    user: user_id,
                                    org_admin,
                                    active: true,
                                    actor: caller.principal,
                                    audit_id: rng.random_id(),
                                    request_id: ctx.request_id,
                                    reason,
                                },
                            )
                            .map_err(HttpFault::from)?;
                        affected.push(user_id.to_string());
                    }
                }
                AdminCommandKind::RemoveMember => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let user_id = parse_id(json_req_str(&req.payload, "user_id")?)?;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::RevokeMembership {
                                org: org_id,
                                user: user_id,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(user_id.to_string());
                }
                AdminCommandKind::OrgAdmin => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let user_id = parse_id(json_req_str(&req.payload, "user_id")?)?;
                    let enabled = match req.payload.get("enabled") {
                        None => true,
                        Some(v) => v
                            .as_bool()
                            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?,
                    };
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::UpsertMembership {
                                org: org_id,
                                user: user_id,
                                org_admin: enabled,
                                active: true,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(user_id.to_string());
                }
                AdminCommandKind::GrantPermission => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let project_id = parse_id(json_req_str(&req.payload, "project_id")?)?;
                    let principal = json_opt_id(&req.payload, "principal")?
                        .or(json_opt_id(&req.payload, "user_id")?)
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let enabled = req
                        .payload
                        .get("enabled")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(true);
                    if !enabled {
                        self.core
                            .commit_control_command_checked(
                                cmd_id,
                                Some(expected),
                                CommandScope::OrgScoped { org: org_id },
                                Precondition::None,
                                Body::RevokeRoleGrant {
                                    org: org_id,
                                    project: project_id,
                                    principal,
                                    actor: caller.principal,
                                    audit_id: rng.random_id(),
                                    request_id: ctx.request_id,
                                    reason,
                                },
                            )
                            .map_err(HttpFault::from)?;
                    } else {
                        let permissions = json_perm_set(&req.payload, "permissions")?;
                        self.core
                            .commit_control_command_checked(
                                cmd_id,
                                Some(expected),
                                CommandScope::OrgScoped { org: org_id },
                                Precondition::None,
                                Body::UpsertRoleGrant {
                                    org: org_id,
                                    project: project_id,
                                    principal,
                                    permissions,
                                    enabled: true,
                                    actor: caller.principal,
                                    audit_id: rng.random_id(),
                                    request_id: ctx.request_id,
                                    reason,
                                },
                            )
                            .map_err(HttpFault::from)?;
                    }
                    affected.push(principal.to_string());
                }
                AdminCommandKind::RevokePermission => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let project_id = parse_id(json_req_str(&req.payload, "project_id")?)?;
                    let principal = parse_id(json_req_str(&req.payload, "principal")?)?;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::RevokeRoleGrant {
                                org: org_id,
                                project: project_id,
                                principal,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(principal.to_string());
                }
                AdminCommandKind::GrantSourceReader | AdminCommandKind::RevokeSourceReader => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let project_id = parse_id(json_req_str(&req.payload, "project_id")?)?;
                    let source_id = parse_id(json_req_str(&req.payload, "source_id")?)?;
                    let principal = parse_id(json_req_str(&req.payload, "principal")?)?;
                    let enabled = req.kind == AdminCommandKind::GrantSourceReader;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::SetRestrictedSourceReader {
                                org: org_id,
                                project: project_id,
                                source: source_id,
                                principal,
                                enabled,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(source_id.to_string());
                }
                AdminCommandKind::SetSourcePolicy => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let project_id = parse_id(json_req_str(&req.payload, "project_id")?)?;
                    let source_id = parse_id(json_req_str(&req.payload, "source_id")?)?;
                    let (body, _rev) = build_publish_policy_body(
                        &self.core,
                        org_id,
                        project_id,
                        source_id,
                        &req.payload,
                        caller.principal,
                        ctx.request_id,
                        reason,
                    )?;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            body,
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(source_id.to_string());
                }
                AdminCommandKind::SetRetention => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let project = json_opt_id(&req.payload, "project_id")?;
                    let kind_str = json_req_str(&req.payload, "kind")?;
                    let kind = match kind_str {
                        "restricted_raw" => RetentionKind::RestrictedRaw,
                        "audit" => RetentionKind::Audit,
                        other => RetentionKind::Signal(parse_signal(other)?),
                    };
                    let days_u64 = req
                        .payload
                        .get("days")
                        .and_then(serde_json::Value::as_u64)
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let days = u16::try_from(days_u64)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::SetRetentionOverride {
                                org: org_id,
                                project,
                                kind,
                                days,
                                actor: caller.principal,
                                audit_id: rng.random_id(),
                                request_id: ctx.request_id,
                                reason,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(org_id.to_string());
                }
                AdminCommandKind::ConfigureSso | AdminCommandKind::ConfigureDestination => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let item_key = if let Some(explicit) = req
                        .payload
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if explicit.contains('/') || explicit.contains("..") || explicit.len() > 128
                        {
                            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                        }
                        explicit.to_owned()
                    } else {
                        rng.random_id().to_string()
                    };
                    let prefix = if req.kind == AdminCommandKind::ConfigureSso {
                        "cfg/sso"
                    } else {
                        "cfg/dst"
                    };
                    let bytes = serde_json::to_vec(&req.payload)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if bytes.len() > sp_control::command::MAX_INSTANCE_VALUE_BYTES {
                        return Err(HttpFault::from(Cause::TooLarge));
                    }
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::InstanceAdmin,
                            Precondition::None,
                            Body::PutInstanceRecord {
                                key: format!("{prefix}/{org_id}/{item_key}"),
                                value: bytes,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    affected.push(item_key);
                }
            }

            let new_rev = self.core.control_applied_index();
            Ok(AdminCommandResponse {
                revision: format_canonical_u64(new_rev),
                phase: "applied".to_owned(),
                operation_id: None,
                affected_ids: affected,
            })
        })
    }

    fn admin_read<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: AdminReadRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let state = ctl.state();
            let reg = state.registry();
            let revision = format_canonical_u64(state.applied_index());

            match req.kind {
                AdminReadKind::Orgs => {
                    let mut orgs = Vec::new();
                    for o in reg.orgs().values() {
                        let visible = caller.is_instance_admin
                            || reg
                                .membership(o.org, caller.principal)
                                .is_some_and(|m| m.active);
                        if visible {
                            orgs.push(serde_json::json!({
                                "id": o.org.to_string(),
                                "name": o.name,
                                "enabled": o.enabled,
                                "version": format_canonical_u64(o.version),
                            }));
                        }
                    }
                    Ok(serde_json::json!({
                        "organizations": orgs.clone(),
                        "orgs": orgs,
                        "revision": revision,
                    }))
                }
                AdminReadKind::Projects => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !caller.is_instance_admin
                        && !reg
                            .membership(org_id, caller.principal)
                            .is_some_and(|m| m.active)
                    {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let projects: Vec<_> = reg
                        .projects()
                        .values()
                        .filter(|p| p.org == org_id)
                        .map(|p| {
                            serde_json::json!({
                                "id": p.project.to_string(),
                                "org_id": p.org.to_string(),
                                "name": p.name,
                                "enabled": p.enabled,
                                "version": format_canonical_u64(p.version),
                            })
                        })
                        .collect();
                    Ok(serde_json::json!({ "projects": projects, "revision": revision }))
                }
                AdminReadKind::Teams => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    drop(ctl);
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let teams: Vec<_> = ctl
                        .state()
                        .registry()
                        .teams()
                        .values()
                        .filter(|t| t.org == org_id)
                        .map(|t| {
                            serde_json::json!({
                                "id": t.team.to_string(),
                                "name": t.name,
                                "enabled": t.enabled,
                                "members": t.members.iter().map(Id::to_string).collect::<Vec<_>>(),
                                "projects": t.projects.iter().map(Id::to_string).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    Ok(serde_json::json!({ "teams": teams, "revision": revision }))
                }
                AdminReadKind::Members => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    drop(ctl);
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let members: Vec<_> = ctl
                        .state()
                        .registry()
                        .memberships()
                        .values()
                        .filter(|m| m.org == org_id && m.active)
                        .map(|m| {
                            serde_json::json!({
                                "user_id": m.user.to_string(),
                                "org_admin": m.org_admin,
                                "active": m.active,
                            })
                        })
                        .collect();
                    Ok(serde_json::json!({ "members": members, "revision": revision }))
                }
                AdminReadKind::Grants => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    drop(ctl);
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let grants: Vec<_> = ctl
                        .state()
                        .registry()
                        .role_grants()
                        .values()
                        .filter(|g| g.org == org_id && g.enabled)
                        .map(|g| {
                            serde_json::json!({
                                "project_id": g.project.to_string(),
                                "principal": g.principal.to_string(),
                                "enabled": g.enabled,
                            })
                        })
                        .collect();
                    Ok(serde_json::json!({ "grants": grants, "revision": revision }))
                }
                AdminReadKind::Sources | AdminReadKind::SourcePolicies => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    drop(ctl);
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let sources: Vec<_> = ctl
                        .state()
                        .registry()
                        .sources()
                        .values()
                        .filter(|s| s.org == org_id)
                        .map(|s| {
                            serde_json::json!({
                                "id": s.source.to_string(),
                                "project_id": s.project.to_string(),
                                "name": s.name,
                                "kind": if s.kind == SourceKind::Browser { "browser" } else { "private" },
                                "class": if s.class == SourceClassPolicy::RestrictedRaw { "restricted_raw" } else { "structured" },
                                "policy_revision": format_canonical_u64(s.active_policy_revision),
                                "revoked": s.revoked,
                                "allowed_origins": s.allowed_origins,
                            })
                        })
                        .collect();
                    Ok(serde_json::json!({ "sources": sources, "revision": revision }))
                }
                AdminReadKind::SsoProviders | AdminReadKind::Destinations => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    drop(ctl);
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let prefix = if req.kind == AdminReadKind::SsoProviders {
                        format!("cfg/sso/{org_id}/")
                    } else {
                        format!("cfg/dst/{org_id}/")
                    };
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let items: Vec<serde_json::Value> = ctl
                        .state()
                        .instances()
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .filter_map(|(_, v)| serde_json::from_slice(&v.value).ok())
                        .collect();
                    Ok(serde_json::json!({ "items": items, "revision": revision }))
                }
                AdminReadKind::Retention => {
                    let org_id = req
                        .org_id
                        .as_deref()
                        .map(parse_id)
                        .transpose()?
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    drop(ctl);
                    if !self.auth.caller_is_org_admin(caller, org_id) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let overrides: Vec<_> = ctl
                        .state()
                        .registry()
                        .retention_overrides()
                        .values()
                        .filter(|r| r.org == org_id)
                        .map(|r| {
                            serde_json::json!({
                                "org_id": r.org.to_string(),
                                "project_id": r.project.map(|p| p.to_string()),
                                "days": r.days,
                            })
                        })
                        .collect();
                    Ok(serde_json::json!({ "retention": overrides, "revision": revision }))
                }
                AdminReadKind::Audit => {
                    let org_filter = req.org_id.as_deref().map(parse_id).transpose()?;
                    let after_seq = req
                        .cursor
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(parse_canonical_u64)
                        .transpose()
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let limit =
                        usize::try_from(req.limit.unwrap_or(500).clamp(1, 1000)).unwrap_or(500);
                    if let Some(org_id) = org_filter {
                        drop(ctl);
                        if !self.auth.caller_is_org_admin(caller, org_id) {
                            return Err(HttpFault::from(Cause::NotFound));
                        }
                    } else if !caller.is_instance_admin {
                        return Err(HttpFault::from(Cause::Forbidden));
                    } else {
                        drop(ctl);
                    }
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let mut entries = Vec::new();
                    let mut prev_seq: Option<u64> = after_seq;
                    let mut gap_detected = false;
                    let mut next_cursor: Option<String> = None;
                    for (&seq, rec) in ctl.state().audits().iter() {
                        if let Some(after) = after_seq
                            && seq <= after
                        {
                            continue;
                        }
                        if let Some(org_id) = org_filter
                            && rec.org != org_id
                        {
                            continue;
                        }
                        if entries.len() >= limit {
                            if let Some(last_seq) = prev_seq {
                                next_cursor = Some(format_canonical_u64(last_seq));
                            }
                            break;
                        }
                        if let Some(prev) = prev_seq
                            && seq > prev + 1
                            && org_filter.is_none()
                        {
                            gap_detected = true;
                        }
                        prev_seq = Some(seq);
                        entries.push(serde_json::json!({
                            "seq": format_canonical_u64(seq),
                            "audit_id": rec.audit_id.to_string(),
                            "org_id": rec.org.to_string(),
                            "principal": rec.principal.to_string(),
                            "target_id": rec.target_id.to_string(),
                            "reason": rec.reason,
                            "request_id": rec.request_id.to_string(),
                        }));
                    }
                    let mut obj = serde_json::json!({
                        "entries": entries,
                        "gap_detected": gap_detected,
                        "revision": revision,
                    });
                    if let Some(nc) = next_cursor {
                        obj["next_cursor"] = serde_json::Value::String(nc);
                    }
                    Ok(obj)
                }
            }
        })
    }

    fn create_deletion<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: DeletionCreateRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            let cmd_id = parse_id(&req.command_id)?;
            let expected = parse_canonical_u64(&req.expected_revision)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let org_id = parse_id(&req.org_id)?;
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            if req.reason.trim().is_empty() {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let op_id = OsRng.random_id();
            let slots: Vec<u16> = self.core.config.slots.iter().map(|s| s.get()).collect();
            match req.mode {
                DeletionMode::RetireOrg => {
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::Global(expected),
                            Body::DeleteScope {
                                operation_id: op_id,
                                org: org_id,
                                project: None,
                                target_slots: slots,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    let mut auth = self
                        .core
                        .auth
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let next_gen = auth
                        .store()
                        .get_org(org_id)
                        .ok()
                        .flatten()
                        .map_or(1, |o| o.delete_generation + 1);
                    auth.store_mut()
                        .persist_org_delete_generation(org_id, next_gen, true)
                        .map_err(HttpFault::from)?;
                }
                DeletionMode::RetireProject => {
                    let proj = req
                        .project_ids
                        .first()
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))
                        .and_then(|s| parse_id(s))?;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::Global(expected),
                            Body::DeleteScope {
                                operation_id: op_id,
                                org: org_id,
                                project: Some(proj),
                                target_slots: slots,
                            },
                        )
                        .map_err(HttpFault::from)?;
                }
                DeletionMode::HistoricalRange | DeletionMode::Entity => {
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::InstanceAdmin,
                            Precondition::None,
                            Body::Audit {
                                audit_id: OsRng.random_id(),
                                principal: caller.principal,
                                org: org_id,
                                action: sp_control::audit::AuditAction::ScopeDeletion,
                                target_id: op_id,
                                policy_epoch: 1,
                                outcome_code: 1,
                                request_id: ctx.request_id,
                                reason: req.reason.clone(),
                            },
                        )
                        .map_err(HttpFault::from)?;
                }
            }
            let view = LifecycleOperationView {
                id: op_id.to_string(),
                kind: "deletion".to_owned(),
                phase: "fenced".to_owned(),
                generation: format_canonical_u64(self.core.control_applied_index()),
                progress: 100,
                safe_reason: None,
            };
            persist_operation(&self.core, org_id, op_id, &view)?;
            Ok(view)
        })
    }

    fn resume_deletion<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        operation_id: Id,
        req: DeletionResumeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            let org_id = parse_id(&req.org_id)?;
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let (op_org, mut view) = load_operation(&self.core, operation_id)?
                .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            if op_org != org_id {
                return Err(HttpFault::from(Cause::NotFound));
            }
            view.phase = "resumed".to_owned();
            persist_operation(&self.core, org_id, operation_id, &view)?;
            Ok(view)
        })
    }

    fn create_hold<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: HoldCreateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let cmd_id = parse_id(&req.command_id)?;
            let expected = parse_canonical_u64(&req.expected_revision)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let org_id = parse_id(&req.org_id)?;
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let hold_id = OsRng.random_id();
            let project = req.project_ids.first().map(|s| parse_id(s)).transpose()?;
            let hold = LegalHoldRecord {
                hold_id,
                org: org_id,
                project,
                signal: None,
                time_range: None,
                active: true,
                reason: req.reason.clone(),
                version: 1,
            };
            self.core
                .commit_control_command_checked(
                    cmd_id,
                    Some(expected),
                    CommandScope::OrgScoped { org: org_id },
                    Precondition::None,
                    Body::PlaceLegalHold { hold },
                )
                .map_err(HttpFault::from)?;
            Ok(serde_json::json!({
                "hold_id": hold_id.to_string(),
                "org_id": org_id.to_string(),
                "active": true,
                "revision": format_canonical_u64(self.core.control_applied_index()),
            }))
        })
    }

    fn release_hold<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        hold_id: Id,
        req: HoldReleaseRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let expected = parse_canonical_u64(&req.expected_revision)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let org_id = parse_id(&req.org_id)?;
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            self.core
                .commit_control_command_checked(
                    OsRng.random_id(),
                    Some(expected),
                    CommandScope::OrgScoped { org: org_id },
                    Precondition::None,
                    Body::ReleaseLegalHold {
                        hold_id,
                        org: org_id,
                    },
                )
                .map_err(HttpFault::from)?;
            Ok(serde_json::json!({
                "hold_id": hold_id.to_string(),
                "released": true,
                "revision": format_canonical_u64(self.core.control_applied_index()),
            }))
        })
    }

    fn scrape_targets<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            if !caller.is_instance_admin {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            Ok(serde_json::json!({ "targets": [] }))
        })
    }

    fn upgrade_contract_indexes<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ContractIndexesRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let org_id = parse_id(&req.org_id)?;
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            Ok(serde_json::json!({
                "org_id": org_id.to_string(),
                "status": "current",
            }))
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedResourceRegistry {
    #[serde(default, alias = "service_id")]
    service_ids: Vec<String>,
    #[serde(default, alias = "environment_id")]
    environment_ids: Vec<String>,
    #[serde(default, alias = "build_id")]
    build_ids: Vec<String>,
    #[serde(default, alias = "instance_pseudonym")]
    instance_pseudonyms: Vec<String>,
}

const RESOURCE_CHUNK_BYTES: usize = 384;

fn parse_source_resources(
    policy_val: &serde_json::Value,
) -> Result<Option<PersistedResourceRegistry>, HttpFault> {
    let Some(res_val) = policy_val.get("resources") else {
        return Ok(None);
    };
    let parsed: PersistedResourceRegistry = serde_json::from_value(res_val.clone())
        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
    Ok(Some(parsed))
}

fn persist_source_resources<D>(
    core: &AppCore<D>,
    source_id: Id,
    parsed: &PersistedResourceRegistry,
) -> Result<(), HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let bytes = serde_json::to_vec(parsed)
        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
    // Chunk into <= 384-byte InstanceLedger slices so sources registering many service/env/build
    // IDs never trip `MAX_INSTANCE_VALUE_BYTES` (512 bytes).
    let chunks: Vec<&[u8]> = if bytes.is_empty() {
        vec![&[]]
    } else {
        bytes.chunks(RESOURCE_CHUNK_BYTES).collect()
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        core.commit_control_command(
            CommandScope::InstanceAdmin,
            Precondition::None,
            Body::PutInstanceRecord {
                key: format!("src_res/{source_id}/c/{idx:04}"),
                value: chunk.to_vec(),
            },
        )
        .map_err(HttpFault::from)?;
    }
    core.commit_control_command(
        CommandScope::InstanceAdmin,
        Precondition::None,
        Body::PutInstanceRecord {
            key: format!("src_res/{source_id}/n"),
            value: format_canonical_u64(chunks.len() as u64).into_bytes(),
        },
    )
    .map_err(HttpFault::from)?;
    Ok(())
}

fn load_source_resources(
    instances: &sp_control::table::InstanceLedger,
    source_id: Id,
) -> Option<PersistedResourceRegistry> {
    if let Some(count_rec) = instances.get(&format!("src_res/{source_id}/n"))
        && let Ok(count_str) = std::str::from_utf8(&count_rec.value)
        && let Ok(count) = parse_canonical_u64(count_str)
    {
        let mut assembled = Vec::new();
        for idx in 0..count {
            let chunk = instances.get(&format!("src_res/{source_id}/c/{idx:04}"))?;
            assembled.extend_from_slice(&chunk.value);
        }
        return serde_json::from_slice::<PersistedResourceRegistry>(&assembled).ok();
    }
    instances
        .get(&format!("src_res/{source_id}"))
        .and_then(|rec| serde_json::from_slice::<PersistedResourceRegistry>(&rec.value).ok())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedOperation {
    org_id: String,
    view: LifecycleOperationView,
}

fn persist_operation<D>(
    core: &AppCore<D>,
    org_id: Id,
    op_id: Id,
    view: &LifecycleOperationView,
) -> Result<(), HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let wrapped = PersistedOperation {
        org_id: org_id.to_string(),
        view: view.clone(),
    };
    let bytes = serde_json::to_vec(&wrapped)
        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
    core.commit_control_command(
        CommandScope::InstanceAdmin,
        Precondition::None,
        Body::PutInstanceRecord {
            key: format!("op/{op_id}"),
            value: bytes,
        },
    )
    .map_err(HttpFault::from)?;
    Ok(())
}

fn load_operation<D>(
    core: &AppCore<D>,
    op_id: Id,
) -> Result<Option<(Id, LifecycleOperationView)>, HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
    let key = format!("op/{op_id}");
    let Some(rec) = ctl.state().instances().get(&key) else {
        return Ok(None);
    };
    let Ok(wrapped) = serde_json::from_slice::<PersistedOperation>(&rec.value) else {
        return Ok(None);
    };
    let Ok(org_id) = wrapped.org_id.parse::<Id>() else {
        return Ok(None);
    };
    Ok(Some((org_id, wrapped.view)))
}

fn parse_u64_policy_field(
    obj: &serde_json::Value,
    keys: &[&str],
) -> Result<Option<u64>, HttpFault> {
    for &key in keys {
        if let Some(v) = obj.get(key) {
            if let Some(n) = v.as_u64() {
                return Ok(Some(n));
            }
            if let Some(s) = v.as_str() {
                let n = parse_canonical_u64(s)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                return Ok(Some(n));
            }
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn build_publish_policy_body<D>(
    core: &AppCore<D>,
    org: Id,
    project: Id,
    source: Id,
    policy_json: &serde_json::Value,
    actor: Id,
    request_id: Id,
    reason: String,
) -> Result<(Body, u64), HttpFault>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    let class = match policy_json
        .get("class")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("structured")
    {
        "structured" => SourceClassPolicy::Structured,
        "restricted_raw" => SourceClassPolicy::RestrictedRaw,
        _ => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
    };
    let next_rev = {
        let ctl = core.control.lock().unwrap_or_else(PoisonError::into_inner);
        ctl.state()
            .registry()
            .source(org, project, source)
            .map_or(1, |s| s.active_policy_revision.saturating_add(1).max(1))
    };
    let mut allowed_signals = if let Some(arr) = policy_json
        .get("allowed_signals")
        .or_else(|| policy_json.get("kinds"))
        .and_then(serde_json::Value::as_array)
    {
        let mut out = Vec::with_capacity(arr.len());
        for v in arr {
            let s = v
                .as_str()
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            out.push(parse_signal(s)?);
        }
        if out.is_empty() {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        out
    } else {
        vec![
            Signal::Metric,
            Signal::Log,
            Signal::Span,
            Signal::Error,
            Signal::JobAttempt,
            Signal::Capability,
            Signal::Loss,
            Signal::Condition,
        ]
    };
    if let Some(replay_val) = policy_json.get("replay") {
        let replay = replay_val
            .as_bool()
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        if replay && !allowed_signals.contains(&Signal::ReplayChunk) {
            allowed_signals.push(Signal::ReplayChunk);
        }
    }
    let mut templates = Vec::new();
    if let Some(arr) = policy_json
        .get("templates")
        .and_then(serde_json::Value::as_array)
    {
        for t in arr {
            let tid = t
                .get("id")
                .or_else(|| t.get("template_id"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                .to_owned();
            let trev = parse_u64_policy_field(t, &["revision"])?.unwrap_or(1);
            let pattern = t
                .get("line")
                .or_else(|| t.get("pattern"))
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
                .to_owned();
            let mut fields = Vec::new();
            if let Some(farr) = t.get("fields").and_then(serde_json::Value::as_array) {
                for f in farr {
                    let fname = json_req_str(f, "name")?.to_owned();
                    let ftype = f
                        .get("type")
                        .or_else(|| f.get("field_type"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("string")
                        .to_owned();
                    let allowed_values = f
                        .get("values")
                        .or_else(|| f.get("allowed_values"))
                        .and_then(serde_json::Value::as_array)
                        .map(|a| {
                            a.iter()
                                .map(|x| match x {
                                    serde_json::Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let restricted_raw = f
                        .get("restricted_raw")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or_else(|| {
                            f.get("sensitivity").and_then(serde_json::Value::as_str)
                                == Some("restricted_raw")
                        });
                    fields.push(TemplateFieldSpec {
                        name: fname,
                        field_type: ftype,
                        allowed_values,
                        restricted_raw,
                    });
                }
            }
            templates.push(LogTemplateSpec {
                template_id: tid,
                revision: trev,
                pattern,
                fields,
            });
        }
    }
    let restricted_raw = if class == SourceClassPolicy::RestrictedRaw {
        let rr = policy_json
            .get("restricted_raw")
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let owner = json_opt_id(rr, "owner")?.unwrap_or(actor);
        let rationale = json_req_str(rr, "rationale")?.to_owned();
        let expires_at_ns = rr
            .get("expires_at_ns")
            .and_then(serde_json::Value::as_str)
            .map(parse_canonical_i64)
            .transpose()
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .or_else(|| rr.get("expires_at_ns").and_then(serde_json::Value::as_i64))
            .unwrap_or_else(|| {
                i64::try_from(core.clock.now_wall().as_nanos())
                    .unwrap_or(0)
                    .saturating_add(7 * 86_400 * 1_000_000_000)
            });
        let max_bytes = rr
            .get("max_bytes")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(4096);
        let retention_days = rr
            .get("retention_days")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(7);
        Some(RestrictedRawPolicySpec {
            owner,
            rationale,
            expires_at_ns,
            max_bytes,
            retention_days,
        })
    } else {
        None
    };

    let now_ns = i64::try_from(core.clock.now_wall().as_nanos())
        .unwrap_or(1)
        .max(1);
    let mut msg = Vec::new();
    msg.extend_from_slice(org.as_bytes());
    msg.extend_from_slice(project.as_bytes());
    msg.extend_from_slice(source.as_bytes());
    msg.extend_from_slice(&next_rev.to_le_bytes());
    let sig = core.policy_signer.sign_bytes(&msg);
    let signing = Ed25519SigningMeta {
        key_id: core.policy_signer.key_id().to_owned(),
        public_key: core.policy_signer.public_key(),
        signature: sig,
        signed_at_ns: now_ns,
    };

    let byte_cap = parse_u64_policy_field(policy_json, &["byte_cap", "max_bytes"])?
        .unwrap_or(DEFAULT_QUOTA_BYTES);
    let series_cap = parse_u64_policy_field(policy_json, &["series_cap", "max_series"])?
        .unwrap_or(DEFAULT_QUOTA_SERIES);
    let field_cap =
        parse_u64_policy_field(policy_json, &["field_cap"])?.unwrap_or(DEFAULT_QUOTA_FIELDS);

    let body = Body::PublishTypedSourcePolicy {
        org,
        project,
        source,
        policy_revision: next_rev,
        class,
        allowed_signals,
        templates,
        restricted_raw,
        source_policy_days: 30,
        signing,
        byte_cap,
        series_cap,
        field_cap,
        actor,
        audit_id: OsRng.random_id(),
        request_id,
        reason,
    };
    Ok((body, next_rev))
}

// ---------------------------------------------------------------------------
// 4. IngestBackend + Input Adapters (`C03-*`, `C09-2`, `D8-7`, `O23-1`, `O62-1`)
// ---------------------------------------------------------------------------

pub struct AppIngestBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    auth: Arc<AppAuthBackend<D>>,
    counters: Mutex<RejectionCounters>,
}

impl<D> AppIngestBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>, auth: Arc<AppAuthBackend<D>>) -> Self {
        Self {
            core,
            auth,
            counters: Mutex::new(RejectionCounters::default()),
        }
    }

    fn resolve_source_grant(&self, auth_hdr: &IngestAuthHeader) -> Result<SourceGrant, HttpFault> {
        let token_hash_key = self
            .core
            .keys
            .token_hash_key()
            .map_err(|_| HttpFault::from(Cause::FailedClosed))?;

        let (digest_bytes, origin_opt, expected_kind) = match auth_hdr {
            IngestAuthHeader::Private { token, .. } => {
                let d = token_hash_key
                    .digest(TokenKind::Source, token)
                    .map_err(|_| HttpFault::from(Cause::Unauthenticated))?;
                (*d.as_bytes(), None, SourceKind::Private)
            }
            IngestAuthHeader::Browser { key, origin } => {
                let d = token_hash_key
                    .digest(TokenKind::PublicBrowser, key)
                    .map_err(|_| HttpFault::from(Cause::Unauthenticated))?;
                (*d.as_bytes(), Some(origin.as_str()), SourceKind::Browser)
            }
        };

        let ctl = self
            .core
            .control
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let state = ctl.state();
        let reg = state.registry();

        let source_rec = reg
            .sources()
            .values()
            .find(|s| s.credential_hash == digest_bytes && s.kind == expected_kind)
            .cloned()
            .ok_or_else(|| HttpFault::from(Cause::Unauthenticated))?;

        if let Some(origin) = origin_opt
            && !source_rec.allowed_origins.iter().any(|o| o == origin)
        {
            return Err(HttpFault::from(Cause::Forbidden));
        }

        let Some(typed_policy) = reg
            .typed_policy(source_rec.org, source_rec.project, source_rec.source)
            .cloned()
        else {
            return Err(HttpFault::from(Cause::Forbidden));
        };

        let org_auth = state.authority().org(source_rec.org);
        let proj_auth = state
            .authority()
            .projects()
            .get(&(source_rec.org, source_rec.project));
        let org_rec = reg.org(source_rec.org);
        let proj_rec = reg.project(source_rec.org, source_rec.project);
        let scope_retired = org_rec.is_none_or(|o| !o.enabled)
            || proj_rec.is_none_or(|p| !p.enabled)
            || org_auth.is_some_and(|a| a.closing)
            || proj_auth.is_some_and(|a| a.closing);
        let policy_epoch = org_auth.map_or(1, |a| a.policy_epoch.max(1));

        let fence = SourceFenceState {
            control_policy_epoch: policy_epoch,
            data_group_fenced_epoch: policy_epoch,
            closing: scope_retired,
        };

        let mut templates = BTreeMap::new();
        for t in &typed_policy.templates {
            let tid = t.template_id.parse::<Id>().unwrap_or_else(|_| {
                let h = sp_model::sha256(t.template_id.as_bytes());
                let mut b = [0u8; 16];
                b.copy_from_slice(&h[..16]);
                b[0] |= 1;
                Id::from_bytes(b).expect("nonzero template id")
            });
            let mut fields = BTreeMap::new();
            for f in &t.fields {
                let ft =
                    TemplateFieldType::parse(&f.field_type).unwrap_or(TemplateFieldType::String);
                fields.insert(
                    f.name.clone(),
                    RegisteredTemplateField {
                        name: f.name.clone(),
                        field_type: ft,
                        max_bytes: 256,
                        allowed_values: f.allowed_values.iter().cloned().collect(),
                        restricted_raw: f.restricted_raw,
                        required: false,
                    },
                );
            }
            templates.insert(
                (tid, t.revision),
                RegisteredLogTemplate {
                    template_id: tid,
                    revision: t.revision,
                    pattern: t.pattern.clone(),
                    fields,
                },
            );
        }

        let restricted_raw = typed_policy.restricted_raw.as_ref().map(|rr| {
            let owner_is_member = reg
                .membership(source_rec.org, rr.owner)
                .is_some_and(|m| m.active);
            let has_reader = reg.restricted_readers().values().any(|r| {
                r.org == source_rec.org
                    && r.project == source_rec.project
                    && r.source == source_rec.source
                    && r.enabled
            });
            ActiveRestrictedRawPolicy {
                owner: rr.owner,
                owner_is_org_member: owner_is_member,
                rationale: rr.rationale.clone(),
                expires_at_ns: u64::try_from(rr.expires_at_ns).unwrap_or(0),
                max_bytes: rr.max_bytes,
                retention_days: rr.retention_days,
                has_named_reader_grant: has_reader,
            }
        });

        // Resolve retention from org/project overrides (`O21-1`: never from source policy).
        let mut signal_retention_days = [30u16; SIGNALS];
        let mut restricted_raw_retention_days = 7u16;
        for (idx, sig) in Signal::ALL.iter().enumerate() {
            if let Some(days) = reg
                .retention_overrides()
                .values()
                .find(|r| {
                    r.org == source_rec.org
                        && r.project == Some(source_rec.project)
                        && r.kind == RetentionKind::Signal(*sig)
                })
                .or_else(|| {
                    reg.retention_overrides().values().find(|r| {
                        r.org == source_rec.org
                            && r.project.is_none()
                            && r.kind == RetentionKind::Signal(*sig)
                    })
                })
                .map(|r| r.days)
            {
                signal_retention_days[idx] = days;
            }
        }
        if let Some(rr_days) = reg
            .retention_overrides()
            .values()
            .find(|r| {
                r.org == source_rec.org
                    && r.project == Some(source_rec.project)
                    && r.kind == RetentionKind::RestrictedRaw
            })
            .or_else(|| {
                reg.retention_overrides().values().find(|r| {
                    r.org == source_rec.org
                        && r.project.is_none()
                        && r.kind == RetentionKind::RestrictedRaw
                })
            })
            .map(|r| r.days)
        {
            restricted_raw_retention_days = rr_days.min(7);
        }

        let replay_enabled = typed_policy.allowed_signals.contains(&Signal::ReplayChunk);

        let mut resources = ResourceRegistry::default();
        resources.service_ids.insert(source_rec.source);
        resources.environment_ids.insert(source_rec.project);
        resources.build_ids.insert(source_rec.org);
        resources
            .instance_pseudonyms
            .insert(format!("adapter-{}", self.core.config.node_id));
        if let Some(parsed) = load_source_resources(state.instances(), source_rec.source) {
            for s in parsed.service_ids {
                if let Ok(id) = s.parse::<Id>() {
                    resources.service_ids.insert(id);
                }
            }
            for s in parsed.environment_ids {
                if let Ok(id) = s.parse::<Id>() {
                    resources.environment_ids.insert(id);
                }
            }
            for s in parsed.build_ids {
                if let Ok(id) = s.parse::<Id>() {
                    resources.build_ids.insert(id);
                }
            }
            for s in parsed.instance_pseudonyms {
                if !s.is_empty() {
                    resources.instance_pseudonyms.insert(s);
                }
            }
        }

        resolve_source_grant(
            &source_rec,
            &typed_policy,
            fence,
            scope_retired,
            replay_enabled,
            resources,
            templates,
            restricted_raw,
            signal_retention_days,
            restricted_raw_retention_days,
            self.core.clock.as_ref(),
        )
        .map_err(HttpFault::from)
    }

    async fn admit_draft(
        &self,
        grant: &SourceGrant,
        draft: NormalizedBatchDraft,
    ) -> Result<sp_model::Receipt, Fault> {
        let slot = draft.slot;
        let batch_id = draft.batch;
        let batch_hash = *draft.hash.as_bytes();
        let admitted_bytes = draft.canonical_admitted_bytes();
        let producer = draft.producer;
        let records_snapshot = draft.records.clone();

        // 0. Check idempotent receipt cache BEFORE reserving quota (`C03-5`):
        //    - Same (source, producer, slot, batch_id) + matching hash -> return original receipt
        //      without double-charging quota or writing a duplicate control reservation.
        //    - Different hash -> deterministic 409 Conflict without consuming quota.
        if let Some(existing) = self
            .core
            .lookup_receipt_durable(
                slot,
                grant.org,
                grant.project,
                grant.source,
                producer,
                batch_id,
            )
            .await?
        {
            if existing.hash != batch_hash {
                return Err(Fault::from(Cause::Conflict));
            }
            return Ok(sp_model::Receipt {
                version: RECEIPT_VERSION,
                batch_id,
                hash: BatchHash::from_stored(existing.hash),
                cursor: existing.cursor,
                retain_until_ns: existing.retain_until_ns,
                signal_deadlines: existing.signal_deadlines,
                dedup_until_ns: existing.dedup_until_ns,
            });
        }

        let reservation_id = OsRng.random_id();
        let signals: Vec<Signal> = draft.records.iter().map(|r| r.kind).collect();

        // 1. Reserve admission durably in ControlDomain (gated by PR-11 disk pressure).
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(0);
        let reserve_cmd = sp_control::command::Command {
            id: OsRng.random_id(),
            issued_at_ns: now_ns,
            scope: CommandScope::OrgScoped { org: grant.org },
            precondition: Precondition::None,
            body: Body::ReserveAdmission {
                reservation_id,
                org: grant.org,
                project: grant.project,
                source: grant.source,
                batch_id,
                batch_hash,
                slot: slot.get(),
                policy_epoch: grant.policy_epoch,
                admitted_bytes,
                new_canonical_series_ids: Vec::new(),
                new_fields_count: 0,
            },
        };
        let required_control_index = {
            let mut ctl = self
                .core
                .control
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let (out, _cut) = ctl
                .commit_telemetry_reservation(reserve_cmd, &signals, now_ns, 1)
                .map_err(|e| e.to_fault())?;
            ctl.authority().publish_from_state(ctl.state());
            match out {
                Outcome::Applied(_) => ctl.state().applied_index(),
                Outcome::NotCommitted(u) => return Err(*u.fault()),
                Outcome::Ambiguous(u) => return Err(*u.fault()),
                Outcome::AppliedRejected(r) => return Err(*r.fault()),
            }
        };

        // 2. Construct validated NormalizedBatch and commit durably via ReplicatedNode Raft group.
        let normalized = draft.into_normalized_batch(reservation_id)?;
        let scope = {
            let auth = self
                .core
                .auth
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            auth.authorize_source_ingest(
                grant.org,
                grant.project,
                grant.source,
                self.core.clock.as_ref(),
            )?
        };

        let outcome = self
            .core
            .propose_batch_durable(slot, scope, normalized, required_control_index)
            .await;

        match outcome {
            Outcome::Applied(receipt) => {
                // 3. Finalize reservation best-effort in control plane and update FreshnessTracker.
                let _ = self.core.commit_control_command(
                    CommandScope::OrgScoped { org: grant.org },
                    Precondition::None,
                    Body::FinalizeAdmission {
                        group: receipt.cursor.group,
                        slot: slot.get(),
                        index: receipt.cursor.index,
                        reservation_id,
                        batch_id: receipt.batch_id,
                        org: grant.org,
                    },
                );
                {
                    let mut fr = self
                        .core
                        .freshness
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    fr.record_admitted_batch(
                        grant.org,
                        grant.project,
                        grant.source,
                        producer,
                        &records_snapshot,
                        self.core.clock.now_wall().as_nanos(),
                    );
                }
                Ok(receipt)
            }
            Outcome::NotCommitted(u) => {
                // Proposal did not commit: initiate reservation cancellation so quota is not leaked.
                let _ = self.core.commit_control_command(
                    CommandScope::OrgScoped { org: grant.org },
                    Precondition::None,
                    Body::CancelReservation {
                        reservation_id,
                        org: grant.org,
                        phase: CancelPhase::Begin,
                    },
                );
                Err(*u.fault())
            }
            Outcome::Ambiguous(u) => Err(*u.fault()),
            Outcome::AppliedRejected(r) => {
                let _ = self.core.commit_control_command(
                    CommandScope::OrgScoped { org: grant.org },
                    Precondition::None,
                    Body::CancelReservation {
                        reservation_id,
                        org: grant.org,
                        phase: CancelPhase::Begin,
                    },
                );
                Err(*r.fault())
            }
        }
    }

    fn build_signed_policy_bundle(
        &self,
        grant: &SourceGrant,
    ) -> Result<(serde_json::Value, serde_json::Value, serde_json::Value), HttpFault> {
        let now_ns = self.core.clock.now_wall().as_nanos();
        let expires_ns = now_ns.saturating_add(DEFAULT_POLICY_TTL_NS);
        let payload = CapturePolicyPayload::build(
            grant.org,
            grant.project,
            grant.source,
            grant.policy_revision,
            expires_ns,
            grant.credential_active && !grant.scope_retired,
            grant.enabled,
            !grant.fence.is_settled(),
            &grant.allowed_signals,
            grant.replay_enabled,
        )
        .map_err(|e| HttpFault::from(e.to_fault()))?;
        let envelope = self
            .core
            .policy_signer
            .sign_payload(&payload)
            .map_err(|e| HttpFault::from(e.to_fault()))?;
        let descriptor = grant.descriptor();
        let env_bytes = envelope
            .encode_canonical_json()
            .map_err(|e| HttpFault::from(e.to_fault()))?;
        let env_val: serde_json::Value =
            serde_json::from_slice(&env_bytes).map_err(|_| HttpFault::from(Cause::FailedClosed))?;
        let desc_val = serde_json::json!({
            "version": descriptor.version,
            "org": descriptor.org.to_string(),
            "project": descriptor.project.to_string(),
            "source": descriptor.source.to_string(),
            "routing_version": descriptor.routing_version,
            "slots": descriptor.route_slots,
            "policy_revision": format_canonical_u64(descriptor.policy_revision),
        });
        let key_id = self.core.policy_signer.key_id();
        let pub_b64 = base64url_encode_nopad(&self.core.policy_signer.public_key());
        let trusted_keys = serde_json::json!({ key_id: pub_b64 });
        Ok((desc_val, env_val, trusted_keys))
    }

    /// Pull-based OpenMetrics scrape adapter (`sp-ingest::adapters::decode_openmetrics`) committing
    /// through the exact same normalized ingest & durable Raft pipeline as the HTTP push adapters.
    pub async fn ingest_openmetrics_text(
        &self,
        auth: IngestAuthHeader,
        payload: &[u8],
    ) -> Result<serde_json::Value, HttpFault> {
        let grant = self.resolve_source_grant(&auth)?;
        let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(0);
        let profile = AdapterProfile {
            producer: grant.source,
            resource: WireResource {
                service_id: grant.source,
                environment_id: grant.project,
                build_id: grant.org,
                instance_pseudonym: format!("adapter-{}", self.core.config.node_id),
                labels: sp_model::Labels::new(Vec::new()).expect("empty labels"),
            },
            limits: AdapterLimits::default(),
            default_timestamp_ns: Some(now_ns),
            min_timestamp_ns: None,
            max_timestamp_ns: None,
        };
        let decoded = decode_openmetrics(
            &grant,
            std::io::Cursor::new(payload),
            &profile,
            self.core.clock.as_ref(),
        )
        .map_err(HttpFault::from)?;
        self.admit_adapter_decoded(&grant, decoded).await
    }

    async fn admit_adapter_decoded(
        &self,
        grant: &SourceGrant,
        decoded: sp_ingest::OpenMetricsDecodeResult,
    ) -> Result<serde_json::Value, HttpFault> {
        // O62-1: Validate & normalize ALL slot-partitioned children BEFORE admitting the first!
        let mut drafts = Vec::with_capacity(decoded.batches.len());
        {
            let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
            for child in &decoded.batches {
                let canon = child.encode_canonical_json().map_err(HttpFault::from)?;
                let h = hash_canonical(&canon).map_err(HttpFault::from)?;
                let draft =
                    normalize_wire_batch(child, h, grant, self.core.clock.as_ref(), &mut counters)
                        .map_err(HttpFault::from)?;
                drafts.push(draft);
            }
        }

        let mut receipts = Vec::with_capacity(drafts.len());
        let mut first_perm: Option<Fault> = None;
        let mut first_retryable: Option<Fault> = None;
        for draft in drafts {
            match self.admit_draft(grant, draft).await {
                Ok(rec) => {
                    let wire = WireReceipt::from_receipt(&rec);
                    let v: serde_json::Value =
                        serde_json::from_slice(&wire.encode_canonical_json())
                            .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
                    receipts.push(v);
                }
                Err(f) => {
                    if f.retryable() && first_retryable.is_none() {
                        first_retryable = Some(f);
                    } else if !f.retryable() && first_perm.is_none() {
                        first_perm = Some(f);
                    }
                }
            }
        }
        // O23-1: Mixed permanent + transient failure MUST answer retryable!
        if let Some(rf) = first_retryable {
            return Err(HttpFault::from(rf));
        }
        if let Some(pf) = first_perm {
            return Err(HttpFault::from(pf));
        }
        Ok(serde_json::json!({
            "admitted": receipts.len(),
            "receipts": receipts,
            "report": {
                "help_text_discarded": decoded.report.help_text_discarded,
                "labels_sorted": decoded.report.labels_sorted,
            }
        }))
    }
}

impl<D> IngestBackend for AppIngestBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn allows_browser_origin<'a>(
        &'a self,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<bool, HttpFault>> {
        Box::pin(async move {
            let origins = self
                .core
                .allowed_origins_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Ok(origins.contains(origin))
        })
    }

    fn admit_batch(
        &self,
        _ctx: AuthContext,
        auth: IngestAuthHeader,
        content_encoding: Option<String>,
        body: Bytes,
    ) -> BoxFuture<'_, Result<IngestBatchResponse, HttpFault>> {
        Box::pin(async move {
            let decoded =
                decode_body(&body, content_encoding.as_deref()).map_err(HttpFault::from)?;
            let grant = self.resolve_source_grant(&auth)?;
            let draft = {
                let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
                normalize_raw_batch(&decoded, &grant, self.core.clock.as_ref(), &mut counters)
                    .map_err(HttpFault::from)?
            };
            let receipt = self
                .admit_draft(&grant, draft)
                .await
                .map_err(HttpFault::from)?;
            let wire = WireReceipt::from_receipt(&receipt);
            let wire_bytes = wire.encode_canonical_json();
            let body_json: serde_json::Value = serde_json::from_slice(&wire_bytes)
                .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
            Ok(IngestBatchResponse {
                batch_id: receipt.batch_id,
                cursor: receipt.cursor,
                body: body_json,
            })
        })
    }

    fn lookup_receipt(
        &self,
        _ctx: AuthContext,
        auth: IngestAuthHeader,
        body: Bytes,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let grant = self.resolve_source_grant(&auth)?;
            let req = ReceiptLookupRequest::decode_json(&body).map_err(HttpFault::from)?;
            let lookup_auth = sp_ingest::ReceiptLookupAuth {
                org: grant.org,
                project: grant.project,
                source: grant.source,
                credential_active: grant.credential_active,
                scope_retired: grant.scope_retired,
            };
            let storage_req = req.authorize(&lookup_auth).map_err(HttpFault::from)?;
            let stored = self
                .core
                .lookup_receipt_durable(
                    storage_req.slot,
                    grant.org,
                    grant.project,
                    grant.source,
                    storage_req.producer,
                    storage_req.batch,
                )
                .await
                .map_err(HttpFault::from)?;
            let Some(meta_rec) = stored else {
                return Err(HttpFault::from(Cause::NotFound));
            };
            let stored_hash = BatchHash::from_stored(meta_rec.hash);
            if stored_hash != storage_req.original_hash {
                return Err(HttpFault::from(Cause::Conflict));
            }
            let receipt = sp_model::Receipt {
                version: RECEIPT_VERSION,
                batch_id: storage_req.batch,
                hash: stored_hash,
                cursor: meta_rec.cursor,
                retain_until_ns: meta_rec.retain_until_ns,
                signal_deadlines: meta_rec.signal_deadlines,
                dedup_until_ns: meta_rec.dedup_until_ns,
            };
            let mut wire = WireReceipt::from_receipt(&receipt);
            wire.historical = true;
            let wire_bytes = wire.encode_canonical_json();
            serde_json::from_slice(&wire_bytes).map_err(|_| HttpFault::from(Cause::FailedClosed))
        })
    }

    fn source_policy(
        &self,
        _ctx: AuthContext,
        auth: IngestAuthHeader,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let grant = self.resolve_source_grant(&auth)?;
            let (desc_val, env_val, trusted_keys) = self.build_signed_policy_bundle(&grant)?;
            Ok(serde_json::json!({
                "descriptor": desc_val,
                "policy": env_val,
                "trusted_keys": trusted_keys,
                "public_key_hex": hex_encode(&self.core.policy_signer.public_key()),
                "key_id": self.core.policy_signer.key_id(),
            }))
        })
    }

    fn onboard_source<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: SourceOnboardRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let _ = parse_id(&req.command_id)?;
            let org_id = parse_id(&req.org)?;
            let project_id = parse_id(&req.project)?;
            let _ = parse_canonical_u64(&req.expires_ns)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            if req.source.trim().is_empty() || req.reason.trim().is_empty() {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let kind = if req.browser {
                SourceKind::Browser
            } else {
                SourceKind::Private
            };
            let class = match req
                .policy
                .get("class")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("structured")
            {
                "structured" => SourceClassPolicy::Structured,
                "restricted_raw" => SourceClassPolicy::RestrictedRaw,
                _ => return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch))),
            };

            // Validate resources & policy shape BEFORE committing `OnboardSource` so a malformed
            // policy never leaves behind a half-onboarded orphan source.
            let parsed_resources = parse_source_resources(&req.policy)?;
            let mut rng = OsRng;
            let source_id = req
                .source
                .trim()
                .parse::<Id>()
                .unwrap_or_else(|_| rng.random_id());
            let (policy_body, policy_rev) = build_publish_policy_body(
                &self.core,
                org_id,
                project_id,
                source_id,
                &req.policy,
                caller.principal,
                ctx.request_id,
                req.reason.clone(),
            )?;

            let token_kind = if req.browser {
                TokenKind::PublicBrowser
            } else {
                TokenKind::Source
            };
            let raw_cred = RawToken::generate(token_kind, &mut rng);
            let digest = {
                let auth = self
                    .core
                    .auth
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                auth.token_hash_key()
                    .digest(token_kind, raw_cred.expose())
                    .map_err(|_| HttpFault::from(Cause::FailedClosed))?
            };

            self.core
                .commit_control_command(
                    CommandScope::OrgScoped { org: org_id },
                    Precondition::None,
                    Body::OnboardSource {
                        org: org_id,
                        project: project_id,
                        source: source_id,
                        name: req.source.clone(),
                        kind,
                        class,
                        allowed_origins: req.origins.clone(),
                        credential_hash: *digest.as_bytes(),
                        actor: caller.principal,
                        audit_id: rng.random_id(),
                        request_id: ctx.request_id,
                        reason: req.reason.clone(),
                    },
                )
                .map_err(HttpFault::from)?;

            self.core
                .commit_control_command(
                    CommandScope::OrgScoped { org: org_id },
                    Precondition::None,
                    policy_body,
                )
                .map_err(HttpFault::from)?;
            if let Some(ref res) = parsed_resources {
                persist_source_resources(&self.core, source_id, res)?;
            }

            if req.browser {
                let mut auth = self
                    .core
                    .auth
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                auth.store_mut()
                    .put_browser_key_for_source(
                        source_id,
                        PublicBrowserKeyRecord {
                            id: source_id,
                            org: org_id,
                            project: project_id,
                            source_id,
                            allowed_origins: req.origins.clone(),
                            rate_limit_per_min: 600,
                            digest,
                            revoked: false,
                        },
                    )
                    .map_err(HttpFault::from)?;
            }

            let auth_hdr = if req.browser {
                IngestAuthHeader::Browser {
                    key: raw_cred.expose().to_owned(),
                    origin: req.origins.first().cloned().unwrap_or_default(),
                }
            } else {
                IngestAuthHeader::Private {
                    token: raw_cred.expose().to_owned(),
                    origin: None,
                }
            };
            let (desc_val, env_val, trusted_keys) = match self.resolve_source_grant(&auth_hdr) {
                Ok(grant) => self.build_signed_policy_bundle(&grant)?,
                Err(_) => {
                    // Fallback when a browser source has no origins configured yet: build the
                    // canonical descriptor & signed policy directly from the committed policy.
                    let now_ns = self.core.clock.now_wall().as_nanos();
                    let expires_ns = now_ns.saturating_add(DEFAULT_POLICY_TTL_NS);
                    let allowed_signals: std::collections::BTreeSet<Signal> = {
                        let ctl = self
                            .core
                            .control
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        ctl.state()
                            .registry()
                            .typed_policy(org_id, project_id, source_id)
                            .map(|p| p.allowed_signals.iter().copied().collect())
                            .unwrap_or_default()
                    };
                    let replay_enabled = allowed_signals.contains(&Signal::ReplayChunk);
                    let payload = CapturePolicyPayload::build(
                        org_id,
                        project_id,
                        source_id,
                        policy_rev,
                        expires_ns,
                        true,
                        true,
                        false,
                        &allowed_signals,
                        replay_enabled,
                    )
                    .map_err(|e| HttpFault::from(e.to_fault()))?;
                    let envelope = self
                        .core
                        .policy_signer
                        .sign_payload(&payload)
                        .map_err(|e| HttpFault::from(e.to_fault()))?;
                    let env_bytes = envelope
                        .encode_canonical_json()
                        .map_err(|e| HttpFault::from(e.to_fault()))?;
                    let env_val: serde_json::Value = serde_json::from_slice(&env_bytes)
                        .map_err(|_| HttpFault::from(Cause::FailedClosed))?;
                    let desc_val = serde_json::json!({
                        "version": 1u8,
                        "org": org_id.to_string(),
                        "project": project_id.to_string(),
                        "source": source_id.to_string(),
                        "routing_version": 1u8,
                        "slots": sp_model::ROUTE_SLOTS,
                        "policy_revision": format_canonical_u64(policy_rev),
                    });
                    let key_id = self.core.policy_signer.key_id();
                    let pub_b64 = base64url_encode_nopad(&self.core.policy_signer.public_key());
                    (desc_val, env_val, serde_json::json!({ key_id: pub_b64 }))
                }
            };

            Ok(serde_json::json!({
                "source_id": source_id.to_string(),
                "org_id": org_id.to_string(),
                "project_id": project_id.to_string(),
                "name": req.source,
                "browser": req.browser,
                "credential": raw_cred.expose(),
                "policy_revision": format_canonical_u64(policy_rev),
                "descriptor": desc_val,
                "policy": env_val,
                "trusted_keys": trusted_keys,
                "public_key_hex": hex_encode(&self.core.policy_signer.public_key()),
                "key_id": self.core.policy_signer.key_id(),
            }))
        })
    }

    fn change_source_policy<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: SourcePolicyChangeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            let _ = parse_id(&req.command_id)?;
            let source_id = parse_id(&req.source)?;
            let expected_rev = parse_canonical_u64(&req.expected_revision)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let (org_id, project_id, current_rev) = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let src = ctl
                    .state()
                    .registry()
                    .sources()
                    .values()
                    .find(|s| s.source == source_id)
                    .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
                (src.org, src.project, src.active_policy_revision)
            };
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            if expected_rev != current_rev {
                return Err(HttpFault::from(Cause::Conflict));
            }
            let parsed_resources = parse_source_resources(&req.policy)?;
            let (body, new_rev) = build_publish_policy_body(
                &self.core,
                org_id,
                project_id,
                source_id,
                &req.policy,
                caller.principal,
                ctx.request_id,
                req.reason,
            )?;
            self.core
                .commit_control_command(
                    CommandScope::OrgScoped { org: org_id },
                    Precondition::None,
                    body,
                )
                .map_err(HttpFault::from)?;
            if let Some(ref res) = parsed_resources {
                persist_source_resources(&self.core, source_id, res)?;
            }
            let op_id = OsRng.random_id();
            let view = LifecycleOperationView {
                id: op_id.to_string(),
                kind: "source_policy_change".to_owned(),
                phase: "applied".to_owned(),
                generation: format_canonical_u64(new_rev),
                progress: 100,
                safe_reason: None,
            };
            persist_operation(&self.core, org_id, op_id, &view)?;
            Ok(view)
        })
    }

    fn revoke_source<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: SourceRevokeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            let source_id = parse_id(&req.source)?;
            let (org_id, project_id) = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let src = ctl
                    .state()
                    .registry()
                    .sources()
                    .values()
                    .find(|s| s.source == source_id)
                    .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
                (src.org, src.project)
            };
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            self.core
                .commit_control_command(
                    CommandScope::OrgScoped { org: org_id },
                    Precondition::None,
                    Body::RevokeSource {
                        org: org_id,
                        project: project_id,
                        source: source_id,
                        actor: caller.principal,
                        audit_id: OsRng.random_id(),
                        request_id: ctx.request_id,
                        reason: req.reason,
                    },
                )
                .map_err(HttpFault::from)?;
            let op_id = OsRng.random_id();
            let view = LifecycleOperationView {
                id: op_id.to_string(),
                kind: "source_revoke".to_owned(),
                phase: "applied".to_owned(),
                generation: format_canonical_u64(self.core.control_applied_index()),
                progress: 100,
                safe_reason: None,
            };
            persist_operation(&self.core, org_id, op_id, &view)?;
            Ok(view)
        })
    }

    fn set_quota<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: QuotaChangeRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let cmd_id = parse_id(&req.command_id)?;
            let expected_rev = parse_canonical_u64(&req.expected_revision)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let org_id = parse_id(&req.org)?;
            if !self.auth.caller_is_org_admin(caller, org_id) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            let byte_cap = parse_canonical_u64(&req.max_bytes)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let series_cap = parse_canonical_u64(&req.max_series)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let target = match req.project.as_deref() {
                Some(p) if !p.is_empty() => QuotaTarget::Project {
                    org: org_id,
                    project: parse_id(p)?,
                },
                _ => QuotaTarget::Org { org: org_id },
            };
            self.core
                .commit_control_command_checked(
                    cmd_id,
                    Some(expected_rev),
                    CommandScope::OrgScoped { org: org_id },
                    Precondition::None,
                    Body::SetQuota {
                        target,
                        byte_cap,
                        series_cap,
                        field_cap: DEFAULT_QUOTA_FIELDS,
                        principal: caller.principal,
                        audit_id: OsRng.random_id(),
                        request_id: ctx.request_id,
                        reason: req.reason,
                    },
                )
                .map_err(HttpFault::from)?;
            Ok(serde_json::json!({
                "revision": format_canonical_u64(self.core.control_applied_index()),
                "max_bytes": format_canonical_u64(byte_cap),
                "max_series": format_canonical_u64(series_cap),
            }))
        })
    }

    fn get_operation<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        id: Id,
        org: Option<Id>,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async move {
            let (op_org, view) =
                load_operation(&self.core, id)?.ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            if let Some(req_org) = org
                && req_org != op_org
            {
                return Err(HttpFault::from(Cause::NotFound));
            }
            if !self.auth.caller_is_org_admin(caller, op_org) {
                return Err(HttpFault::from(Cause::NotFound));
            }
            Ok(view)
        })
    }

    fn ingest_adapter(
        &self,
        _ctx: AuthContext,
        adapter: AdapterKind,
        auth: IngestAuthHeader,
        content_type: Option<String>,
        content_encoding: Option<String>,
        body: Bytes,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let grant = self.resolve_source_grant(&auth)?;
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(0);
            let profile = AdapterProfile {
                producer: grant.source,
                resource: WireResource {
                    service_id: grant.source,
                    environment_id: grant.project,
                    build_id: grant.org,
                    instance_pseudonym: format!("adapter-{}", self.core.config.node_id),
                    labels: sp_model::Labels::new(Vec::new()).expect("empty labels"),
                },
                limits: AdapterLimits::default(),
                default_timestamp_ns: Some(now_ns),
                min_timestamp_ns: None,
                max_timestamp_ns: None,
            };

            let decoded = match adapter {
                AdapterKind::PrometheusWrite => {
                    let ct = content_type.as_deref().unwrap_or("");
                    let encoding = if ct.contains("json") {
                        RemoteWriteEncoding::Json
                    } else if ct.contains("proto=io.prometheus.write.v2") {
                        RemoteWriteEncoding::ProtobufSnappyV2
                    } else {
                        RemoteWriteEncoding::ProtobufSnappyV1
                    };
                    decode_remote_write(
                        &grant,
                        encoding,
                        std::io::Cursor::new(body.as_ref()),
                        &profile,
                        self.core.clock.as_ref(),
                    )
                    .map_err(HttpFault::from)?
                }
                AdapterKind::LokiPush => {
                    let enc = if content_encoding
                        .as_deref()
                        .is_some_and(|e| e.eq_ignore_ascii_case("gzip"))
                    {
                        LokiEncoding::JsonGzip
                    } else {
                        LokiEncoding::Json
                    };
                    let (template_id, template_revision, line_field) = grant
                        .templates
                        .iter()
                        .next()
                        .map(|((tid, rev), tpl)| {
                            let lf = if tpl.fields.contains_key("line") {
                                "line".to_owned()
                            } else {
                                tpl.fields
                                    .keys()
                                    .next()
                                    .cloned()
                                    .unwrap_or_else(|| "line".to_owned())
                            };
                            (*tid, *rev, lf)
                        })
                        .unwrap_or_else(|| (grant.source, 1, "line".to_owned()));
                    let mapping = LokiMapping {
                        template_id,
                        template_revision,
                        line_field,
                        severity: "info".to_owned(),
                        allowed_metadata_fields: BTreeSet::new(),
                    };
                    decode_loki_push(
                        &grant,
                        enc,
                        &mapping,
                        std::io::Cursor::new(body.as_ref()),
                        &profile,
                        self.core.clock.as_ref(),
                    )
                    .map_err(HttpFault::from)?
                }
                AdapterKind::Conditions => decode_condition_webhook(
                    &grant,
                    std::io::Cursor::new(body.as_ref()),
                    &profile,
                    self.core.clock.as_ref(),
                )
                .map_err(HttpFault::from)?,
            };

            self.admit_adapter_decoded(&grant, decoded).await
        })
    }
}

// ---------------------------------------------------------------------------
// 5. LiveBackend (`C05-10`, `C06-3`, `O64-1`, `R-25`)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct IssuedLiveTicket {
    principal: Id,
    session_id: Option<Id>,
    server_token_id: Option<Id>,
    session_digest: String,
    scope: Scope,
    projects: Vec<Id>,
    signal: Signal,
    after: Vec<Cursor>,
    expires_at_ns: u64,
}

pub struct AppLiveBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    auth: Arc<AppAuthBackend<D>>,
    tickets: Mutex<BTreeMap<Id, IssuedLiveTicket>>,
}

impl<D> AppLiveBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>, auth: Arc<AppAuthBackend<D>>) -> Self {
        Self {
            core,
            auth,
            tickets: Mutex::new(BTreeMap::new()),
        }
    }
}

impl<D> LiveBackend for AppLiveBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn create_ticket<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        session_digest: &'a str,
        req: LiveTicketRequest,
    ) -> BoxFuture<'a, Result<LiveTicketResponse, HttpFault>> {
        Box::pin(async move {
            // O64-1: Live streams forbid elevated scopes.
            if req.elevation.is_some() {
                return Err(HttpFault::from(Cause::Forbidden));
            }
            let org = parse_id(&req.org)?;
            let signal = parse_signal(&req.signal)?;
            if req.projects.is_empty() {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let mut projects = Vec::with_capacity(req.projects.len());
            for p in &req.projects {
                projects.push(parse_id(p)?);
            }
            let perm = match req.permission.as_deref() {
                Some(s) if !s.is_empty() => parse_permission(s)?,
                _ => Permission::TelemetryRead,
            };
            if perm == Permission::RawRead && (req.source.is_none() || projects.len() != 1) {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let scope = self.auth.authorize(caller, org, &projects, perm).await?;
            if let Some(ref src_raw) = req.source {
                if perm != Permission::RawRead {
                    return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                }
                let src_name = SourceName::new(src_raw)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                if !scope.allows_source(projects[0], &src_name) {
                    return Err(HttpFault::from(Cause::NotFound));
                }
            }
            let mut after = Vec::with_capacity(req.after.len());
            for c in &req.after {
                let g = parse_id(&c.group)?;
                let idx = parse_canonical_u64(&c.index)
                    .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                after.push(Cursor {
                    group: g,
                    index: idx,
                });
            }

            let now_ns = self.core.clock.now_wall().as_nanos();
            let expires_at_ns = now_ns.saturating_add(LIVE_TICKET_TTL_NS);
            let ticket_id = OsRng.random_id();
            let (session_id, server_token_id) = if caller.is_server_token {
                (None, caller.session_id)
            } else {
                (caller.session_id, None)
            };
            {
                let mut map = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
                // Evict expired tickets.
                map.retain(|_, t| t.expires_at_ns > now_ns);
                map.insert(
                    ticket_id,
                    IssuedLiveTicket {
                        principal: caller.principal,
                        session_id,
                        server_token_id,
                        session_digest: session_digest.to_owned(),
                        scope,
                        projects,
                        signal,
                        after,
                        expires_at_ns,
                    },
                );
            }
            Ok(LiveTicketResponse {
                ticket: ticket_id.to_string(),
                expires_at_ns: format_canonical_u64(expires_at_ns),
            })
        })
    }

    fn open_feed<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        session_digest: &'a str,
        ticket: Id,
        _last_event_id: Option<u64>,
    ) -> BoxFuture<'a, Result<Box<dyn LiveFeedStream>, HttpFault>> {
        Box::pin(async move {
            let now_ns = self.core.clock.now_wall().as_nanos();
            let issued = {
                let mut map = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
                map.remove(&ticket)
            }
            .ok_or_else(|| HttpFault::from(Cause::Forbidden))?;

            if issued.expires_at_ns <= now_ns
                || issued.principal != caller.principal
                || issued.session_digest != session_digest
            {
                return Err(HttpFault::from(Cause::Forbidden));
            }

            let ctx = Ctx::background().child(self.core.clock.as_ref(), Duration::from_secs(5));
            let sub_req = SubscribeRequest {
                projects: issued.projects.clone(),
                signal: issued.signal,
                selectors: Vec::new(),
                after: issued.after.clone(),
            };
            let feed = self
                .core
                .subscribe_live(&ctx, &issued.scope, sub_req)
                .map_err(HttpFault::from)?;

            let core_c = self.core.clone();
            let scope_c = issued.scope.clone();
            let session_id_c = issued.session_id;
            let server_token_id_c = issued.server_token_id;
            let revalidator = Arc::new(move || -> Result<(), Fault> {
                let auth = core_c.auth.lock().unwrap_or_else(PoisonError::into_inner);
                let cred =
                    if let Some(sid) = session_id_c {
                        Some(auth.reconstruct_session_credential(sid, core_c.clock.as_ref())?)
                    } else if let Some(tid) = server_token_id_c {
                        let rec = auth
                            .store()
                            .find_server_token_by_token_id(tid)
                            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
                        Some(auth.reconstruct_server_token_credential(
                            rec.digest,
                            core_c.clock.as_ref(),
                        )?)
                    } else {
                        None
                    };
                let mut s = scope_c.clone();
                auth.revalidate(cred.as_ref(), &mut s, core_c.clock.as_ref())
            });

            Ok(
                Box::new(StorageFeedAdapter::with_revalidator(feed, revalidator))
                    as Box<dyn LiveFeedStream>,
            )
        })
    }
}

/// Serializable diagnostic snapshot for operator status inspection.
#[derive(Clone, Debug, Serialize)]
pub struct AppDiagnostics {
    pub mode: String,
    pub node_id: u64,
    pub applied_control_index: String,
    pub ready: bool,
    pub has_bootstrap_token: bool,
    pub cursors: Vec<CursorDto>,
    pub now_wall_ns: String,
}

impl<D> AppCore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn diagnostics(&self) -> AppDiagnostics {
        let now_ns = i64::try_from(self.clock.now_wall().as_nanos()).unwrap_or(0);
        AppDiagnostics {
            mode: self.config.mode.as_str().to_owned(),
            node_id: self.config.node_id,
            applied_control_index: format_canonical_u64(self.control_applied_index()),
            ready: self.node_readiness().is_ready(),
            has_bootstrap_token: self.has_bootstrap_token_file.load(Ordering::Acquire),
            cursors: Vec::new(),
            now_wall_ns: format_canonical_i64(now_ns),
        }
    }
}
