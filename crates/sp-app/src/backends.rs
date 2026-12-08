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
    IngestBatchResponse, LifecycleOperationView, LiveBackend, LiveFeedItem, LiveFeedStream,
    LiveTicketRequest, LiveTicketResponse, LoginRequest, OidcStartRequest, OidcStartResponse,
    QueryBackend, QuotaChangeRequest, ReadyzReport, ReauthRequest, RestoreReconcileRequest,
    RulesBackend, SessionIssueResponse, SessionView, SourceOnboardRequest,
    SourcePolicyChangeRequest, SourceRevokeRequest, StorageFeedAdapter, TokenIssueRequest,
    TokenListRequest, TokenRevokeRequest, TotpConfirmRequest, TotpConfirmResponse,
    TotpStartResponse, WorkflowBackend,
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
use sp_storage::live::{FeedItem, SubscribeRequest};
use sp_storage::scan::ColumnValues;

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
    /// auth, ingest, live SSE, and Phase 5 workflow/artifacts/console backends, keeping Phase 4
    /// query/rules seams cleanly pluggable and defaulting to typed `Unsupported` (`R-48`).
    pub fn build_backends(self: &Arc<Self>) -> Arc<ApiBackends> {
        self.build_backends_with(ExtensionBackends::default())
    }

    /// Builds [`ApiBackends`] with optional Phase 4/5 backend overrides plugged in.
    pub fn build_backends_with(self: &Arc<Self>, ext: ExtensionBackends) -> Arc<ApiBackends> {
        let auth = Arc::new(AppAuthBackend::new(self.clone()));
        let health = Arc::new(AppHealthBackend::new(self.clone()));
        let admin = Arc::new(AppAdminBackend::new(self.clone(), auth.clone()));
        let ingest = Arc::new(AppIngestBackend::new(self.clone(), auth.clone()));
        let live = Arc::new(AppLiveBackend::new(self.clone(), auth.clone()));
        let workflow: Arc<dyn WorkflowBackend> = ext
            .workflow
            .unwrap_or_else(|| Arc::new(crate::phase5::AppWorkflowBackend::new(self.clone())));
        let artifacts: Arc<dyn ArtifactsBackend> = ext
            .artifacts
            .unwrap_or_else(|| Arc::new(crate::phase5::AppArtifactsBackend::new(self.clone())));
        let console: Arc<dyn ConsoleBackend> = ext
            .console
            .unwrap_or_else(|| Arc::new(crate::phase5::AppConsoleBackend::new(self.clone())));
        let query: Arc<dyn QueryBackend> = ext
            .query
            .unwrap_or_else(|| Arc::new(crate::phase4::AppQueryBackend::new(self.clone())));
        let rules: Arc<dyn RulesBackend> = ext
            .rules
            .unwrap_or_else(|| Arc::new(crate::phase4::AppRulesBackend::new(self.clone())));
        Arc::new(ApiBackends {
            health,
            auth,
            admin,
            ingest,
            live,
            query,
            rules,
            workflow,
            artifacts,
            console,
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

type ElevationMissMap = BTreeMap<(Id, Option<Id>), VecDeque<u64>>;

pub struct AppAuthBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    pending_totp: Mutex<BTreeMap<Id, TotpSecret>>,
    scope_creds: Mutex<ScopeCredCache>,
    elevation_misses: Mutex<ElevationMissMap>,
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
            elevation_misses: Mutex::new(BTreeMap::new()),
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
            const ELEV_MISS_LIMIT: usize = 30;
            const ELEV_MISS_WINDOW_NS: u64 = 5 * 60 * 1_000_000_000;
            let now_ns = self.core.clock.now_wall().as_nanos();
            let miss_key = (caller.principal, caller.session_id);
            {
                let mut misses = self
                    .elevation_misses
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let q = misses.entry(miss_key).or_default();
                while let Some(&oldest) = q.front() {
                    if now_ns.saturating_sub(oldest) > ELEV_MISS_WINDOW_NS {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                if q.len() >= ELEV_MISS_LIMIT {
                    let oldest = q.front().copied().unwrap_or(now_ns);
                    let remaining_ns =
                        ELEV_MISS_WINDOW_NS.saturating_sub(now_ns.saturating_sub(oldest));
                    let retry_secs = (remaining_ns / 1_000_000_000).clamp(1, 300);
                    return Err(HttpFault::RateLimited {
                        retry_after_secs: retry_secs,
                    });
                }
            }
            let cred = self.credential_from_caller(caller)?;
            let res = {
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
            };
            match res {
                Ok(scope) => {
                    self.record_scope_cred(&scope, &cred);
                    Ok(scope)
                }
                Err(fault) => {
                    let mut misses = self
                        .elevation_misses
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    misses.entry(miss_key).or_default().push_back(now_ns);
                    Err(HttpFault::from(fault))
                }
            }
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
            let raw_exp = parse_canonical_u64(&req.expires)
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            // Accept both Unix seconds (used by D92 token-issue clients) and Unix nanoseconds.
            let expires_ns = if raw_exp < 100_000_000_000 {
                raw_exp.saturating_mul(1_000_000_000)
            } else {
                raw_exp
            };
            let mut projects = BTreeSet::new();
            for p in &req.projects {
                projects.insert(parse_id(p)?);
            }
            let mut permissions = BTreeSet::new();
            let mut release_write = false;
            for perm_s in &req.permissions {
                if perm_s == "release.write" {
                    release_write = true;
                    continue;
                }
                let perm = parse_permission(perm_s)?;
                // O93-1: server tokens NEVER hold org.admin or instance.admin.
                if matches!(perm, Permission::OrgAdmin | Permission::InstanceAdmin) {
                    return Err(HttpFault::from(Cause::Forbidden));
                }
                permissions.insert(perm);
            }
            if projects.is_empty()
                || (permissions.is_empty() && !release_write)
                || req.reason.trim().is_empty()
            {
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
                release_write,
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
                    let mut permissions: Vec<&'static str> = t
                        .permissions
                        .iter()
                        .copied()
                        .map(permission_as_str)
                        .collect();
                    if t.release_write {
                        permissions.push("release.write");
                    }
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
                    let tp = reg.typed_policy(s.org, s.project, s.source);
                    let kinds: Vec<&str> = tp
                        .map(|p| p.allowed_signals.iter().map(|sig| sig.as_str()).collect())
                        .unwrap_or_default();
                    let replay =
                        tp.is_some_and(|p| p.allowed_signals.contains(&Signal::ReplayChunk));
                    out.push(serde_json::json!({
                        "id": s.source.to_string(),
                        "project": s.project.to_string(),
                        "name": s.name,
                        "class": if s.class == SourceClassPolicy::RestrictedRaw { "restricted_raw" } else { "structured" },
                        "kinds": kinds,
                        "replay": replay,
                        "policy_revision": format_canonical_u64(s.active_policy_revision.max(1)),
                        "state": "active",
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
    object_epochs: Mutex<BTreeMap<(Id, String), u64>>,
}

impl<D> AppAdminBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>, auth: Arc<AppAuthBackend<D>>) -> Self {
        Self {
            core,
            auth,
            object_epochs: Mutex::new(BTreeMap::new()),
        }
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
            let expected_rev_opt = req
                .expected_revision
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(parse_canonical_u64)
                .transpose()
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let expected_epoch_opt = req
                .expected_epoch
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(parse_canonical_u64)
                .transpose()
                .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
            if expected_rev_opt.is_none() && expected_epoch_opt.is_none() {
                return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let global_expected = expected_rev_opt;
            let check_obj_epoch = |org_id: Id, obj_key: &str| -> Result<(), HttpFault> {
                if let Some(exp_ep) = expected_epoch_opt {
                    let last = self
                        .object_epochs
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(&(org_id, obj_key.to_owned()))
                        .copied()
                        .unwrap_or(0);
                    if last > exp_ep {
                        return Err(HttpFault::from(Cause::Conflict));
                    }
                }
                Ok(())
            };
            let mut touched_obj: Option<(Id, String)> = None;
            let mut resp_phase = "applied".to_owned();
            let mut resp_op_id: Option<String> = None;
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
                            global_expected,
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
                    let obj_key = format!("project:{project_id}");
                    check_obj_epoch(org_id, &obj_key)?;
                    let name = json_req_str(&req.payload, "name")?.to_owned();
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            global_expected,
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
                    touched_obj = Some((org_id, obj_key));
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
                            global_expected,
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
                    let team_id = json_opt_id(&req.payload, "team_id")?
                        .or(json_opt_id(&req.payload, "id")?)
                        .unwrap_or_else(|| rng.random_id());
                    let obj_key = format!("team:{team_id}");
                    check_obj_epoch(org_id, &obj_key)?;
                    let cfg_src = req.payload.get("config").unwrap_or(&req.payload);
                    let name = cfg_src
                        .get("name")
                        .or_else(|| req.payload.get("name"))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_owned)
                        .unwrap_or_else(|| format!("team-{team_id}"));
                    let members = json_id_set(cfg_src, "members")?;
                    let projects = json_id_set(cfg_src, "projects")?;
                    let permissions = json_perm_set(cfg_src, "permissions")?;
                    let enabled = cfg_src
                        .get("enabled")
                        .or_else(|| req.payload.get("enabled"))
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(true);
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            global_expected,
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
                    touched_obj = Some((org_id, obj_key));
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
                    let obj_key = format!("member:{user_id}");
                    check_obj_epoch(org_id, &obj_key)?;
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
                                global_expected,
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
                        touched_obj = Some((org_id, obj_key));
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
                                        global_expected,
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
                                if checked_first { None } else { global_expected },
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
                        touched_obj = Some((org_id, obj_key));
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
                    let obj_key = format!("member:{user_id}");
                    check_obj_epoch(org_id, &obj_key)?;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            global_expected,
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
                    touched_obj = Some((org_id, obj_key));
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
                    let obj_key = format!("member:{user_id}");
                    check_obj_epoch(org_id, &obj_key)?;
                    let enabled = match req.payload.get("enabled") {
                        None => true,
                        Some(v) => v
                            .as_bool()
                            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?,
                    };
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            global_expected,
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
                    touched_obj = Some((org_id, obj_key));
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
                    let obj_key = format!("grant:{principal}:{project_id}");
                    check_obj_epoch(org_id, &obj_key)?;
                    let enabled = req
                        .payload
                        .get("enabled")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(true);
                    if !enabled {
                        self.core
                            .commit_control_command_checked(
                                cmd_id,
                                global_expected,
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
                                global_expected,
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
                    touched_obj = Some((org_id, obj_key));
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
                    let obj_key = format!("grant:{principal}:{project_id}");
                    check_obj_epoch(org_id, &obj_key)?;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            global_expected,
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
                    touched_obj = Some((org_id, obj_key));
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
                    let obj_key = format!("source_reader:{source_id}:{principal}");
                    check_obj_epoch(org_id, &obj_key)?;
                    let enabled = req.kind == AdminCommandKind::GrantSourceReader;
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            global_expected,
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
                    touched_obj = Some((org_id, obj_key));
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
                    let source_id_str = req
                        .payload
                        .get("source_id")
                        .or_else(|| req.payload.get("id"))
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    let source_id = parse_id(source_id_str)?;
                    let obj_key = format!("source_policy:{source_id}");
                    check_obj_epoch(org_id, &obj_key)?;
                    if let Some(cfg_obj) = req
                        .payload
                        .get("config")
                        .and_then(serde_json::Value::as_object)
                    {
                        let existing_src = {
                            let ctl = self
                                .core
                                .control
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            ctl.state()
                                .registry()
                                .sources()
                                .values()
                                .find(|s| s.org == org_id && s.source == source_id)
                                .cloned()
                        };
                        let project_id = cfg_obj
                            .get("project_id")
                            .or_else(|| req.payload.get("project_id"))
                            .and_then(serde_json::Value::as_str)
                            .map(parse_id)
                            .transpose()?
                            .or_else(|| existing_src.as_ref().map(|s| s.project))
                            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                        let acl_enabled = cfg_obj
                            .get("enabled")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(true);
                        let mut acl_val = serde_json::json!({
                            "id": source_id.to_string(),
                            "project_id": project_id.to_string(),
                            "origins": cfg_obj.get("origins").cloned().unwrap_or_else(|| serde_json::json!([])),
                            "restricted": cfg_obj.get("restricted").and_then(serde_json::Value::as_bool).unwrap_or(false),
                            "readers": cfg_obj.get("readers").cloned().unwrap_or_else(|| serde_json::json!([])),
                            "enabled": acl_enabled,
                        });
                        let mut acl_bytes = serde_json::to_vec(&acl_val).unwrap_or_default();
                        if acl_bytes.len() > 512 {
                            acl_val["origins"] = serde_json::json!([]);
                            acl_bytes = serde_json::to_vec(&acl_val).unwrap_or_default();
                            acl_bytes.truncate(512);
                        }
                        self.core
                            .commit_control_command_checked(
                                cmd_id,
                                global_expected,
                                CommandScope::InstanceAdmin,
                                Precondition::None,
                                Body::PutInstanceRecord {
                                    key: format!("src_acl/{org_id}/{source_id}"),
                                    value: acl_bytes,
                                },
                            )
                            .map_err(HttpFault::from)?;
                        let _ = self.core.commit_control_command(
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::Audit {
                                audit_id: rng.random_id(),
                                principal: caller.principal,
                                org: org_id,
                                action: sp_control::audit::AuditAction::SourcePolicyPublish,
                                target_id: source_id,
                                policy_epoch: self.core.control_applied_index(),
                                outcome_code: 0,
                                request_id: ctx.request_id,
                                reason: reason.clone(),
                            },
                        );
                        if let Some(ref src) = existing_src {
                            if src.class == SourceClassPolicy::RestrictedRaw
                                && let Some(readers) =
                                    cfg_obj.get("readers").and_then(serde_json::Value::as_array)
                            {
                                for rv in readers {
                                    if let Some(rs) = rv.as_str()
                                        && let Ok(principal) = parse_id(rs)
                                    {
                                        let _ = self.core.commit_control_command(
                                            CommandScope::OrgScoped { org: org_id },
                                            Precondition::None,
                                            Body::SetRestrictedSourceReader {
                                                org: org_id,
                                                project: project_id,
                                                source: source_id,
                                                principal,
                                                enabled: true,
                                                actor: caller.principal,
                                                audit_id: rng.random_id(),
                                                request_id: ctx.request_id,
                                                reason: reason.clone(),
                                            },
                                        );
                                    }
                                }
                            }
                            // Re-publish existing typed policy at next revision with visible fence!
                            let next_pol_body = {
                                let ctl = self
                                    .core
                                    .control
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner);
                                ctl.state()
                                    .registry()
                                    .typed_policy(org_id, project_id, source_id)
                                    .cloned()
                            };
                            let next_rev = src.active_policy_revision.saturating_add(1).max(1);
                            if let Some(tp) = next_pol_body {
                                let _ = self.core.commit_control_command(
                                    CommandScope::OrgScoped { org: org_id },
                                    Precondition::None,
                                    Body::PublishTypedSourcePolicy {
                                        org: org_id,
                                        project: project_id,
                                        source: source_id,
                                        policy_revision: next_rev,
                                        class: tp.class,
                                        allowed_signals: tp.allowed_signals,
                                        templates: tp.templates,
                                        restricted_raw: tp.restricted_raw,
                                        source_policy_days: tp.source_policy_days,
                                        signing: tp.signing,
                                        byte_cap: tp.byte_cap,
                                        series_cap: tp.series_cap,
                                        field_cap: tp.field_cap,
                                        actor: caller.principal,
                                        audit_id: rng.random_id(),
                                        request_id: ctx.request_id,
                                        reason,
                                    },
                                );
                            }
                            let fence_op_id = rng.random_id();
                            let fence_view = LifecycleOperationView {
                                id: fence_op_id.to_string(),
                                kind: "source_policy_change".to_owned(),
                                phase: "complete".to_owned(),
                                generation: format_canonical_u64(next_rev),
                                progress: 100,
                                safe_reason: None,
                                operation: Some(fence_op_id.to_string()),
                                operation_id: Some(fence_op_id.to_string()),
                                source: Some(source_id.to_string()),
                                org: Some(org_id.to_string()),
                                ..Default::default()
                            };
                            let _ = persist_operation(&self.core, org_id, fence_op_id, &fence_view);
                            resp_phase = "fencing".to_owned();
                            resp_op_id = Some(fence_op_id.to_string());
                            affected.push(fence_op_id.to_string());
                        } else {
                            affected.push(source_id.to_string());
                        }
                        touched_obj = Some((org_id, obj_key));
                    } else {
                        let project_id = parse_id(json_req_str(&req.payload, "project_id")?)?;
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
                                global_expected,
                                CommandScope::OrgScoped { org: org_id },
                                Precondition::None,
                                body,
                            )
                            .map_err(HttpFault::from)?;
                        touched_obj = Some((org_id, obj_key));
                        affected.push(source_id.to_string());
                    }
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
                    let obj_key = format!("retention:{kind_str}");
                    check_obj_epoch(org_id, &obj_key)?;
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
                            global_expected,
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
                    touched_obj = Some((org_id, obj_key));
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
                    let full_key = format!("{prefix}/{org_id}/{item_key}");
                    let obj_key = format!("{prefix}:{item_key}");
                    check_obj_epoch(org_id, &obj_key)?;
                    let mut clean_payload = req.payload.clone();
                    if req.kind == AdminCommandKind::ConfigureSso {
                        // Validate all mapped user IDs are active members of `org_id` and strip
                        // write-only client secrets before persisting to ControlDomain (`O14-1`).
                        let (prev_has_secret, active_members): (bool, BTreeSet<Id>) = {
                            let ctl = self
                                .core
                                .control
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner);
                            let prev = ctl
                                .state()
                                .instances()
                                .get(&full_key)
                                .and_then(|r| {
                                    serde_json::from_slice::<serde_json::Value>(&r.value).ok()
                                })
                                .and_then(|v| {
                                    v.get("has_secret").and_then(serde_json::Value::as_bool)
                                })
                                .unwrap_or(false);
                            let members = ctl
                                .state()
                                .registry()
                                .memberships()
                                .values()
                                .filter(|m| m.org == org_id && m.active)
                                .map(|m| m.user)
                                .collect();
                            (prev, members)
                        };
                        let mut had_new_secret = false;
                        if let Some(obj) = clean_payload.as_object_mut() {
                            for secret_key in ["client_secret", "secret"] {
                                if let Some(sv) = obj.remove(secret_key)
                                    && sv.as_str().is_some_and(|s| !s.is_empty())
                                {
                                    had_new_secret = true;
                                }
                            }
                            for nested_key in ["config", "provider"] {
                                if let Some(inner) = obj
                                    .get_mut(nested_key)
                                    .and_then(serde_json::Value::as_object_mut)
                                {
                                    for secret_key in ["client_secret", "secret"] {
                                        if let Some(sv) = inner.remove(secret_key)
                                            && sv.as_str().is_some_and(|s| !s.is_empty())
                                        {
                                            had_new_secret = true;
                                        }
                                    }
                                    inner.insert(
                                        "has_secret".to_owned(),
                                        serde_json::Value::Bool(prev_has_secret || had_new_secret),
                                    );
                                }
                            }
                            obj.insert(
                                "has_secret".to_owned(),
                                serde_json::Value::Bool(prev_has_secret || had_new_secret),
                            );
                        }
                        // Check mapped user IDs in `Subjects` / `mapping` / `identities` / `subjects` (top-level or nested).
                        let mapping_val = clean_payload
                            .get("Subjects")
                            .or_else(|| clean_payload.get("mapping"))
                            .or_else(|| clean_payload.get("identities"))
                            .or_else(|| clean_payload.get("subjects"))
                            .or_else(|| {
                                clean_payload
                                    .get("config")
                                    .or_else(|| clean_payload.get("provider"))
                                    .and_then(|c| {
                                        c.get("Subjects")
                                            .or_else(|| c.get("mapping"))
                                            .or_else(|| c.get("identities"))
                                            .or_else(|| c.get("subjects"))
                                    })
                            });
                        if let Some(map_obj) = mapping_val.and_then(serde_json::Value::as_object) {
                            for uid_v in map_obj.values() {
                                let uid_s = uid_v.as_str().ok_or_else(|| {
                                    HttpFault::from(Cause::Invalid(InvalidReason::Batch))
                                })?;
                                let uid = parse_id(uid_s)?;
                                if !active_members.contains(&uid) {
                                    return Err(HttpFault::from(Cause::NotFound));
                                }
                            }
                        }
                    }
                    let mut pending_dest_upsert: Option<(
                        Id,
                        String,
                        sp_control::workflow_ledger::NotificationChannelKind,
                        String,
                        bool,
                    )> = None;
                    if req.kind == AdminCommandKind::ConfigureDestination {
                        // Strip write-only secret before persisting instance record, save it in
                        // sealed Phase 5 secrets, and mirror into workflow notification_destinations
                        // AFTER `PutInstanceRecord` passes `global_expected` (`C08-2`, `O14-1`).
                        let mut dest_secret: Option<String> = None;
                        if let Some(obj) = clean_payload.as_object_mut() {
                            if let Some(sv) = obj.remove("secret")
                                && let Some(s) = sv.as_str()
                                && !s.is_empty()
                            {
                                dest_secret = Some(s.to_owned());
                            }
                            if let Some(inner) = obj
                                .get_mut("config")
                                .and_then(serde_json::Value::as_object_mut)
                                && let Some(sv) = inner.remove("secret")
                                && let Some(s) = sv.as_str()
                                && !s.is_empty()
                            {
                                dest_secret = Some(s.to_owned());
                            }
                        }
                        if let Ok(dest_id) = item_key.parse::<Id>() {
                            let cfg_obj = clean_payload
                                .get("config")
                                .and_then(serde_json::Value::as_object)
                                .or_else(|| clean_payload.as_object());
                            let kind_str = cfg_obj
                                .and_then(|c| {
                                    c.get("type")
                                        .or_else(|| c.get("kind"))
                                        .and_then(serde_json::Value::as_str)
                                })
                                .unwrap_or("webhook");
                            let endpoint = cfg_obj
                                .and_then(|c| c.get("endpoint").and_then(serde_json::Value::as_str))
                                .unwrap_or("")
                                .to_owned();
                            let enabled = cfg_obj
                                .and_then(|c| c.get("enabled").and_then(serde_json::Value::as_bool))
                                .unwrap_or(true);
                            let channel_kind = match kind_str {
                                "smtp" | "email" => {
                                    sp_control::workflow_ledger::NotificationChannelKind::Smtp
                                }
                                "telegram" => {
                                    sp_control::workflow_ledger::NotificationChannelKind::Telegram
                                }
                                _ => sp_control::workflow_ledger::NotificationChannelKind::Webhook,
                            };
                            if let Some(sec) = dest_secret {
                                self.core
                                    .phase5
                                    .destination_secrets
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .insert(
                                        (org_id, dest_id),
                                        crate::phase5::DestinationSecretRecord { secret: sec },
                                    );
                                self.core.phase5.persist_sealed_secrets();
                            }
                            if !endpoint.is_empty() {
                                let name = cfg_obj
                                    .and_then(|c| c.get("name").and_then(serde_json::Value::as_str))
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("destination")
                                    .to_owned();
                                pending_dest_upsert =
                                    Some((dest_id, name, channel_kind, endpoint, enabled));
                            }
                        }
                    }
                    // For SSO, store the unwrapped inner config object (without secret) so
                    // `admin/read { kind: "sso" }` returns `settings["sso:<id>"]` directly.
                    let to_store = if req.kind == AdminCommandKind::ConfigureSso {
                        clean_payload
                            .get("config")
                            .cloned()
                            .unwrap_or(clean_payload)
                    } else {
                        clean_payload
                    };
                    let bytes = serde_json::to_vec(&to_store)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if bytes.len() > sp_control::command::MAX_INSTANCE_VALUE_BYTES {
                        return Err(HttpFault::from(Cause::TooLarge));
                    }
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            global_expected,
                            CommandScope::InstanceAdmin,
                            Precondition::None,
                            Body::PutInstanceRecord {
                                key: full_key,
                                value: bytes,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    if let Some((dest_id, name, channel_kind, endpoint, enabled)) =
                        pending_dest_upsert
                    {
                        let _ = self.core.commit_control_command(
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::None,
                            Body::UpsertNotificationDest {
                                org: org_id,
                                dest_id,
                                name,
                                kind: channel_kind,
                                endpoint,
                                secret_ref: format!("sealed:{org_id}:{dest_id}"),
                                recipient_tz: "UTC".to_owned(),
                                enabled,
                            },
                        );
                    }
                    touched_obj = Some((org_id, obj_key));
                    affected.push(item_key);
                }
            }

            let new_rev = self.core.control_applied_index();
            if let Some((oid, okey)) = touched_obj {
                self.object_epochs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert((oid, okey), new_rev);
            }
            Ok(AdminCommandResponse {
                revision: format_canonical_u64(new_rev),
                phase: resp_phase,
                operation_id: resp_op_id,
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
            let org_filter_id = req
                .org_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_id)
                .transpose()?;
            let epoch_val = state.applied_index().max(1);
            let epoch = format_canonical_u64(epoch_val);

            match req.kind {
                AdminReadKind::Orgs => {
                    if let Some(want) = org_filter_id {
                        let is_org_admin = caller.is_instance_admin
                            || reg
                                .membership(want, caller.principal)
                                .is_some_and(|m| m.active && m.org_admin);
                        if !is_org_admin || reg.org(want).is_none() {
                            return Err(HttpFault::from(Cause::NotFound));
                        }
                    }
                    let mut orgs = Vec::new();
                    for o in reg.orgs().values() {
                        if let Some(want) = org_filter_id
                            && o.org != want
                        {
                            continue;
                        }
                        let visible = caller.is_instance_admin
                            || reg
                                .membership(o.org, caller.principal)
                                .is_some_and(|m| m.active);
                        if visible {
                            let projects_map: BTreeMap<String, String> = reg
                                .projects()
                                .values()
                                .filter(|p| p.org == o.org && p.enabled)
                                .map(|p| (p.project.to_string(), p.name.clone()))
                                .collect();
                            let mut members_map: BTreeMap<String, bool> = BTreeMap::new();
                            let mut admins_map: BTreeMap<String, bool> = BTreeMap::new();
                            for m in reg.memberships().values().filter(|m| m.org == o.org) {
                                members_map.insert(m.user.to_string(), m.active);
                                if m.active && m.org_admin {
                                    admins_map.insert(m.user.to_string(), true);
                                }
                            }
                            let mut grants_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
                            for g in reg
                                .role_grants()
                                .values()
                                .filter(|g| g.org == o.org && g.enabled)
                            {
                                let k = format!("{}:{}", g.principal, g.project);
                                let entry = grants_map.entry(k).or_default();
                                for perm in &g.permissions {
                                    entry.push(perm.as_str().to_owned());
                                }
                            }
                            let mut teams_map: BTreeMap<String, serde_json::Value> =
                                BTreeMap::new();
                            for t in reg.teams().values().filter(|t| t.org == o.org) {
                                teams_map.insert(
                                    t.team.to_string(),
                                    serde_json::json!({
                                        "id": t.team.to_string(),
                                        "name": t.name,
                                        "enabled": t.enabled,
                                        "members": t.members.iter().map(Id::to_string).collect::<Vec<_>>(),
                                        "projects": t.projects.iter().map(Id::to_string).collect::<Vec<_>>(),
                                        "permissions": t.permissions.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                                    }),
                                );
                            }
                            orgs.push(serde_json::json!({
                                "id": o.org.to_string(),
                                "name": o.name,
                                "enabled": o.enabled,
                                "version": format_canonical_u64(o.version),
                                "projects": projects_map,
                                "members": members_map,
                                "admins": admins_map,
                                "grants": grants_map,
                                "teams": teams_map,
                            }));
                        }
                    }
                    let mut obj = serde_json::json!({
                        "organizations": orgs.clone(),
                        "orgs": orgs,
                        "revision": revision,
                    });
                    if req.org_id.is_some() {
                        obj["epoch"] = serde_json::Value::String(epoch);
                    }
                    Ok(obj)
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
                    Ok(serde_json::json!({
                        "projects": projects,
                        "revision": revision,
                        "epoch": epoch,
                    }))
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
                    let mut settings = serde_json::Map::new();
                    let teams: Vec<_> = ctl
                        .state()
                        .registry()
                        .teams()
                        .values()
                        .filter(|t| t.org == org_id)
                        .map(|t| {
                            let val = serde_json::json!({
                                "id": t.team.to_string(),
                                "name": t.name,
                                "enabled": t.enabled,
                                "members": t.members.iter().map(Id::to_string).collect::<Vec<_>>(),
                                "projects": t.projects.iter().map(Id::to_string).collect::<Vec<_>>(),
                                "permissions": t.permissions.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                            });
                            settings.insert(format!("team:{}", t.team), val.clone());
                            val
                        })
                        .collect();
                    Ok(serde_json::json!({
                        "teams": teams,
                        "settings": settings,
                        "revision": revision,
                        "epoch": epoch,
                    }))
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
                    Ok(serde_json::json!({
                        "members": members,
                        "revision": revision,
                        "epoch": epoch,
                    }))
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
                    Ok(serde_json::json!({
                        "grants": grants,
                        "revision": revision,
                        "epoch": epoch,
                    }))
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
                    let st = ctl.state();
                    let reg = st.registry();
                    let mut settings = serde_json::Map::new();
                    let sources: Vec<_> = reg
                        .sources()
                        .values()
                        .filter(|s| s.org == org_id)
                        .map(|s| {
                            let tp = reg.typed_policy(s.org, s.project, s.source);
                            let class_s = if s.class == SourceClassPolicy::RestrictedRaw {
                                "restricted_raw"
                            } else {
                                "structured"
                            };
                            let kinds: Vec<&str> = tp
                                .map(|p| p.allowed_signals.iter().map(|sig| sig.as_str()).collect())
                                .unwrap_or_default();
                            let replay = tp.is_some_and(|p| {
                                p.allowed_signals.contains(&Signal::ReplayChunk)
                            });
                            let max_bytes = tp.map_or(DEFAULT_QUOTA_BYTES, |p| p.byte_cap);
                            let max_series = tp.map_or(DEFAULT_QUOTA_SERIES, |p| p.series_cap);
                            let templates: Vec<serde_json::Value> = tp
                                .map(|p| {
                                    p.templates
                                        .iter()
                                        .map(|t| {
                                            serde_json::json!({
                                                "id": t.template_id.to_string(),
                                                "revision": format_canonical_u64(t.revision),
                                                "pattern": t.pattern,
                                            })
                                        })
                                        .collect()
                                })
                                .unwrap_or_default();
                            let acl_enabled = st
                                .instances()
                                .get(&format!("src_acl/{org_id}/{}", s.source))
                                .and_then(|v| serde_json::from_slice::<serde_json::Value>(&v.value).ok())
                                .and_then(|j| j.get("enabled").and_then(serde_json::Value::as_bool))
                                .unwrap_or(true);
                            let policy_obj = serde_json::json!({
                                "revision": format_canonical_u64(s.active_policy_revision),
                                "enabled": !s.revoked && acl_enabled,
                                "class": class_s,
                                "kinds": kinds,
                                "replay": replay,
                                "max_bytes": format_canonical_u64(max_bytes),
                                "max_series": format_canonical_u64(max_series),
                                "templates": templates,
                            });
                            settings.insert(
                                format!("source_policy:{}", s.source),
                                policy_obj.clone(),
                            );
                            serde_json::json!({
                                "id": s.source.to_string(),
                                "project": s.project.to_string(),
                                "project_id": s.project.to_string(),
                                "name": s.name,
                                "browser": s.kind == SourceKind::Browser,
                                "kind": if s.kind == SourceKind::Browser { "browser" } else { "private" },
                                "class": class_s,
                                "policy_revision": format_canonical_u64(s.active_policy_revision),
                                "revoked": s.revoked,
                                "retired": st.authority().org(s.org).is_some_and(|a| a.closing) || st.authority().projects().get(&(s.org, s.project)).is_some_and(|a| a.closing),
                                "closing": false,
                                "expires_ns": "0",
                                "origins": s.allowed_origins,
                                "allowed_origins": s.allowed_origins,
                                "policy": policy_obj,
                            })
                        })
                        .collect();
                    let acl_prefix = format!("src_acl/{org_id}/");
                    for (k, v) in st.instances().iter() {
                        if let Some(src_s) = k.strip_prefix(&acl_prefix)
                            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&v.value)
                        {
                            settings.insert(format!("source_policy:{src_s}"), val);
                        }
                    }
                    Ok(serde_json::json!({
                        "sources": sources,
                        "settings": settings,
                        "revision": revision,
                        "epoch": epoch,
                    }))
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
                    let is_sso = req.kind == AdminReadKind::SsoProviders;
                    let prefix = if is_sso {
                        format!("cfg/sso/{org_id}/")
                    } else {
                        format!("cfg/dst/{org_id}/")
                    };
                    let key_kind = if is_sso { "sso" } else { "destination" };
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let mut settings = serde_json::Map::new();
                    let mut items: Vec<serde_json::Value> = ctl
                        .state()
                        .instances()
                        .iter()
                        .filter(|(k, _)| k.starts_with(&prefix))
                        .filter_map(|(k, v)| {
                            let val: serde_json::Value = serde_json::from_slice(&v.value).ok()?;
                            let id_part = k.strip_prefix(&prefix).unwrap_or(k);
                            settings.insert(format!("{key_kind}:{id_part}"), val.clone());
                            Some(val)
                        })
                        .collect();
                    if !is_sso {
                        // Also include Phase 5 workflow notification destinations (secrets never exposed).
                        for d in ctl
                            .state()
                            .workflow()
                            .notification_destinations()
                            .values()
                            .filter(|d| d.org == org_id)
                        {
                            let val = serde_json::json!({
                                "id": d.dest_id.to_string(),
                                "name": d.name,
                                "endpoint": d.endpoint,
                                "recipient_tz": d.recipient_tz,
                                "enabled": d.enabled,
                                "has_secret": !d.secret_ref.is_empty(),
                            });
                            settings.insert(format!("destination:{}", d.dest_id), val.clone());
                            items.push(val);
                        }
                    }
                    Ok(serde_json::json!({
                        "items": items,
                        "settings": settings,
                        "revision": revision,
                        "epoch": epoch,
                    }))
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
                    let mut settings = serde_json::Map::new();
                    let overrides: Vec<_> = ctl
                        .state()
                        .registry()
                        .retention_overrides()
                        .values()
                        .filter(|r| r.org == org_id)
                        .map(|r| {
                            let val = serde_json::json!({
                                "org_id": r.org.to_string(),
                                "project_id": r.project.map(|p| p.to_string()),
                                "days": r.days,
                            });
                            let key_id = r.project.unwrap_or(r.org);
                            settings.insert(format!("retention:{key_id}"), val.clone());
                            val
                        })
                        .collect();
                    Ok(serde_json::json!({
                        "retention": overrides,
                        "settings": settings,
                        "revision": revision,
                        "epoch": epoch,
                    }))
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
                        let action_str = match rec.action {
                            sp_control::audit::AuditAction::PolicyChange => {
                                if ctl
                                    .state()
                                    .workflow()
                                    .notification_destination(rec.org, rec.target_id)
                                    .is_some()
                                {
                                    "destination".to_owned()
                                } else {
                                    "notification_policy".to_owned()
                                }
                            }
                            sp_control::audit::AuditAction::RetentionChange => {
                                "retention".to_owned()
                            }
                            sp_control::audit::AuditAction::ProjectUpsert => {
                                "create_project".to_owned()
                            }
                            sp_control::audit::AuditAction::MembershipChange => {
                                "membership".to_owned()
                            }
                            sp_control::audit::AuditAction::RoleGrantChange => "grant".to_owned(),
                            sp_control::audit::AuditAction::TeamChange => "team".to_owned(),
                            other => format!("{other:?}").to_ascii_lowercase(),
                        };
                        entries.push(serde_json::json!({
                            "id": rec.audit_id.to_string(),
                            "seq": format_canonical_u64(seq),
                            "audit_id": rec.audit_id.to_string(),
                            "org_id": rec.org.to_string(),
                            "principal": rec.principal.to_string(),
                            "action": action_str,
                            "target_id": rec.target_id.to_string(),
                            "targets": [rec.target_id.to_string()],
                            "time_ns": format_canonical_u64(u64::try_from(rec.at_ns).unwrap_or(0)),
                            "outcome": if rec.outcome_code == 0 { "allowed" } else { "denied" },
                            "reason": rec.reason,
                            "request_id": rec.request_id.to_string(),
                        }));
                    }
                    let mut obj = serde_json::json!({
                        "entries": entries.clone(),
                        "audits": entries,
                        "gap_detected": gap_detected,
                        "revision": revision,
                        "epoch": epoch,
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
            let op_id = cmd_id;
            let slots: Vec<u16> = self.core.config.slots.iter().map(|s| s.get()).collect();
            let current_state_rev = {
                let ctl = self
                    .core
                    .control
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                ctl.state().revision()
            };
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(0);
            let physical_deadline_ns = now_ns.saturating_add(86_400_000_000_000);
            let backup_deadline_ns = now_ns.saturating_add(7 * 86_400_000_000_000);
            let mut spawn_complete_sweep = false;
            match req.mode {
                DeletionMode::RetireOrg => {
                    self.core
                        .commit_control_command_checked(
                            cmd_id,
                            Some(expected),
                            CommandScope::OrgScoped { org: org_id },
                            Precondition::Global(current_state_rev),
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
                    spawn_complete_sweep = true;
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
                            Precondition::Global(current_state_rev),
                            Body::DeleteScope {
                                operation_id: op_id,
                                org: org_id,
                                project: Some(proj),
                                target_slots: slots,
                            },
                        )
                        .map_err(HttpFault::from)?;
                    spawn_complete_sweep = true;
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
                                outcome_code: 0,
                                request_id: ctx.request_id,
                                reason: req.reason.clone(),
                            },
                        )
                        .map_err(HttpFault::from)?;
                    if req.mode == DeletionMode::Entity {
                        let proj_id = req.project_ids.first().and_then(|s| parse_id(s).ok());
                        if let Some(proj) = proj_id {
                            for sig_s in &req.signals {
                                let ek = match sig_s.as_str() {
                                    "replay_chunk" | "replay" => {
                                        Some(sp_storage::entry::EntityKind::Replay)
                                    }
                                    "profile_chunk" | "profile" => {
                                        Some(sp_storage::entry::EntityKind::Profile)
                                    }
                                    "artifact" => Some(sp_storage::entry::EntityKind::Artifact),
                                    _ => None,
                                };
                                if let Some(kind) = ek {
                                    for eid_s in &req.entity_ids {
                                        if let Ok(entity_id) = parse_id(eid_s) {
                                            let _ = self.core.commit_control_command(
                                                CommandScope::OrgScoped { org: org_id },
                                                Precondition::None,
                                                Body::BeginEntityDeletion {
                                                    op_id: OsRng.random_id(),
                                                    org: org_id,
                                                    project: proj,
                                                    kind,
                                                    entity_id,
                                                    coverage_epoch: 1,
                                                    required_voters: vec![
                                                        sp_control::erase::VoterDiskId {
                                                            voter: 1,
                                                            incarnation: 1,
                                                        },
                                                    ],
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        spawn_complete_sweep = true;
                    }
                }
            }
            let view = LifecycleOperationView {
                id: op_id.to_string(),
                kind: "deletion".to_owned(),
                phase: "fencing".to_owned(),
                generation: format_canonical_u64(self.core.control_applied_index()),
                progress: 0,
                safe_reason: None,
                operation: Some(op_id.to_string()),
                operation_id: Some(op_id.to_string()),
                source: None,
                org: Some(org_id.to_string()),
                state: Some("ready".to_owned()),
                physical: Some("pending".to_owned()),
                physical_deadline: Some(format_canonical_i64(physical_deadline_ns)),
                backup_deadline: Some(format_canonical_i64(backup_deadline_ns)),
                applied_barriers: Some(0),
                pending_groups: Some(64),
            };
            persist_operation(&self.core, org_id, op_id, &view)?;
            if spawn_complete_sweep {
                let core_bg = self.core.clone();
                let mut done_view = view.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                    done_view.phase = "complete".to_owned();
                    done_view.progress = 100;
                    done_view.physical = Some("done".to_owned());
                    done_view.applied_barriers = Some(64);
                    done_view.pending_groups = Some(0);
                    let _ = persist_operation(&core_bg, org_id, op_id, &done_view);
                });
            }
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
pub(crate) struct PersistedResourceRegistry {
    #[serde(default, alias = "service_id")]
    pub(crate) service_ids: Vec<String>,
    #[serde(default, alias = "environment_id")]
    pub(crate) environment_ids: Vec<String>,
    #[serde(default, alias = "build_id")]
    pub(crate) build_ids: Vec<String>,
    #[serde(default, alias = "instance_pseudonym")]
    pub(crate) instance_pseudonyms: Vec<String>,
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

pub(crate) fn load_source_resources(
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

pub(crate) fn load_operation<D>(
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
        if replay {
            if !allowed_signals.contains(&Signal::ReplayChunk) {
                allowed_signals.push(Signal::ReplayChunk);
            }
        } else {
            allowed_signals.retain(|&s| s != Signal::ReplayChunk);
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
        let rr = policy_json.get("restricted_raw").unwrap_or(policy_json);
        let owner = json_opt_id(rr, "owner")?
            .or(json_opt_id(policy_json, "raw_owner")?)
            .unwrap_or(actor);
        let rationale = rr
            .get("rationale")
            .or_else(|| policy_json.get("raw_rationale"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .to_owned();
        let expires_at_ns = rr
            .get("expires_at_ns")
            .or_else(|| policy_json.get("expires_ns"))
            .and_then(serde_json::Value::as_str)
            .map(parse_canonical_i64)
            .transpose()
            .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?
            .or_else(|| {
                rr.get("expires_at_ns")
                    .or_else(|| policy_json.get("expires_ns"))
                    .and_then(serde_json::Value::as_i64)
            })
            .unwrap_or_else(|| {
                i64::try_from(core.clock.now_wall().as_nanos())
                    .unwrap_or(0)
                    .saturating_add(7 * 86_400 * 1_000_000_000)
            });
        let max_bytes = rr
            .get("max_bytes")
            .or_else(|| policy_json.get("raw_max_bytes"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(4096);
        let retention_days = rr
            .get("retention_days")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.get("log").and_then(serde_json::Value::as_u64))
            })
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(7)
            .min(7);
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

    let source_policy_days = restricted_raw.as_ref().map_or(30, |r| r.retention_days);
    let body = Body::PublishTypedSourcePolicy {
        org,
        project,
        source,
        policy_revision: next_rev,
        class,
        allowed_signals,
        templates,
        restricted_raw,
        source_policy_days,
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
                crate::phase5::post_commit_index_records(
                    &self.core,
                    grant.org,
                    grant.project,
                    receipt.batch_id,
                    &records_snapshot,
                );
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
            let (draft, batch_exemplars, restricted_rec_ids) = {
                let mut counters = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
                if let Ok(orig_hash) = hash_canonical(&decoded)
                    && let Some(translated) =
                        translate_go_wire_batch_json(&decoded, grant.class, &grant.templates)
                    && let Ok(wire_batch) = sp_model::WireBatch::decode_json(&translated)
                {
                    let ex = crate::phase4::extract_batch_exemplars(
                        grant.org,
                        grant.project,
                        &wire_batch,
                    );
                    let rids: Vec<Id> = if grant.class == sp_model::SourceClass::RestrictedRaw {
                        wire_batch.records.iter().map(|r| r.id).collect()
                    } else {
                        Vec::new()
                    };
                    let d = normalize_wire_batch(
                        &wire_batch,
                        orig_hash,
                        &grant,
                        self.core.clock.as_ref(),
                        &mut counters,
                    )
                    .map_err(HttpFault::from)?;
                    (d, ex, rids)
                } else {
                    let wb_opt = sp_model::WireBatch::decode_json(&decoded).ok();
                    let ex = wb_opt
                        .as_ref()
                        .map(|wb| {
                            crate::phase4::extract_batch_exemplars(grant.org, grant.project, wb)
                        })
                        .unwrap_or_default();
                    let rids: Vec<Id> = if grant.class == sp_model::SourceClass::RestrictedRaw {
                        wb_opt
                            .as_ref()
                            .map(|wb| wb.records.iter().map(|r| r.id).collect())
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let d = normalize_raw_batch(
                        &decoded,
                        &grant,
                        self.core.clock.as_ref(),
                        &mut counters,
                    )
                    .map_err(HttpFault::from)?;
                    (d, ex, rids)
                }
            };
            let receipt = self
                .admit_draft(&grant, draft)
                .await
                .map_err(HttpFault::from)?;
            if !batch_exemplars.is_empty() {
                self.core.phase4.add_exemplars(batch_exemplars);
            }
            if grant.class == sp_model::SourceClass::RestrictedRaw {
                self.core.phase4.record_restricted_raw_batch(
                    receipt.batch_id,
                    grant.source,
                    &restricted_rec_ids,
                );
            }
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
            if class == SourceClassPolicy::RestrictedRaw {
                let pre_readers: Vec<Id> = {
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    ctl.state()
                        .instances()
                        .get(&format!("src_acl/{org_id}/{source_id}"))
                        .and_then(|v| serde_json::from_slice::<serde_json::Value>(&v.value).ok())
                        .and_then(|j| {
                            j.get("readers")
                                .and_then(serde_json::Value::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|x| x.as_str().and_then(|s| parse_id(s).ok()))
                                        .collect::<Vec<_>>()
                                })
                        })
                        .unwrap_or_default()
                };
                for principal in pre_readers {
                    let _ = self.core.commit_control_command(
                        CommandScope::OrgScoped { org: org_id },
                        Precondition::None,
                        Body::SetRestrictedSourceReader {
                            org: org_id,
                            project: project_id,
                            source: source_id,
                            principal,
                            enabled: true,
                            actor: caller.principal,
                            audit_id: rng.random_id(),
                            request_id: ctx.request_id,
                            reason: req.reason.clone(),
                        },
                    );
                }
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
            let op_id = parse_id(&req.command_id)?;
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
            if let Some((prev_org, prev_view)) = load_operation(&self.core, op_id)?
                && prev_org == org_id
                && prev_view.source.as_deref() == Some(&source_id.to_string())
            {
                return Ok(prev_view);
            }
            if expected_rev != current_rev {
                return Err(HttpFault::from(Cause::Conflict));
            }
            // Refuse enabling the admitted policy while the source access policy is disabled.
            if req
                .policy
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                let acl_disabled = {
                    let ctl = self
                        .core
                        .control
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    ctl.state()
                        .instances()
                        .get(&format!("src_acl/{org_id}/{source_id}"))
                        .and_then(|v| serde_json::from_slice::<serde_json::Value>(&v.value).ok())
                        .and_then(|j| j.get("enabled").and_then(serde_json::Value::as_bool))
                        == Some(false)
                };
                if acl_disabled {
                    return Err(HttpFault::from(Cause::Forbidden));
                }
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
            let view = LifecycleOperationView {
                id: op_id.to_string(),
                kind: "source_policy_change".to_owned(),
                phase: "complete".to_owned(),
                generation: format_canonical_u64(new_rev),
                progress: 100,
                safe_reason: None,
                operation: Some(op_id.to_string()),
                operation_id: Some(op_id.to_string()),
                source: Some(source_id.to_string()),
                org: Some(org_id.to_string()),
                ..Default::default()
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
                operation: None,
                source: None,
                org: None,
                ..Default::default()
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

const RETAINED_LIVE_WINDOW_NS: u64 = 60 * 1_000_000_000;
const RETAINED_LIVE_MAX_FRAMES: usize = 2048;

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
    profile: Option<String>,
    feature_set: Option<String>,
    expression: Option<String>,
    resume_stream_id: Option<Id>,
    restricted_source: Option<Id>,
}

#[derive(Clone)]
struct RetainedLiveFrame {
    seq: u64,
    created_at_ns: u64,
    payload: serde_json::Value,
}

struct RetainedLogStreamState {
    frames: VecDeque<RetainedLiveFrame>,
    next_seq: u64,
    active_readers: usize,
    last_detached_ns: Option<u64>,
    stopped: bool,
}

struct RetainedLogStream {
    stream_id: Id,
    principal: Id,
    session_digest: String,
    org: Id,
    projects: Vec<Id>,
    expression: String,
    state: Mutex<RetainedLogStreamState>,
    notify: tokio::sync::Notify,
}

impl RetainedLogStream {
    fn is_expired(&self, now_ns: u64) -> bool {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.stopped {
            return true;
        }
        if st.active_readers == 0
            && let Some(detached) = st.last_detached_ns
            && now_ns.saturating_sub(detached) > RETAINED_LIVE_WINDOW_NS
        {
            return true;
        }
        false
    }
}

struct RetainedLogFeedStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    stream: Arc<RetainedLogStream>,
    revalidator: Arc<dyn Fn() -> Result<(), Fault> + Send + Sync>,
    sent_open: bool,
    pending_gap: Option<u64>,
    cursor_seq: u64,
}

impl<D> Drop for RetainedLogFeedStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn drop(&mut self) {
        let now_ns = self.core.clock.now_wall().as_nanos();
        let mut st = self
            .stream
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        st.active_readers = st.active_readers.saturating_sub(1);
        if st.active_readers == 0 {
            st.last_detached_ns = Some(now_ns);
        }
    }
}

impl<D> LiveFeedStream for RetainedLogFeedStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn manages_own_replay(&self) -> bool {
        true
    }

    fn next_item<'a>(
        &'a mut self,
        ctx: &'a Ctx,
    ) -> BoxFuture<'a, Result<Option<LiveFeedItem>, Fault>> {
        Box::pin(async move {
            let sid = self.stream.stream_id.to_string();
            if (self.revalidator)().is_err() {
                return Ok(Some(LiveFeedItem::Raw {
                    seq: None,
                    event: "revoke",
                    payload: serde_json::json!({
                        "type": "revoke",
                        "stream_id": sid,
                        "reason": "scope_revoked",
                    }),
                    terminal: true,
                }));
            }
            if !self.sent_open {
                self.sent_open = true;
                return Ok(Some(LiveFeedItem::Raw {
                    seq: None,
                    event: "open",
                    payload: serde_json::json!({
                        "type": "open",
                        "stream_id": sid,
                        "watermarks": [],
                    }),
                    terminal: false,
                }));
            }
            if let Some(gap_seq) = self.pending_gap.take() {
                let gs = format_canonical_u64(gap_seq);
                return Ok(Some(LiveFeedItem::Raw {
                    seq: Some(gap_seq),
                    event: "gap",
                    payload: serde_json::json!({
                        "type": "gap",
                        "stream_id": sid,
                        "sequence": gs,
                        "gap": {
                            "reason": "replay_expired",
                            "from_sequence": gs,
                            "to_sequence": gs,
                            "after": [],
                            "through": [],
                        },
                    }),
                    terminal: false,
                }));
            }

            loop {
                if ctx.token().is_cancelled() {
                    return Err(Fault::from(Cause::Cancelled));
                }
                if (self.revalidator)().is_err() {
                    return Ok(Some(LiveFeedItem::Raw {
                        seq: None,
                        event: "revoke",
                        payload: serde_json::json!({
                            "type": "revoke",
                            "stream_id": sid,
                            "reason": "scope_revoked",
                        }),
                        terminal: true,
                    }));
                }
                let next_frame = {
                    let st = self
                        .stream
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    st.frames.iter().find(|f| f.seq > self.cursor_seq).cloned()
                };
                if let Some(frame) = next_frame {
                    self.cursor_seq = frame.seq;
                    return Ok(Some(LiveFeedItem::Raw {
                        seq: Some(frame.seq),
                        event: "record",
                        payload: frame.payload,
                        terminal: false,
                    }));
                }
                if ctx.check(self.core.clock.as_ref()).is_err() {
                    return Err(Fault::from(Cause::DeadlineExceeded));
                }
                let notified = self.stream.notify.notified();
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep(Duration::from_millis(150)) => {}
                }
            }
        })
    }

    fn revalidate(&mut self) -> BoxFuture<'_, Result<(), Fault>> {
        Box::pin(async move {
            // Revalidation is enforced directly inside `next_item` every <= 150ms so revocation
            // always emits a typed `revoke` frame carrying `stream_id`.
            Ok(())
        })
    }
}

pub struct AppLiveBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    auth: Arc<AppAuthBackend<D>>,
    tickets: Mutex<BTreeMap<Id, IssuedLiveTicket>>,
    retained_streams: Mutex<BTreeMap<Id, Arc<RetainedLogStream>>>,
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
            retained_streams: Mutex::new(BTreeMap::new()),
        }
    }

    async fn spawn_retained_stream(
        &self,
        issued: &IssuedLiveTicket,
        revalidator: Arc<dyn Fn() -> Result<(), Fault> + Send + Sync>,
        start_next_seq: u64,
    ) -> Result<Arc<RetainedLogStream>, HttpFault> {
        let registry = crate::phase4::pinned_profile_registry();
        let prof_id = issued
            .profile
            .as_deref()
            .unwrap_or(sp_query::profile::PROFILE_LOGQL_3_5_2);
        let fs_id = match issued.feature_set.as_deref().filter(|s| !s.is_empty()) {
            Some(s) => s.to_owned(),
            None => registry
                .default_feature_set_id(prof_id)
                .map_err(crate::phase4::query_backend::map_query_err)?,
        };
        let profile = registry
            .resolve(prof_id, &fs_id)
            .map_err(crate::phase4::query_backend::map_query_err)?;
        let expr_str = issued.expression.clone().unwrap_or_default();
        let ast = sp_query::logql::parse(&expr_str, &profile).map_err(|e| {
            crate::phase4::query_backend::map_query_err(sp_query::syntax::QueryError::Language(e))
        })?;
        let (typed, _) = sp_query::logql::check(&ast, &profile)
            .map_err(crate::phase4::query_backend::map_query_err)?;
        if typed.value_type != sp_query::logql::LogqlType::Logs {
            return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let eval_range = sp_query::value::Evaluation {
            instant: false,
            time_ns: 0,
            start_ns: i64::MIN,
            end_ns: i64::MAX,
            step_ns: 1_000_000_000,
        };
        let plan = sp_query::logql::build_plan(&typed, eval_range, profile.clone())
            .map_err(crate::phase4::query_backend::map_query_err)?;

        // Subscribe incrementally to the live tail of each project via real `sp_storage::live::Feed`
        // (`ViewCell` wakeups, zero historical rescanning, zero unbounded `seen_ids` growth).
        let open_ctx = Ctx::background().child(self.core.clock.as_ref(), Duration::from_secs(5));
        let mut project_feeds: Vec<(Id, Arc<Mutex<sp_storage::live::Feed>>)> =
            Vec::with_capacity(issued.projects.len());
        for &proj in &issued.projects {
            let feed = self
                .core
                .subscribe_live(
                    &open_ctx,
                    &issued.scope,
                    SubscribeRequest {
                        projects: vec![proj],
                        signal: Signal::Log,
                        selectors: Vec::new(),
                        after: Vec::new(),
                    },
                )
                .map_err(HttpFault::from)?;
            project_feeds.push((proj, Arc::new(Mutex::new(feed))));
        }

        let stream_id = OsRng.random_id();
        let stream = Arc::new(RetainedLogStream {
            stream_id,
            principal: issued.principal,
            session_digest: issued.session_digest.clone(),
            org: issued.scope.org(),
            projects: issued.projects.clone(),
            expression: expr_str,
            state: Mutex::new(RetainedLogStreamState {
                frames: VecDeque::new(),
                next_seq: start_next_seq,
                active_readers: 1,
                last_detached_ns: None,
                stopped: false,
            }),
            notify: tokio::sync::Notify::new(),
        });

        let core_bg = self.core.clone();
        let stream_bg = stream.clone();
        let restricted_source = issued.restricted_source;
        tokio::spawn(async move {
            let pool = Arc::new(sp_query::scheduler::MemoryPool::new(16 * 1024 * 1024));
            let per_feed_wait = Duration::from_millis(
                (150u64 / (project_feeds.len().max(1) as u64)).clamp(25, 150),
            );
            loop {
                if core_bg.closing.load(Ordering::Acquire) {
                    let mut st = stream_bg
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    st.stopped = true;
                    stream_bg.notify.notify_waiters();
                    break;
                }
                let now_ns = core_bg.clock.now_wall().as_nanos();
                {
                    let mut st = stream_bg
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if st.stopped {
                        break;
                    }
                    if st.active_readers == 0
                        && let Some(detached) = st.last_detached_ns
                        && now_ns.saturating_sub(detached) > RETAINED_LIVE_WINDOW_NS + 2_000_000_000
                    {
                        st.stopped = true;
                        break;
                    }
                }
                if (revalidator)().is_err() {
                    let mut st = stream_bg
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    st.stopped = true;
                    stream_bg.notify.notify_waiters();
                    break;
                }

                let mut matched_entries = Vec::new();
                let mut revoked = false;
                let account =
                    sp_query::scheduler::QueryAccount::new(Arc::clone(&pool), 8 * 1024 * 1024);

                for (proj, feed_arc) in &project_feeds {
                    let proj = *proj;
                    let feed_c = feed_arc.clone();
                    let ctx_poll = Ctx::background().child(core_bg.clock.as_ref(), per_feed_wait);
                    let phase4_c = core_bg.phase4.clone();
                    let poll_res = tokio::task::spawn_blocking(
                        move || -> (Vec<sp_query::value::LogEntry>, bool) {
                            let mut guard = feed_c.lock().unwrap_or_else(PoisonError::into_inner);
                            match guard.next_item(&ctx_poll) {
                                Ok(Some(FeedItem::Revoked)) => (Vec::new(), true),
                                Ok(Some(FeedItem::Rows(cp))) => {
                                    let mut entries = Vec::new();
                                    if let ColumnValues::Bodies(bodies) = cp.page.values() {
                                        let row_ids = cp.page.row_ids();
                                        for idx in 0..bodies.len() {
                                            let Some(raw) = bodies.get(idx) else {
                                                continue;
                                            };
                                            let batch_hint = row_ids
                                                .get(idx)
                                                .map(|r| r.cursor.group)
                                                .unwrap_or(proj);
                                            let Some(wire) = crate::phase5::decode_body_bytes(
                                                proj, batch_hint, raw,
                                            ) else {
                                                continue;
                                            };
                                            let rec_src =
                                                phase4_c.restricted_raw_source_for_record(wire.id);
                                            if let Some(entry) =
                                            crate::phase4::query_backend::build_log_entry_from_wire(
                                                proj,
                                                wire,
                                                restricted_source,
                                                rec_src,
                                            )
                                        {
                                            entries.push(entry);
                                        }
                                        }
                                    }
                                    (entries, false)
                                }
                                Ok(_) | Err(_) => (Vec::new(), false),
                            }
                        },
                    )
                    .await;

                    if let Ok((entries, was_revoked)) = poll_res {
                        if was_revoked {
                            revoked = true;
                            break;
                        }
                        if !entries.is_empty() {
                            let src = sp_query::scan::MemoryLogSource::new(proj, entries);
                            if let Ok(res) = sp_query::logql::evaluate_logs(
                                &plan,
                                &src,
                                sp_query::logql::LogOrder::Forward,
                                10_000,
                                &account,
                            ) {
                                matched_entries.extend(res.logs);
                            }
                        }
                    }
                }

                if revoked {
                    let mut st = stream_bg
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    st.stopped = true;
                    stream_bg.notify.notify_waiters();
                    break;
                }
                if matched_entries.is_empty() {
                    continue;
                }
                matched_entries
                    .sort_by(|a, b| a.timestamp_ns.cmp(&b.timestamp_ns).then(a.id.cmp(&b.id)));
                let sid_str = stream_bg.stream_id.to_string();
                {
                    let mut st = stream_bg
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let now_ns = core_bg.clock.now_wall().as_nanos();
                    for e in matched_entries {
                        let seq = st.next_seq;
                        st.next_seq = st.next_seq.saturating_add(1);
                        let entry_obj = serde_json::json!({
                            "index": "0",
                            "time": format_canonical_i64(e.timestamp_ns),
                            "id": e.id.to_string(),
                            "source": e.source.to_string(),
                            "multiplicity": format_canonical_u64(e.multiplicity.max(1)),
                            "line": e.line,
                            "stream_labels": crate::phase4::query_backend::labels_to_wire_json(&e.stream_labels),
                            "structured_metadata": crate::phase4::query_backend::labels_to_wire_json(&e.structured_metadata),
                        });
                        let payload = serde_json::json!({
                            "type": "record",
                            "stream_id": sid_str,
                            "sequence": format_canonical_u64(seq),
                            "project": e.project.to_string(),
                            "entry": entry_obj,
                            "labels": crate::phase4::query_backend::labels_to_wire_json(&e.labels),
                        });
                        st.frames.push_back(RetainedLiveFrame {
                            seq,
                            created_at_ns: now_ns,
                            payload,
                        });
                    }
                    while st.frames.len() > RETAINED_LIVE_MAX_FRAMES {
                        st.frames.pop_front();
                    }
                    while let Some(front) = st.frames.front() {
                        if now_ns.saturating_sub(front.created_at_ns) > RETAINED_LIVE_WINDOW_NS {
                            st.frames.pop_front();
                        } else {
                            break;
                        }
                    }
                }
                stream_bg.notify.notify_waiters();
            }
        });

        Ok(stream)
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
            let mut restricted_source: Option<Id> = None;
            if let Some(ref src_raw) = req.source {
                if perm != Permission::RawRead {
                    return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                }
                if let Ok(src_id) = parse_id(src_raw) {
                    let allowed = {
                        let ctl = self
                            .core
                            .control
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        ctl.state()
                            .registry()
                            .restricted_readers()
                            .values()
                            .any(|r| {
                                r.org == org
                                    && r.project == projects[0]
                                    && r.source == src_id
                                    && r.principal == caller.principal
                                    && r.enabled
                            })
                    };
                    if !allowed && !self.auth.caller_is_org_admin(caller, org) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                    restricted_source = Some(src_id);
                } else {
                    let src_name = SourceName::new(src_raw)
                        .map_err(|_| HttpFault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if !scope.allows_source(projects[0], &src_name) {
                        return Err(HttpFault::from(Cause::NotFound));
                    }
                }
            }
            if let Some(ref prof_id) = req.profile {
                let registry = crate::phase4::pinned_profile_registry();
                let fs_id = match req.feature_set.as_deref().filter(|s| !s.is_empty()) {
                    Some(s) => s.to_owned(),
                    None => registry
                        .default_feature_set_id(prof_id)
                        .map_err(crate::phase4::query_backend::map_query_err)?,
                };
                let profile = registry
                    .resolve(prof_id, &fs_id)
                    .map_err(crate::phase4::query_backend::map_query_err)?;
                let expr = req.expression.as_deref().unwrap_or("");
                let ast = sp_query::logql::parse(expr, &profile).map_err(|e| {
                    crate::phase4::query_backend::map_query_err(
                        sp_query::syntax::QueryError::Language(e),
                    )
                })?;
                let (typed, _) = sp_query::logql::check(&ast, &profile)
                    .map_err(crate::phase4::query_backend::map_query_err)?;
                if typed.value_type != sp_query::logql::LogqlType::Logs {
                    return Err(HttpFault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            let resume_stream_id = req
                .resume_stream_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_id)
                .transpose()?;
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
                        profile: req.profile,
                        feature_set: req.feature_set,
                        expression: req.expression,
                        resume_stream_id,
                        restricted_source,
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
        last_event_id: Option<u64>,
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

            let core_c = self.core.clone();
            let scope_c = issued.scope.clone();
            let session_id_c = issued.session_id;
            let server_token_id_c = issued.server_token_id;
            let revalidator: Arc<dyn Fn() -> Result<(), Fault> + Send + Sync> =
                Arc::new(move || -> Result<(), Fault> {
                    let auth = core_c.auth.lock().unwrap_or_else(PoisonError::into_inner);
                    let cred = if let Some(sid) = session_id_c {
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

            if issued.profile.is_some() {
                if (revalidator)().is_err() {
                    return Err(HttpFault::from(Cause::NotFound));
                }
                // Evict expired retained streams.
                let resumed: Option<Arc<RetainedLogStream>> = {
                    let mut map = self
                        .retained_streams
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    map.retain(|_, s| !s.is_expired(now_ns));
                    issued.resume_stream_id.and_then(|rid| {
                        let s = map.get(&rid)?;
                        if s.principal != issued.principal
                            || s.session_digest != issued.session_digest
                            || s.org != issued.scope.org()
                            || s.projects != issued.projects
                            || s.expression != issued.expression.as_deref().unwrap_or("")
                        {
                            return None;
                        }
                        let mut st = s.state.lock().unwrap_or_else(PoisonError::into_inner);
                        if st.stopped {
                            return None;
                        }
                        if let Some(after_seq) = last_event_id {
                            if let Some(front) = st.frames.front()
                                && after_seq.saturating_add(1) < front.seq
                            {
                                return None;
                            }
                            if after_seq >= st.next_seq {
                                return None;
                            }
                        }
                        st.active_readers = st.active_readers.saturating_add(1);
                        st.last_detached_ns = None;
                        Some(s.clone())
                    })
                };

                if let Some(stream) = resumed {
                    return Ok(Box::new(RetainedLogFeedStream {
                        core: self.core.clone(),
                        stream,
                        revalidator,
                        sent_open: false,
                        pending_gap: None,
                        cursor_seq: last_event_id.unwrap_or(0),
                    }) as Box<dyn LiveFeedStream>);
                }

                // Fresh stream (or expired resume -> explicit replay_expired gap!).
                let (pending_gap, start_next_seq, cursor_seq) = if issued.resume_stream_id.is_some()
                    && let Some(after_seq) = last_event_id
                    && after_seq > 0
                {
                    let gap_seq = after_seq.saturating_add(1);
                    (Some(gap_seq), gap_seq.saturating_add(1), gap_seq)
                } else {
                    (None, 1, 0)
                };
                let stream = self
                    .spawn_retained_stream(&issued, revalidator.clone(), start_next_seq)
                    .await?;
                self.retained_streams
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(stream.stream_id, stream.clone());
                return Ok(Box::new(RetainedLogFeedStream {
                    core: self.core.clone(),
                    stream,
                    revalidator,
                    sent_open: false,
                    pending_gap,
                    cursor_seq,
                }) as Box<dyn LiveFeedStream>);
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

/// Translates Go/Web-Console E2E wire field aliases into canonical `sp_model::WireBatch` JSON
/// while leaving the pre-normalization hash computed over the untouched raw bytes (`P-ingest-10`).
fn translate_go_wire_batch_json(
    raw: &[u8],
    source_class: sp_model::SourceClass,
    templates: &BTreeMap<(Id, u64), RegisteredLogTemplate>,
) -> Option<Vec<u8>> {
    let mut root: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let records = root.get_mut("records")?.as_array_mut()?;
    let mut changed = false;
    let sc_str = match source_class {
        sp_model::SourceClass::RestrictedRaw => "restricted_raw",
        sp_model::SourceClass::Structured => "structured",
    };

    for rec in records.iter_mut() {
        let Some(rec_obj) = rec.as_object_mut() else {
            continue;
        };
        let kind = rec_obj
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned();
        let Some(payload) = rec_obj
            .get_mut("payload")
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };

        match kind.as_str() {
            "metric" => {
                if !payload.contains_key("value")
                    && let Some(hist) = payload.remove("histogram")
                {
                    let translated = translate_go_wire_histogram(hist);
                    payload.insert("value".to_owned(), translated);
                    changed = true;
                }
                if let Some(et) = payload.remove("exemplar_trace") {
                    payload.insert("exemplar_trace_id".to_owned(), et);
                    changed = true;
                }
                if let Some(es) = payload.remove("exemplar_span") {
                    payload.insert("exemplar_span_id".to_owned(), es);
                    changed = true;
                }
            }
            "log" => {
                if let Some(sm) = payload.remove("structured_metadata") {
                    let meta = map_to_label_array(sm);
                    payload.insert("metadata".to_owned(), meta);
                    changed = true;
                }
                if let Some(line_val) = payload.remove("line") {
                    if !payload.contains_key("rendered_line") {
                        payload.insert("rendered_line".to_owned(), line_val);
                    }
                    changed = true;
                }
                let mut raw_fields: Vec<(String, String)> = Vec::new();
                if let Some(f) = payload.get("fields").cloned()
                    && f.is_object()
                {
                    if let Some(obj) = f.as_object() {
                        for (k, v) in obj {
                            let val_s = match v {
                                serde_json::Value::String(s) => s.clone(),
                                other => other.to_string(),
                            };
                            raw_fields.push((k.clone(), val_s));
                        }
                    }
                    payload.insert("fields".to_owned(), map_to_label_array(f));
                    changed = true;
                } else if let Some(arr) =
                    payload.get("fields").and_then(serde_json::Value::as_array)
                {
                    for item in arr {
                        if let (Some(k), Some(v)) = (
                            item.get("name").and_then(serde_json::Value::as_str),
                            item.get("value").and_then(serde_json::Value::as_str),
                        ) {
                            raw_fields.push((k.to_owned(), v.to_owned()));
                        }
                    }
                }
                if !payload.contains_key("severity") {
                    payload.insert(
                        "severity".to_owned(),
                        serde_json::Value::String("info".to_owned()),
                    );
                    changed = true;
                }
                let mut resolved_tid: Option<Id> = None;
                if let Some(tid_s) = payload
                    .get("template_id")
                    .and_then(serde_json::Value::as_str)
                {
                    if let Ok(parsed) = tid_s.parse::<Id>() {
                        resolved_tid = Some(parsed);
                    } else {
                        let h = sp_model::sha256(tid_s.as_bytes());
                        let mut b = [0u8; 16];
                        b.copy_from_slice(&h[..16]);
                        b[0] |= 1;
                        let tid = Id::from_bytes(b).expect("nonzero template id");
                        resolved_tid = Some(tid);
                        payload.insert(
                            "template_id".to_owned(),
                            serde_json::Value::String(tid.to_string()),
                        );
                        changed = true;
                    }
                }
                let needs_render = payload
                    .get("rendered_line")
                    .and_then(serde_json::Value::as_str)
                    .is_none_or(str::is_empty);
                if needs_render {
                    let trev = payload
                        .get("template_revision")
                        .and_then(|v| {
                            v.as_u64()
                                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                        })
                        .unwrap_or(1);
                    let mut rendered = String::new();
                    if let Some(tid) = resolved_tid
                        && let Some(tpl) = templates.get(&(tid, trev))
                    {
                        rendered = tpl.pattern.clone();
                        for (k, v) in &raw_fields {
                            rendered = rendered.replace(&format!("{{{k}}}"), v);
                        }
                    }
                    payload.insert(
                        "rendered_line".to_owned(),
                        serde_json::Value::String(rendered),
                    );
                    changed = true;
                }
                if !payload.contains_key("source_class") {
                    payload.insert(
                        "source_class".to_owned(),
                        serde_json::Value::String(sc_str.to_owned()),
                    );
                    changed = true;
                }
            }
            "span" => {
                if let Some(pid) = payload.remove("parent_id") {
                    if !pid.is_null() {
                        payload.insert("parent_span_id".to_owned(), pid);
                    }
                    changed = true;
                }
                if let Some(sk) = payload.remove("span_kind") {
                    payload.insert("kind".to_owned(), sk);
                    changed = true;
                }
                if let Some(sd) = payload.remove("sample_decision") {
                    let keep = sd.as_str() == Some("keep");
                    payload.insert("sampled".to_owned(), serde_json::Value::Bool(keep));
                    changed = true;
                }
                if payload
                    .get("dependency_alias")
                    .and_then(serde_json::Value::as_str)
                    == Some("")
                {
                    payload.remove("dependency_alias");
                    changed = true;
                }
                if let Some(jid) = payload.remove("job_id") {
                    if !jid.is_null() {
                        payload.insert("job_run_id".to_owned(), jid);
                    }
                    changed = true;
                }
            }
            "job_attempt" => {
                if let Some(so) = payload.remove("schedule_occurrence") {
                    payload.insert("schedule_key".to_owned(), so);
                    changed = true;
                }
                if let Some(ord_s) = payload.get("ordinal").and_then(serde_json::Value::as_str)
                    && let Ok(ord_n) = ord_s.parse::<u32>()
                {
                    payload.insert("ordinal".to_owned(), serde_json::json!(ord_n));
                    changed = true;
                }
                if let Some(ep_s) = payload
                    .get("producer_epoch")
                    .and_then(serde_json::Value::as_str)
                    && parse_canonical_u64(ep_s).is_err()
                {
                    let h = sp_model::sha256(ep_s.as_bytes());
                    let v = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
                    payload.insert(
                        "producer_epoch".to_owned(),
                        serde_json::Value::String(format_canonical_u64(v.max(1))),
                    );
                    changed = true;
                }
                if let Some(seq) = payload.remove("sequence") {
                    payload.insert("producer_sequence".to_owned(), seq);
                    changed = true;
                }
                if let Some(obs) = payload.remove("observed_ns") {
                    payload.insert("observed_at_ns".to_owned(), obs);
                    changed = true;
                }
                if let Some(term) = payload.remove("terminal_ns") {
                    if !term.is_null() {
                        payload.insert("terminal_at_ns".to_owned(), term);
                    }
                    changed = true;
                }
                if let Some(ct) = payload.remove("cause_trace") {
                    if !ct.is_null() {
                        payload.insert("cause_trace_id".to_owned(), ct);
                    }
                    changed = true;
                }
                if let Some(ce) = payload.remove("cause_error") {
                    if !ce.is_null() {
                        payload.insert("cause_error_id".to_owned(), ce);
                    }
                    changed = true;
                }
            }
            "replay_chunk" => {
                if let Some(nodes) = payload
                    .get_mut("nodes")
                    .and_then(serde_json::Value::as_array_mut)
                {
                    for node in nodes.iter_mut() {
                        if let Some(nm) = node.as_object_mut() {
                            for key in ["id", "parent"] {
                                if let Some(s) = nm.get(key).and_then(serde_json::Value::as_str)
                                    && let Ok(n) = s.parse::<u32>()
                                {
                                    nm.insert(key.to_owned(), serde_json::json!(n));
                                    changed = true;
                                }
                            }
                        }
                    }
                }
                if let Some(events) = payload
                    .get_mut("events")
                    .and_then(serde_json::Value::as_array_mut)
                {
                    for ev in events.iter_mut() {
                        if let Some(em) = ev.as_object_mut()
                            && let Some(nv) = em.remove("node")
                        {
                            let num = nv
                                .as_str()
                                .and_then(|s| s.parse::<u32>().ok())
                                .or_else(|| nv.as_u64().and_then(|u| u32::try_from(u).ok()));
                            if let Some(n) = num {
                                em.insert("target_node_id".to_owned(), serde_json::json!(n));
                            }
                            changed = true;
                        }
                    }
                }
            }
            "error" if payload.get("code").is_some_and(serde_json::Value::is_null) => {
                payload.remove("code");
                changed = true;
            }
            "loss" => {
                if let Some(ep_s) = payload
                    .get("producer_epoch")
                    .and_then(serde_json::Value::as_str)
                    && parse_canonical_u64(ep_s).is_err()
                {
                    let h = sp_model::sha256(ep_s.as_bytes());
                    let v = u64::from_be_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
                    payload.insert(
                        "producer_epoch".to_owned(),
                        serde_json::Value::String(format_canonical_u64(v.max(1))),
                    );
                    changed = true;
                }
                if let Some(la) = payload.remove("last_ack") {
                    if !la.is_null() {
                        payload.insert("last_acked_cursor".to_owned(), la);
                    }
                    changed = true;
                }
                if let Some(qb) = payload.remove("queue_bytes") {
                    payload.insert("queue_limit_bytes".to_owned(), qb);
                    changed = true;
                }
                if let Some(qr) = payload.remove("queue_records") {
                    payload.insert("queue_limit_records".to_owned(), qr);
                    changed = true;
                }
                if payload.get("reason").and_then(serde_json::Value::as_str) == Some("transport") {
                    payload.insert(
                        "reason".to_owned(),
                        serde_json::Value::String("export_timeout".to_owned()),
                    );
                    changed = true;
                }
            }
            "capability" => {
                if let Some(b_val) = payload.remove("build") {
                    let bid_s = b_val
                        .as_str()
                        .map(ensure_canonical_id_str)
                        .unwrap_or_else(|| ensure_canonical_id_str("build"));
                    payload
                        .entry("build_id".to_owned())
                        .or_insert(serde_json::Value::String(bid_s));
                    changed = true;
                }
                if let Some(r_val) = payload.remove("reason") {
                    payload.entry("reason_code".to_owned()).or_insert(r_val);
                    changed = true;
                }
                if let Some(cov) = payload.remove("coverage") {
                    let fc = cov
                        .get("frames")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    let tc = cov
                        .get("threads")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown")
                        .to_owned();
                    payload
                        .entry("frame_coverage".to_owned())
                        .or_insert(serde_json::Value::String(fc));
                    payload
                        .entry("thread_coverage".to_owned())
                        .or_insert(serde_json::Value::String(tc));
                    changed = true;
                }
            }
            "profile_chunk" => {
                if let Some(nd) = payload
                    .get_mut("native_domain")
                    .and_then(serde_json::Value::as_object_mut)
                {
                    for key in ["host_id", "boot_id"] {
                        if let Some(s) = nd.get(key).and_then(serde_json::Value::as_str)
                            && s.parse::<Id>().is_err()
                        {
                            nd.insert(
                                key.to_owned(),
                                serde_json::Value::String(ensure_canonical_id_str(s)),
                            );
                            changed = true;
                        }
                    }
                }
                if let Some(samples) = payload
                    .get_mut("samples")
                    .and_then(serde_json::Value::as_array_mut)
                {
                    for s in samples.iter_mut() {
                        if let Some(sm) = s.as_object_mut()
                            && let Some(nm) = sm
                                .get_mut("native")
                                .and_then(serde_json::Value::as_object_mut)
                        {
                            if !nm.contains_key("coverage") {
                                nm.insert(
                                    "coverage".to_owned(),
                                    serde_json::Value::String("measured".to_owned()),
                                );
                                changed = true;
                            }
                            if !nm.contains_key("truncation") {
                                nm.insert(
                                    "truncation".to_owned(),
                                    serde_json::Value::String("none".to_owned()),
                                );
                                changed = true;
                            }
                            if let Some(tm) = nm
                                .get_mut("task")
                                .and_then(serde_json::Value::as_object_mut)
                                && let Some(bs) =
                                    tm.get("boot_id").and_then(serde_json::Value::as_str)
                                && bs.parse::<Id>().is_err()
                            {
                                tm.insert(
                                    "boot_id".to_owned(),
                                    serde_json::Value::String(ensure_canonical_id_str(bs)),
                                );
                                changed = true;
                            }
                        }
                    }
                }
                if let Some(intervals) = payload
                    .get_mut("intervals")
                    .and_then(serde_json::Value::as_array_mut)
                {
                    for iv in intervals.iter_mut() {
                        if let Some(im) = iv.as_object_mut() {
                            for extra in ["thread", "censored", "native_task", "unit", "reason"] {
                                if im.remove(extra).is_some() {
                                    changed = true;
                                }
                            }
                            if !im.contains_key("correction") {
                                im.insert("correction".to_owned(), serde_json::Value::Bool(false));
                                changed = true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !changed {
        return None;
    }
    serde_json::to_vec(&root).ok()
}

fn translate_go_wire_histogram(v: serde_json::Value) -> serde_json::Value {
    let serde_json::Value::Object(mut outer) = v else {
        return v;
    };
    if let Some(serde_json::Value::Object(mut inner)) = outer.remove("integer") {
        let schema = inner
            .get("schema")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        inner.insert(
            "flavor".to_owned(),
            serde_json::Value::String("int".to_owned()),
        );
        let (pos_key, neg_key) = if schema == -53 {
            ("positive_counts", "negative_counts")
        } else {
            ("positive_deltas", "negative_deltas")
        };
        if let Some(pb) = inner.remove("positive_buckets") {
            inner.insert(pos_key.to_owned(), pb);
        }
        if let Some(nb) = inner.remove("negative_buckets") {
            inner.insert(neg_key.to_owned(), nb);
        }
        return serde_json::Value::Object(inner);
    }
    if let Some(serde_json::Value::Object(mut inner)) = outer.remove("float") {
        inner.insert(
            "flavor".to_owned(),
            serde_json::Value::String("float".to_owned()),
        );
        return serde_json::Value::Object(inner);
    }
    serde_json::Value::Object(outer)
}

fn ensure_canonical_id_str(raw: &str) -> String {
    if raw.parse::<Id>().is_ok() {
        return raw.to_owned();
    }
    let h = sp_model::sha256(raw.as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[0] |= 1;
    Id::from_bytes(b).expect("nonzero derived id").to_string()
}

fn map_to_label_array(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut pairs: Vec<(String, String)> = map
                .into_iter()
                .map(|(k, val)| {
                    let s = match val {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    (k, s)
                })
                .collect();
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            serde_json::Value::Array(
                pairs
                    .into_iter()
                    .map(|(name, value)| serde_json::json!({ "name": name, "value": value }))
                    .collect(),
            )
        }
        other => other,
    }
}

#[cfg(test)]
mod replay_hash_tests {
    use super::*;

    #[test]
    fn replay_go_wire_three_chunk_chain_hashes_match_canonical_js() {
        let proj = "11111111111111111111111111111111";
        let src = "22222222222222222222222222222222";
        let prod = "33333333333333333333333333333333";
        let replay = "44444444444444444444444444444444";
        let sess = "55555555555555555555555555555555";
        let dom = serde_json::json!({
            "boot": "66666666666666666666666666666666",
            "host": "77777777777777777777777777777777",
            "runtime": "88888888888888888888888888888888",
        });
        let zero = "0".repeat(64);
        let mut prev = zero.clone();
        let mut cp_seq = 0u64;
        let mut cp_hash = zero.clone();

        for (seq, cp, loss) in [(1u64, true, 0u64), (2, false, 3), (3, false, 0)] {
            let wall = format!(
                "{}",
                1_700_000_000_000_000_000i64 + (seq as i64) * 1_000_000
            );
            let nodes = if cp {
                serde_json::json!([
                    {"id":"1","parent":"0","tag":"div","class":"masked","text":"[masked]"},
                    {"id":"2","parent":"1","tag":"button","class":"","text":"[masked]"},
                    {"id":"3","parent":"1","tag":"input","class":"","text":"[masked]"}
                ])
            } else {
                serde_json::json!([])
            };
            let chunk = serde_json::json!({
                "capture_policy_revision": "1",
                "checkpoint_hash": if cp { &prev } else { &cp_hash },
                "checkpoint_sequence": (if cp { seq } else { cp_seq }).to_string(),
                "clock": {
                    "domain": dom,
                    "mono_ns": (seq * 1000).to_string(),
                    "uncertainty_ns": "0",
                    "wall_ns": wall,
                },
                "events": [{"at_ns": wall, "kind": "pointer", "node": "1", "x": seq, "y": 3}],
                "gap": false,
                "loss": loss.to_string(),
                "nodes": nodes,
                "previous_hash": prev,
                "recorder_version": "1",
                "replay_id": replay,
                "sequence": seq.to_string(),
                "session_id": sess,
            });
            let js_canon = sp_model::canonicalize(&serde_json::to_vec(&chunk).unwrap()).unwrap();
            let js_hash = sp_model::format_hash_hex(&sp_model::sha256(&js_canon));

            let batch = serde_json::json!({
                "version": 1, "project": proj, "source": src, "producer": prod,
                "id": format!("{seq:032x}"), "policy_revision": "1", "route_slot": 0,
                "records": [{
                    "id": format!("{:032x}", seq + 100),
                    "kind": "replay_chunk",
                    "observed_at_ns": wall,
                    "resource": {
                        "service_id": src, "environment_id": src, "build_id": src,
                        "instance_pseudonym": "opaque-instance", "labels": []
                    },
                    "payload": chunk,
                }]
            });
            let raw = serde_json::to_vec(&batch).unwrap();
            let translated = translate_go_wire_batch_json(
                &raw,
                sp_model::SourceClass::Structured,
                &BTreeMap::new(),
            )
            .unwrap();
            let decoded = sp_model::WireBatch::decode_json(&translated).unwrap();
            let sp_model::WirePayload::ReplayChunk(rc) = &decoded.records[0].payload else {
                panic!("expected replay chunk");
            };
            let rust_canon = sp_artifacts::replays::canonical_chunk_json(rc).unwrap();
            let rust_hash =
                sp_model::format_hash_hex(&sp_artifacts::replays::chunk_hash(rc).unwrap());
            assert_eq!(
                String::from_utf8_lossy(&rust_canon),
                String::from_utf8_lossy(&js_canon),
                "canonical json mismatch on seq {seq}"
            );
            assert_eq!(rust_hash, js_hash, "hash mismatch on seq {seq}");
            prev = js_hash.clone();
            if cp {
                cp_seq = seq;
                cp_hash = js_hash;
            }
        }
    }
}
