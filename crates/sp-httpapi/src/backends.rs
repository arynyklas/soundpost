// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Clean async backend trait seams decoupling `sp-httpapi` from `sp-ingest`, Phase 4 query/rules
//! engines, and Phase 5 workflow/artifacts/console engines (`R-46`, `R-48`).
//!
//! `sp-app` implements and wires these traits over `sp-auth`, `sp-ingest`, `sp-storage`,
//! `sp-control`, and `sp-replica`. Phase 4 and Phase 5 seams ship with default `Unsupported`
//! implementations that return typed HTTP `501 unsupported` after enforcing closed DTO decoding,
//! authentication, origin/CSRF checks, and request correlation (`R-48`).

use core::future::Future;
use core::pin::Pin;
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sp_auth::{Permission, Scope};
use sp_model::{Cause, Ctx, Cursor, Fault, Id};
use sp_sim::{Clock, Wall};
use sp_storage::live::{Feed, FeedItem};
use sp_storage::watchdog::{NodeReadiness, UnreadyReason};

use crate::cursor::VerifiedCursor;
use crate::fault_table::HttpFault;
use crate::middleware::IngestAuthHeader;

/// Serde-friendly wire representation of a storage [`Cursor`] (`group` 32-hex + canonical decimal `index`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorDto {
    pub group: String,
    pub index: String,
}

impl From<Cursor> for CursorDto {
    fn from(c: Cursor) -> Self {
        Self {
            group: c.group.to_string(),
            index: sp_model::format_canonical_u64(c.index),
        }
    }
}

/// Boxed `Send` future alias used across backend traits (avoids proc-macro crate dependencies).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Per-request metadata passed to backend operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthContext {
    pub request_id: Id,
    pub client_ip: Option<IpAddr>,
}

/// Authenticated `/api/v1/*` caller identity (session cookie or server bearer token).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerIdentity {
    pub principal: Id,
    pub session_id: Option<Id>,
    pub is_instance_admin: bool,
    pub is_server_token: bool,
    pub expires_at_ns: u64,
}

impl CallerIdentity {
    /// Returns `true` when authenticated via browser session cookie (requires CSRF on mutations).
    pub const fn is_cookie_session(&self) -> bool {
        !self.is_server_token && self.session_id.is_some()
    }
}

/// Canonical `GET /readyz` wire report (`D7.1-15`, controller rulings `R-27` and `R-46`).
///
/// - When ready: `{"ready":true,"version":"...","applied_cursor":"..."}`
/// - When unready: `{"ready":false,"reason":"...","latched_domains":[...]}`
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyzReport {
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latched_domains: Option<Vec<String>>,
}

impl ReadyzReport {
    /// Builds a ready `GET /readyz` payload.
    pub fn ready(version: impl Into<String>, applied_cursor: impl Into<String>) -> Self {
        Self {
            ready: true,
            version: Some(version.into()),
            applied_cursor: Some(applied_cursor.into()),
            reason: None,
            latched_domains: None,
        }
    }

    /// Builds an unready `GET /readyz` payload naming every latched/affected write domain (`R-46`).
    pub fn unready(reason: impl Into<String>, mut latched_domains: Vec<String>) -> Self {
        latched_domains.sort();
        latched_domains.dedup();
        Self {
            ready: false,
            version: None,
            applied_cursor: None,
            reason: Some(reason.into()),
            latched_domains: Some(latched_domains),
        }
    }

    /// Projects [`NodeReadiness`] from `sp-storage` into the exact `R-46` `/readyz` wire shape.
    pub fn from_node_readiness(
        readiness: &NodeReadiness,
        version: impl Into<String>,
        applied_cursor: impl Into<String>,
    ) -> Self {
        if readiness.is_ready() {
            return Self::ready(version, applied_cursor);
        }
        let reason = match readiness.summary.reason() {
            Some(UnreadyReason::Closing) => "closing",
            Some(UnreadyReason::Latched) => "latched",
            Some(UnreadyReason::Hung) => "hung",
            Some(UnreadyReason::PressureMeterFailed) => "pressure_meter_failed",
            None => "unavailable",
        };
        let mut domains: Vec<String> = readiness
            .latched_domains
            .iter()
            .chain(readiness.hung_domains.iter())
            .map(|d| d.as_str().to_owned())
            .collect();
        domains.sort();
        domains.dedup();
        Self::unready(reason, domains)
    }

    /// Enforces the closed `R-46` wire shape regardless of how the report was constructed:
    /// - `ready == true`: drops `reason` and `latched_domains`.
    /// - `ready == false`: drops `version` and `applied_cursor`, ensures a bounded safe `reason`,
    ///   and ensures sorted, deduplicated `latched_domains: Some(...)`.
    pub fn normalized(self) -> Self {
        if self.ready {
            Self {
                ready: true,
                version: self.version.or_else(|| Some("unknown".to_owned())),
                applied_cursor: self.applied_cursor.or_else(|| Some("0".to_owned())),
                reason: None,
                latched_domains: None,
            }
        } else {
            let reason = self
                .reason
                .as_deref()
                .map(|r| crate::fault_table::sanitize_reason_code(r, "unavailable"))
                .unwrap_or("unavailable")
                .to_owned();
            let mut domains = self.latched_domains.unwrap_or_default();
            domains.sort();
            domains.dedup();
            Self {
                ready: false,
                version: None,
                applied_cursor: None,
                reason: Some(reason),
                latched_domains: Some(domains),
            }
        }
    }
}

/// Health and readiness seam (`GET /readyz`).
pub trait HealthBackend: Send + Sync {
    fn readiness(&self) -> BoxFuture<'_, ReadyzReport>;
}

// ---------------------------------------------------------------------------
// Auth & Session DTOs and Trait
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapRequest {
    #[serde(alias = "Token")]
    pub token: String,
    #[serde(alias = "Email")]
    pub email: String,
    #[serde(alias = "Password")]
    pub password: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    #[serde(alias = "Email")]
    pub email: String,
    #[serde(alias = "Password")]
    pub password: String,
    #[serde(default, alias = "Code")]
    pub code: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthRequest {
    #[serde(alias = "Password")]
    pub password: String,
    #[serde(default, alias = "Code")]
    pub code: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpConfirmRequest {
    #[serde(alias = "Code")]
    pub code: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevationRequest {
    #[serde(alias = "Reason")]
    pub reason: String,
    #[serde(alias = "Orgs")]
    pub orgs: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcStartRequest {
    #[serde(default, alias = "OrgID")]
    pub org_id: Option<String>,
    #[serde(default, alias = "ProviderID")]
    pub provider_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenIssueRequest {
    #[serde(alias = "OrgID")]
    pub org_id: String,
    #[serde(alias = "Principal")]
    pub principal: String,
    #[serde(alias = "Projects")]
    pub projects: Vec<String>,
    #[serde(alias = "Permissions")]
    pub permissions: Vec<String>,
    #[serde(alias = "Expires")]
    pub expires: String,
    #[serde(alias = "Reason")]
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRevokeRequest {
    #[serde(alias = "OrgID")]
    pub org_id: String,
    #[serde(alias = "ID")]
    pub id: String,
    #[serde(alias = "Reason")]
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenListRequest {
    #[serde(alias = "OrgID")]
    pub org_id: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreItemsRequest {}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreReconcileRequest {
    pub kind: String,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlAuthorizeRequest {
    pub org_id: String,
    #[serde(default)]
    pub project_ids: Vec<String>,
    pub permission: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlAuthorizeResponse {
    pub authorized: bool,
    pub policy_epoch: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilitiesQuery {
    pub org: Id,
    pub project: Id,
    pub permission: Permission,
    pub elevation: Option<Id>,
    pub source: Option<Id>,
}

/// Result of issuing or rotating a browser session cookie + CSRF token.
#[derive(Clone, Debug)]
pub struct SessionIssueResponse {
    pub session_cookie_value: String,
    pub max_age_secs: u64,
    pub view: SessionView,
}

fn nanos_str_to_unix_secs_str(raw: &str) -> String {
    match sp_model::parse_canonical_u64(raw) {
        Ok(ns) => sp_model::format_canonical_u64(ns / 1_000_000_000),
        Err(_) => "0".to_owned(),
    }
}

/// Public session state returned by `GET /api/v1/session`, `/login`, `/bootstrap`, `/reauthenticate`.
/// Never contains the raw session cookie secret.
///
/// Serializes both canonical Rust fields (`session_id`, `user_id`, `csrf_token`, `expires_at_ns`,
/// `is_instance_admin`, `restore`) and console UI fields (`csrf`, `user`, `expires` in unix
/// seconds) so unchanged console builds work out of the box.
#[derive(Clone, Debug, Deserialize)]
pub struct SessionView {
    pub session_id: String,
    pub user_id: String,
    pub csrf_token: String,
    pub expires_at_ns: String,
    pub is_instance_admin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<RestorePendingView>,
}

impl Serialize for SessionView {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let expires = nanos_str_to_unix_secs_str(&self.expires_at_ns);
        let len = if self.restore.is_some() { 9 } else { 8 };
        let mut s = serializer.serialize_struct("SessionView", len)?;
        s.serialize_field("session_id", &self.session_id)?;
        s.serialize_field("user_id", &self.user_id)?;
        s.serialize_field("csrf_token", &self.csrf_token)?;
        s.serialize_field("expires_at_ns", &self.expires_at_ns)?;
        s.serialize_field("is_instance_admin", &self.is_instance_admin)?;
        s.serialize_field("csrf", &self.csrf_token)?;
        s.serialize_field("user", &self.user_id)?;
        s.serialize_field("expires", &expires)?;
        if let Some(ref restore) = self.restore {
            s.serialize_field("restore", restore)?;
        }
        s.end()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestorePendingView {
    pub pending: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TotpStartResponse {
    pub secret: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TotpConfirmResponse {
    pub recovery_codes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ElevationResponse {
    pub audit_id: String,
    pub orgs: Vec<String>,
    pub expires_at_ns: String,
}

impl Serialize for ElevationResponse {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let expires = nanos_str_to_unix_secs_str(&self.expires_at_ns);
        let mut s = serializer.serialize_struct("ElevationResponse", 5)?;
        s.serialize_field("audit_id", &self.audit_id)?;
        s.serialize_field("id", &self.audit_id)?;
        s.serialize_field("orgs", &self.orgs)?;
        s.serialize_field("expires_at_ns", &self.expires_at_ns)?;
        s.serialize_field("expires", &expires)?;
        s.end()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcStartResponse {
    pub url: String,
}

/// Authentication, session, OIDC, elevation, token, restore, and capabilities seam.
pub trait AuthBackend: Send + Sync {
    fn authenticate_session<'a>(
        &'a self,
        raw_session_token: &'a str,
    ) -> BoxFuture<'a, Result<CallerIdentity, HttpFault>>;

    fn verify_csrf<'a>(
        &'a self,
        raw_session_token: &'a str,
        csrf_token: &'a str,
    ) -> BoxFuture<'a, Result<(), HttpFault>>;

    fn authenticate_server_token<'a>(
        &'a self,
        raw_bearer_token: &'a str,
    ) -> BoxFuture<'a, Result<CallerIdentity, HttpFault>>;

    fn authorize<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        org: Id,
        projects: &'a [Id],
        permission: Permission,
    ) -> BoxFuture<'a, Result<Scope, HttpFault>>;

    fn revalidate<'a>(&'a self, scope: &'a Scope) -> BoxFuture<'a, Result<(), HttpFault>>;

    fn org_delete_generation(&self, org: Id) -> BoxFuture<'_, Result<u64, HttpFault>>;

    fn resolve_elevated_scope<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        elevation_id: Id,
        org: Id,
        projects: &'a [Id],
    ) -> BoxFuture<'a, Result<Scope, HttpFault>>;

    fn commit_elevated_read<'a>(
        &'a self,
        scope: &'a Scope,
        action: &'a str,
        projects: &'a [Id],
        request_id: Id,
    ) -> BoxFuture<'a, Result<(), HttpFault>>;

    fn bootstrap(
        &self,
        ctx: AuthContext,
        req: BootstrapRequest,
    ) -> BoxFuture<'_, Result<SessionIssueResponse, HttpFault>>;

    fn login(
        &self,
        ctx: AuthContext,
        req: LoginRequest,
    ) -> BoxFuture<'_, Result<SessionIssueResponse, HttpFault>>;

    fn get_session<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<SessionView, HttpFault>>;

    fn logout<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        raw_session_token: &'a str,
    ) -> BoxFuture<'a, Result<(), HttpFault>>;

    fn reauthenticate<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        raw_session_token: &'a str,
        req: ReauthRequest,
    ) -> BoxFuture<'a, Result<SessionIssueResponse, HttpFault>>;

    fn totp_start<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<TotpStartResponse, HttpFault>>;

    fn totp_confirm<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: TotpConfirmRequest,
    ) -> BoxFuture<'a, Result<TotpConfirmResponse, HttpFault>>;

    fn elevate<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ElevationRequest,
    ) -> BoxFuture<'a, Result<ElevationResponse, HttpFault>>;

    fn oidc_start<'a>(
        &'a self,
        ctx: AuthContext,
        req: OidcStartRequest,
        browser_binding: &'a str,
    ) -> BoxFuture<'a, Result<OidcStartResponse, HttpFault>>;

    fn oidc_callback<'a>(
        &'a self,
        ctx: AuthContext,
        state: &'a str,
        code: &'a str,
        browser_binding: &'a str,
    ) -> BoxFuture<'a, Result<SessionIssueResponse, HttpFault>>;

    fn issue_token<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: TokenIssueRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn revoke_token<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: TokenRevokeRequest,
    ) -> BoxFuture<'a, Result<(), HttpFault>>;

    fn list_tokens<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: TokenListRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn restore_items<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn restore_reconcile<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: RestoreReconcileRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn control_authorize<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: ControlAuthorizeRequest,
    ) -> BoxFuture<'a, Result<ControlAuthorizeResponse, HttpFault>>;

    fn capabilities<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: CapabilitiesQuery,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;
}

// ---------------------------------------------------------------------------
// Admin & Deletion DTOs and Trait (`C11-1`, `O47-1`)
// ---------------------------------------------------------------------------

/// Allowlisted admin control command kinds (`C11-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminCommandKind {
    CreateOrg,
    CreateProject,
    CreateUser,
    #[serde(alias = "team")]
    CreateTeam,
    UpdateTeam,
    #[serde(alias = "membership")]
    AddMember,
    RemoveMember,
    OrgAdmin,
    #[serde(alias = "grant")]
    GrantPermission,
    RevokePermission,
    GrantSourceReader,
    RevokeSourceReader,
    #[serde(alias = "source_policy")]
    SetSourcePolicy,
    #[serde(alias = "sso")]
    ConfigureSso,
    #[serde(alias = "destination")]
    ConfigureDestination,
    SetRetention,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminCommandRequest {
    pub command_id: String,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub expected_epoch: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
    pub kind: AdminCommandKind,
    pub payload: serde_json::Value,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdminCommandResponse {
    pub revision: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_ids: Vec<String>,
}

/// Closed admin read selectors (`C11-1`: never arbitrary database predicates).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminReadKind {
    #[serde(alias = "organizations", alias = "organization")]
    Orgs,
    Projects,
    #[serde(alias = "team")]
    Teams,
    Members,
    Grants,
    #[serde(alias = "source")]
    Sources,
    #[serde(alias = "source_policy")]
    SourcePolicies,
    #[serde(alias = "sso")]
    SsoProviders,
    #[serde(alias = "destination")]
    Destinations,
    Retention,
    Audit,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminReadRequest {
    #[serde(default)]
    pub org_id: Option<String>,
    pub kind: AdminReadKind,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletionMode {
    RetireOrg,
    RetireProject,
    HistoricalRange,
    Entity,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletionCreateRequest {
    pub command_id: String,
    pub expected_revision: String,
    pub mode: DeletionMode,
    pub org_id: String,
    #[serde(default)]
    pub project_ids: Vec<String>,
    #[serde(default)]
    pub signals: Vec<String>,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
    #[serde(default)]
    pub entity_ids: Vec<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeletionResumeRequest {
    pub org_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldCreateRequest {
    pub command_id: String,
    pub expected_revision: String,
    pub org_id: String,
    #[serde(default)]
    pub project_ids: Vec<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoldReleaseRequest {
    pub org_id: String,
    pub expected_revision: String,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractIndexesRequest {
    pub org_id: String,
    pub reason: String,
}

/// Scoped lifecycle operation phase view (`C11-1`, `C11-2`).
///
/// Includes optional `SourceFenceView`-compatible fields (`operation`, `source`, `org`) alongside
/// canonical fields so both canonical API clients and the unchanged Web Console settings UI work.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LifecycleOperationView {
    pub id: String,
    pub kind: String,
    pub phase: String,
    pub generation: String,
    pub progress: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_deadline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_deadline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_barriers: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_groups: Option<u32>,
}

/// Administration, deletions, legal holds, scrape status, and upgrade seam.
pub trait AdminBackend: Send + Sync {
    fn admin_command<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: AdminCommandRequest,
    ) -> BoxFuture<'a, Result<AdminCommandResponse, HttpFault>>;

    fn admin_read<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: AdminReadRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn create_deletion<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: DeletionCreateRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>>;

    fn resume_deletion<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        operation_id: Id,
        req: DeletionResumeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>>;

    fn create_hold<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: HoldCreateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn release_hold<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        hold_id: Id,
        req: HoldReleaseRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn scrape_targets<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn upgrade_contract_indexes<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ContractIndexesRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;
}

// ---------------------------------------------------------------------------
// Ingest, Sources, Quotas, Operations, and Input Adapters Seam
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterKind {
    PrometheusWrite,
    LokiPush,
    Conditions,
}

/// Successful `POST /ingest/v1/batches` response carrying receipt metadata for response headers.
#[derive(Clone, Debug)]
pub struct IngestBatchResponse {
    pub batch_id: Id,
    pub cursor: Cursor,
    pub body: serde_json::Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceOnboardRequest {
    pub command_id: String,
    pub org: String,
    pub project: String,
    pub source: String,
    #[serde(default)]
    pub browser: bool,
    #[serde(default)]
    pub origins: Vec<String>,
    pub expires_ns: String,
    pub policy: serde_json::Value,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePolicyChangeRequest {
    pub command_id: String,
    pub source: String,
    pub expected_revision: String,
    pub policy: serde_json::Value,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRevokeRequest {
    pub source: String,
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaChangeRequest {
    pub command_id: String,
    pub expected_revision: String,
    pub org: String,
    #[serde(default)]
    pub project: Option<String>,
    pub max_bytes: String,
    pub max_series: String,
    pub reason: String,
}

/// Ingestion, source onboarding/policy/revocation, quotas, operations, and input adapters seam.
pub trait IngestBackend: Send + Sync {
    fn allows_browser_origin<'a>(
        &'a self,
        origin: &'a str,
    ) -> BoxFuture<'a, Result<bool, HttpFault>>;

    fn admit_batch(
        &self,
        ctx: AuthContext,
        auth: IngestAuthHeader,
        content_encoding: Option<String>,
        body: Bytes,
    ) -> BoxFuture<'_, Result<IngestBatchResponse, HttpFault>>;

    fn lookup_receipt(
        &self,
        ctx: AuthContext,
        auth: IngestAuthHeader,
        body: Bytes,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>>;

    fn source_policy(
        &self,
        ctx: AuthContext,
        auth: IngestAuthHeader,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>>;

    fn onboard_source<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: SourceOnboardRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn change_source_policy<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: SourcePolicyChangeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>>;

    fn revoke_source<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: SourceRevokeRequest,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>>;

    fn set_quota<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: QuotaChangeRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn get_operation<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        id: Id,
        org: Option<Id>,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>>;

    fn ingest_adapter(
        &self,
        ctx: AuthContext,
        adapter: AdapterKind,
        auth: IngestAuthHeader,
        content_type: Option<String>,
        content_encoding: Option<String>,
        body: Bytes,
    ) -> BoxFuture<'_, Result<serde_json::Value, HttpFault>>;
}

// ---------------------------------------------------------------------------
// Live SSE Feed Seam (`C05-10`, `C06-3`, `R-25`)
// ---------------------------------------------------------------------------

fn default_log_signal() -> String {
    "log".to_owned()
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveTicketRequest {
    pub org: String,
    pub projects: Vec<String>,
    #[serde(default = "default_log_signal")]
    pub signal: String,
    #[serde(default)]
    pub permission: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub selectors: Vec<serde_json::Value>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub feature_set: Option<String>,
    #[serde(default)]
    pub expression: Option<String>,
    #[serde(default)]
    pub budget: Option<serde_json::Value>,
    #[serde(default)]
    pub resume_stream_id: Option<String>,
    #[serde(default)]
    pub after: Vec<CursorDto>,
    /// Explicitly rejected if set: live streams forbid elevated scopes (`O64-1`).
    #[serde(default)]
    pub elevation: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct LiveTicketResponse {
    pub ticket: String,
    pub expires_at_ns: String,
}

impl Serialize for LiveTicketResponse {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("LiveTicketResponse", 3)?;
        s.serialize_field("ticket", &self.ticket)?;
        s.serialize_field("expires_at", &self.expires_at_ns)?;
        s.serialize_field("expires_at_ns", &self.expires_at_ns)?;
        s.end()
    }
}

/// Items yielded by a pull-only [`LiveFeedStream`] (`C05-10`, `C06-3`).
#[derive(Clone, Debug, PartialEq)]
pub enum LiveFeedItem {
    Row {
        watermark: Vec<CursorDto>,
        row: serde_json::Value,
    },
    Watermark {
        watermarks: Vec<CursorDto>,
    },
    Gap {
        group: Id,
        from: u64,
        to: u64,
        lag_commits: u64,
        lag_age_ms: u64,
    },
    Stale {
        shards: Vec<String>,
        detail: &'static str,
    },
    Revoked {
        reason: &'static str,
    },
    Error {
        code: &'static str,
        detail: &'static str,
    },
    /// Pre-formatted typed C06 live event frame (`open`, `record`, `gap`, `heartbeat`, `revoke`, `error`).
    Raw {
        seq: Option<u64>,
        event: &'static str,
        payload: serde_json::Value,
        terminal: bool,
    },
}

/// Pull-only live stream driven by the HTTP SSE layer at least every 5 s (`C05-10`, `R-25`).
pub trait LiveFeedStream: Send {
    /// Polls for the next item within `ctx`'s deadline.
    ///
    /// Returning `Err(Fault)` with `Code::Timeout` means the poll slice elapsed with no new item
    /// (the SSE driver immediately loops and re-polls / emits heartbeat, ensuring scope
    /// revalidation runs at least every 5 s even on an idle stream!).
    fn next_item<'a>(
        &'a mut self,
        ctx: &'a Ctx,
    ) -> BoxFuture<'a, Result<Option<LiveFeedItem>, Fault>>;

    /// Revalidates scope/policy/delete generation before emitting each chunk (`C06-3`).
    fn revalidate(&mut self) -> BoxFuture<'_, Result<(), Fault>>;

    /// Returns `true` when this stream owns its own 60 s replay buffer and sequence numbers
    /// (e.g. `resume_stream_id` retained LogQL live stream).
    fn manages_own_replay(&self) -> bool {
        false
    }
}

/// Closure used by [`StorageFeedAdapter`] to revalidate scope/epoch/delete generation per chunk (`C06-3`).
pub type FeedRevalidator = Arc<dyn Fn() -> Result<(), Fault> + Send + Sync>;

/// Bridges a real [`sp_storage::live::Feed`] directly into [`LiveFeedStream`] (`C05-10`, `R-25`).
///
/// Runs blocking [`Feed::next_item`] calls on `tokio::task::spawn_blocking` so idle SSE streams
/// never stall Tokio worker threads, and revalidates buffered multi-row pages before every chunk
/// when configured via [`StorageFeedAdapter::with_revalidator`].
pub struct StorageFeedAdapter {
    feed: Arc<std::sync::Mutex<Feed>>,
    pending_rows: std::collections::VecDeque<LiveFeedItem>,
    revalidator: Option<FeedRevalidator>,
}

impl StorageFeedAdapter {
    /// Wraps a storage [`Feed`] for non-blocking SSE delivery.
    pub fn new(feed: Feed) -> Self {
        Self {
            feed: Arc::new(std::sync::Mutex::new(feed)),
            pending_rows: std::collections::VecDeque::new(),
            revalidator: None,
        }
    }

    /// Wraps a storage [`Feed`] with a per-chunk scope/epoch revalidator (`C06-3`, `C05-10`).
    pub fn with_revalidator(feed: Feed, revalidator: FeedRevalidator) -> Self {
        Self {
            feed: Arc::new(std::sync::Mutex::new(feed)),
            pending_rows: std::collections::VecDeque::new(),
            revalidator: Some(revalidator),
        }
    }
}

impl LiveFeedStream for StorageFeedAdapter {
    fn next_item<'a>(
        &'a mut self,
        ctx: &'a Ctx,
    ) -> BoxFuture<'a, Result<Option<LiveFeedItem>, Fault>> {
        Box::pin(async move {
            if let Some(item) = self.pending_rows.pop_front() {
                if let Some(ref rev) = self.revalidator
                    && let Err(fault) = rev()
                {
                    self.pending_rows.clear();
                    return if matches!(
                        fault.code(),
                        sp_model::Code::Forbidden
                            | sp_model::Code::Unauthenticated
                            | sp_model::Code::NotFound
                    ) {
                        Ok(Some(LiveFeedItem::Revoked {
                            reason: "authority_revoked",
                        }))
                    } else {
                        Err(fault)
                    };
                }
                return Ok(Some(item));
            }

            let feed_arc = self.feed.clone();
            let ctx_owned = ctx.clone();
            let joined =
                tokio::task::spawn_blocking(move || -> Result<Vec<LiveFeedItem>, Fault> {
                    let mut guard = feed_arc
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    match guard.next_item(&ctx_owned)? {
                        None => Ok(Vec::new()),
                        Some(FeedItem::Revoked) => Ok(vec![LiveFeedItem::Revoked {
                            reason: "authority_revoked",
                        }]),
                        Some(FeedItem::Stale(fault)) => Ok(vec![LiveFeedItem::Stale {
                            shards: Vec::new(),
                            detail: fault.detail(),
                        }]),
                        Some(FeedItem::Gap(gap)) => Ok(vec![LiveFeedItem::Gap {
                            group: gap.group,
                            from: gap.from,
                            to: gap.to,
                            lag_commits: gap.progress.lag_commits,
                            lag_age_ms: u64::try_from(gap.progress.lag_age.as_millis())
                                .unwrap_or(u64::MAX),
                        }]),
                        Some(FeedItem::Rows(cp)) => {
                            let wm = vec![CursorDto::from(cp.through)];
                            let row_ids = cp.page.row_ids();
                            let times = cp.page.times();
                            let mut out = Vec::with_capacity(row_ids.len().max(1));
                            for (idx, row_id) in row_ids.iter().enumerate() {
                                let observed_at = times.get(idx).copied().unwrap_or(0);
                                let val = serde_json::json!({
                                    "cursor": CursorDto::from(row_id.cursor),
                                    "ordinal": row_id.ordinal,
                                    "observed_at_ns": sp_model::format_canonical_i64(observed_at),
                                });
                                out.push(LiveFeedItem::Row {
                                    watermark: wm.clone(),
                                    row: val,
                                });
                            }
                            if out.is_empty() {
                                out.push(LiveFeedItem::Watermark { watermarks: wm });
                            }
                            Ok(out)
                        }
                    }
                })
                .await
                .map_err(|_| Fault::from(Cause::FailedClosed))?;

            let mut items = joined?;
            if items.is_empty() {
                return Ok(None);
            }
            let first = items.remove(0);
            self.pending_rows.extend(items);
            Ok(Some(first))
        })
    }

    fn revalidate(&mut self) -> BoxFuture<'_, Result<(), Fault>> {
        Box::pin(async move {
            if let Some(ref rev) = self.revalidator
                && let Err(fault) = rev()
            {
                self.pending_rows.clear();
                return Err(fault);
            }
            Ok(())
        })
    }
}

/// Live ticket and stream backend seam (`POST /api/v1/live-tickets`, `GET /api/v1/live`).
pub trait LiveBackend: Send + Sync {
    fn create_ticket<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        session_digest: &'a str,
        req: LiveTicketRequest,
    ) -> BoxFuture<'a, Result<LiveTicketResponse, HttpFault>>;

    fn open_feed<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        session_digest: &'a str,
        ticket: Id,
        last_event_id: Option<u64>,
    ) -> BoxFuture<'a, Result<Box<dyn LiveFeedStream>, HttpFault>>;
}

// ---------------------------------------------------------------------------
// Phase 4 Query & Rules Seams (`C06-2`, `D8-6`, `O64-1`, `R-48`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryRequest {
    pub org: String,
    pub projects: Vec<String>,
    #[serde(default)]
    pub permission: Option<String>,
    #[serde(default)]
    pub elevation: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    pub language: String,
    pub profile: String,
    pub expression: String,
    #[serde(default)]
    pub evaluation: Option<serde_json::Value>,
    #[serde(default)]
    pub feature_set: Option<String>,
    #[serde(default)]
    pub budget: Option<serde_json::Value>,
    #[serde(default)]
    pub min_cursors: Vec<CursorDto>,
    #[serde(default)]
    pub allow_partial: bool,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub log_limit: Option<String>,
    #[serde(default)]
    pub log_order: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Partial,
    Stale,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryProjectResult {
    pub project_id: String,
    pub value: serde_json::Value,
    #[serde(default)]
    pub diagnostics: Vec<serde_json::Value>,
    #[serde(default)]
    pub watermarks: Vec<CursorDto>,
    pub completeness: Completeness,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_shards: Vec<String>,
    pub stats: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryResponse {
    pub projects: Vec<QueryProjectResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryFormatRequest {
    pub org: String,
    pub projects: Vec<String>,
    #[serde(default)]
    pub permission: Option<String>,
    #[serde(default)]
    pub elevation: Option<String>,
    pub language: String,
    pub profile: String,
    #[serde(default)]
    pub feature_set: Option<String>,
    pub expression: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    pub org: String,
    pub projects: Vec<String>,
    #[serde(default)]
    pub permission: Option<String>,
    #[serde(default)]
    pub elevation: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    pub signal: String,
    pub kind: String,
    #[serde(default)]
    pub field: Option<String>,
    #[serde(default)]
    pub matchers: Vec<serde_json::Value>,
    #[serde(default)]
    pub time: Option<serde_json::Value>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub min_cursors: Vec<CursorDto>,
    #[serde(default)]
    pub allow_partial: bool,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub feature_set: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiscoverResponse {
    pub items: Vec<String>,
    #[serde(default)]
    pub more: bool,
    pub completeness: Completeness,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_shards: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freshness: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExemplarsRequest {
    pub org: String,
    pub projects: Vec<String>,
    #[serde(default)]
    pub permission: Option<String>,
    #[serde(default)]
    pub elevation: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub feature_set: Option<String>,
    pub expression: String,
    #[serde(default)]
    pub window: Option<serde_json::Value>,
    #[serde(default)]
    pub start: Option<String>,
    #[serde(default)]
    pub end: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub min_cursors: Vec<CursorDto>,
    #[serde(default)]
    pub allow_partial: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedViewsRequest {
    pub org: String,
    pub project: String,
    #[serde(alias = "operation")]
    pub action: String,
    #[serde(default)]
    pub command_id: Option<String>,
    #[serde(default, alias = "id")]
    pub view_id: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub feature_set: Option<String>,
    #[serde(default, alias = "expression")]
    pub query: Option<String>,
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub step_seconds: Option<String>,
    #[serde(default)]
    pub allow_partial: bool,
    #[serde(default)]
    pub log_limit: Option<String>,
    #[serde(default)]
    pub log_order: Option<String>,
    #[serde(default)]
    pub explicit_save: bool,
}

/// Phase 4 Query seam (`R-48`). Default implementation returns typed `Unsupported`.
pub trait QueryBackend: Send + Sync {
    fn query<'a>(
        &'a self,
        scope: &'a Scope,
        req: QueryRequest,
        cursor: Option<VerifiedCursor>,
    ) -> BoxFuture<'a, Result<QueryResponse, HttpFault>>;

    fn format<'a>(
        &'a self,
        scope: &'a Scope,
        req: QueryFormatRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn discover<'a>(
        &'a self,
        scope: &'a Scope,
        req: DiscoverRequest,
        cursor: Option<VerifiedCursor>,
    ) -> BoxFuture<'a, Result<DiscoverResponse, HttpFault>>;

    fn exemplars<'a>(
        &'a self,
        scope: &'a Scope,
        req: ExemplarsRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn profiles<'a>(
        &'a self,
        caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn saved_views<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: SavedViewsRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;
}

/// Default Phase 3 stub for [`QueryBackend`] returning typed `Unsupported` (`R-48`).
#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedQueryBackend;

impl QueryBackend for UnsupportedQueryBackend {
    fn query<'a>(
        &'a self,
        _scope: &'a Scope,
        _req: QueryRequest,
        _cursor: Option<VerifiedCursor>,
    ) -> BoxFuture<'a, Result<QueryResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn format<'a>(
        &'a self,
        _scope: &'a Scope,
        _req: QueryFormatRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn discover<'a>(
        &'a self,
        _scope: &'a Scope,
        _req: DiscoverRequest,
        _cursor: Option<VerifiedCursor>,
    ) -> BoxFuture<'a, Result<DiscoverResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn exemplars<'a>(
        &'a self,
        _scope: &'a Scope,
        _req: ExemplarsRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn profiles<'a>(
        &'a self,
        _caller: &'a CallerIdentity,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn saved_views<'a>(
        &'a self,
        _caller: &'a CallerIdentity,
        _req: SavedViewsRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
}

/// Closed typed Phase 4 Rules request envelope (`R-48`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesRequest {
    pub org: String,
    #[serde(default, alias = "project_id")]
    pub project: Option<String>,
    #[serde(alias = "operation")]
    pub action: String,
    #[serde(default)]
    pub command_id: Option<String>,
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub rule: Option<serde_json::Value>,
    #[serde(default)]
    pub replay: Option<serde_json::Value>,
    #[serde(default)]
    pub payload: serde_json::Value,
}

/// Phase 4 Rules seam (`R-48`). Default implementation returns typed `Unsupported`.
pub trait RulesBackend: Send + Sync {
    fn handle_rules<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: RulesRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedRulesBackend;

impl RulesBackend for UnsupportedRulesBackend {
    fn handle_rules<'a>(
        &'a self,
        _ctx: AuthContext,
        _caller: &'a CallerIdentity,
        _req: RulesRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
}

// ---------------------------------------------------------------------------
// Phase 5 Workflow, Artifacts, and Console Seams (`C11-2`, `O13-1`, `R-48`)
// ---------------------------------------------------------------------------

/// Pull-based streaming chunk iterator used for artifact downloads (`P-artifacts-3`),
/// NDJSON replay streaming (`P-replay-6`), and NDJSON export downloads (`D4-7`).
///
/// Implementations revalidate scope, policy epoch, and delete generation BEFORE EVERY chunk
/// release and return `Err(HttpFault)` on mid-stream revocation/deletion/corruption so the HTTP
/// transfer aborts cleanly rather than terminating as a valid EOF.
pub trait ByteChunkStream: Send {
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, HttpFault>>;
}

/// Response returned by `POST /api/v1/replays/stream` (`P-replay-6`).
pub enum ReplayStreamResponse {
    /// Answer to `{ probe: true }` revalidating access without transferring replay chunks.
    ProbeOk(serde_json::Value),
    /// Streaming `application/x-ndjson` body yielding per-chunk revalidated replay lines.
    Ndjson(Box<dyn ByteChunkStream>),
}

/// Closed typed workflow/investigation/action/policy/export request DTOs (`C11-2`, `R-48`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvestigateRequest {
    pub org: String,
    #[serde(default)]
    pub projects: Vec<String>,
    pub kind: String,
    #[serde(default, alias = "target")]
    pub target_id: Option<String>,
    #[serde(default)]
    pub window: Option<serde_json::Value>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRequest {
    pub command_id: String,
    pub expected_version: String,
    pub org: String,
    #[serde(alias = "project")]
    pub project_id: String,
    pub entity_kind: String,
    pub target_id: String,
    pub kind: String,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub until_ns: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub resolution_frontier: Vec<String>,
    #[serde(default)]
    pub fixed_descendants: Vec<String>,
    #[serde(default)]
    pub link: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyMutationRequest {
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub command_id: String,
    #[serde(default)]
    pub expected_revision: String,
    pub org: String,
    #[serde(default, alias = "project_id")]
    pub project: Option<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub notification: Option<serde_json::Value>,
    #[serde(default)]
    pub retention: Option<serde_json::Value>,
    #[serde(default)]
    pub change: Option<serde_json::Value>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRequest {
    pub org: String,
    pub project: String,
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default, alias = "id")]
    pub export_id: Option<String>,
    #[serde(default)]
    pub signal: Option<String>,
    #[serde(default)]
    pub start_ns: Option<String>,
    #[serde(default)]
    pub end_ns: Option<String>,
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub selector: serde_json::Value,
}

/// Closed typed request for secondary workflow & console routes (`incidents/*`, `queue`,
/// `destinations`, `jobs/*`, `evidence/*`, `releases/*`, `traces/view`, `replays/*`,
/// `profiles/*`, `directory/*`, `services/red`, `issues/*`, `events/webhooks`, `gitlab/*`,
/// `cutover`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedEntityRequest {
    pub org: String,
    #[serde(default, alias = "project_id")]
    pub project: Option<String>,
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default, alias = "target_id", alias = "incident_id")]
    pub id: Option<String>,
    #[serde(default, alias = "op", alias = "operation")]
    pub action: Option<String>,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub after: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub window: Option<serde_json::Value>,
    #[serde(default, alias = "job_id")]
    pub job: Option<String>,
    #[serde(default)]
    pub run: Option<String>,
    #[serde(default)]
    pub runs_limit: Option<u32>,
    #[serde(default)]
    pub attempt: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub build: Option<String>,
    #[serde(default)]
    pub frames: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    pub include_sources: Option<bool>,
    #[serde(default)]
    pub release: Option<serde_json::Value>,
    #[serde(default)]
    pub compare: Vec<String>,
    #[serde(default)]
    pub issue: Option<String>,
    #[serde(default)]
    pub occurrence: Option<String>,
    #[serde(default)]
    pub trace: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub max_samples: Option<u32>,
    #[serde(default)]
    pub replay: Option<String>,
    #[serde(default)]
    pub probe: Option<bool>,
    #[serde(default)]
    pub from: Option<serde_json::Value>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub step_seconds: Option<u64>,
    #[serde(default)]
    pub deployed_at: Option<String>,
    #[serde(default)]
    pub deployed_after: Option<String>,
    #[serde(default)]
    pub has_regressions: Option<bool>,
    #[serde(default)]
    pub workflow: Option<Vec<String>>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub regressed: Option<bool>,
    #[serde(default)]
    pub last_seen_after: Option<String>,
    #[serde(default)]
    pub last_seen_before: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub command_id: Option<String>,
    #[serde(default)]
    pub expected_version: Option<String>,
    #[serde(default)]
    pub expected_epoch: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub endpoint: Option<serde_json::Value>,
    #[serde(default)]
    pub entity: Option<serde_json::Value>,
    #[serde(default)]
    pub connection: Option<serde_json::Value>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub labels: Option<Vec<String>>,
    #[serde(default)]
    pub destination: Option<serde_json::Value>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub build_id: Option<String>,
    #[serde(default)]
    pub build_time_ns: Option<String>,
    #[serde(default)]
    pub commit_sha: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub timezone: Option<String>,
    #[serde(default)]
    pub schedule: Option<serde_json::Value>,
    #[serde(default)]
    pub cron: Option<String>,
    #[serde(default)]
    pub grace_ns: Option<String>,
    #[serde(default)]
    pub timeout_ns: Option<String>,
    #[serde(default)]
    pub overlap: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub observer: Option<String>,
    #[serde(default, alias = "observed_ns")]
    pub observed_at_ns: Option<String>,
    #[serde(default)]
    pub complete_through_ns: Option<String>,
    #[serde(default)]
    pub healthy: Option<bool>,
    #[serde(default)]
    pub definition: Option<serde_json::Value>,
}

/// Phase 5 Workflow seam (`R-48`).
pub trait WorkflowBackend: Send + Sync {
    fn investigate<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: InvestigateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn action<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ActionRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn policies<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: PolicyMutationRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn exports<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        req: ExportRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    fn lifecycle_operation<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        operation_id: Id,
        org: Option<Id>,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>>;

    fn handle_workflow_route<'a>(
        &'a self,
        ctx: AuthContext,
        route: &'static str,
        caller: &'a CallerIdentity,
        req: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;

    /// Streaming NDJSON replay handler (`POST /api/v1/replays/stream`, `P-replay-6`).
    fn stream_replay<'a>(
        &'a self,
        _ctx: AuthContext,
        _caller: &'a CallerIdentity,
        _req: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<ReplayStreamResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    /// Streaming NDJSON export download handler (`POST /api/v1/exports {operation: download}`, `D4-7`).
    fn download_export<'a>(
        &'a self,
        _ctx: AuthContext,
        _caller: &'a CallerIdentity,
        _req: ExportRequest,
    ) -> BoxFuture<'a, Result<Box<dyn ByteChunkStream>, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedWorkflowBackend;

impl WorkflowBackend for UnsupportedWorkflowBackend {
    fn investigate<'a>(
        &'a self,
        _caller: &'a CallerIdentity,
        _req: InvestigateRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn action<'a>(
        &'a self,
        _ctx: AuthContext,
        _caller: &'a CallerIdentity,
        _req: ActionRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn policies<'a>(
        &'a self,
        _ctx: AuthContext,
        _caller: &'a CallerIdentity,
        _req: PolicyMutationRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn exports<'a>(
        &'a self,
        _ctx: AuthContext,
        _caller: &'a CallerIdentity,
        _req: ExportRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn lifecycle_operation<'a>(
        &'a self,
        _caller: &'a CallerIdentity,
        _operation_id: Id,
        _org: Option<Id>,
    ) -> BoxFuture<'a, Result<LifecycleOperationView, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn handle_workflow_route<'a>(
        &'a self,
        _ctx: AuthContext,
        _route: &'static str,
        _caller: &'a CallerIdentity,
        _req: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
}

/// Closed JSON artifact read request (`C11`: `{operation: read|sources, org, project, id}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactReadOp {
    Read,
    Sources,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactReadRequest {
    pub operation: ArtifactReadOp,
    pub org: String,
    pub project: String,
    pub id: String,
}

/// Streaming response returned by [`ArtifactsBackend::read_artifact`] (`P-artifacts-3`).
pub struct ArtifactDownloadResponse {
    pub content_type: String,
    pub content_length: u64,
    pub etag: String,
    pub content_disposition: String,
    pub stream: Box<dyn ByteChunkStream>,
}

/// Phase 5 Artifacts seam (`POST /api/v1/artifacts`, `R-48`).
pub trait ArtifactsBackend: Send + Sync {
    fn read_artifact<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: ArtifactReadRequest,
    ) -> BoxFuture<'a, Result<ArtifactDownloadResponse, HttpFault>>;

    fn upload_artifact<'a>(
        &'a self,
        ctx: AuthContext,
        caller: &'a CallerIdentity,
        content_type: String,
        body: Bytes,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedArtifactsBackend;

impl ArtifactsBackend for UnsupportedArtifactsBackend {
    fn read_artifact<'a>(
        &'a self,
        _caller: &'a CallerIdentity,
        _req: ArtifactReadRequest,
    ) -> BoxFuture<'a, Result<ArtifactDownloadResponse, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }

    fn upload_artifact<'a>(
        &'a self,
        _ctx: AuthContext,
        _caller: &'a CallerIdentity,
        _content_type: String,
        _body: Bytes,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
}

/// Phase 5 Console read/list/directory/markdown/integration seam (`R-48`).
pub trait ConsoleBackend: Send + Sync {
    fn handle_console_route<'a>(
        &'a self,
        ctx: AuthContext,
        route: &'static str,
        caller: &'a CallerIdentity,
        req: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedConsoleBackend;

impl ConsoleBackend for UnsupportedConsoleBackend {
    fn handle_console_route<'a>(
        &'a self,
        _ctx: AuthContext,
        _route: &'static str,
        _caller: &'a CallerIdentity,
        _req: ScopedEntityRequest,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async { Err(HttpFault::from(Cause::Unsupported)) })
    }
}

/// System wall/monotonic clock for production HTTP handlers (tests may inject `SimClock`).
pub struct SystemClock {
    start: std::time::Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            start: std::time::Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_wall(&self) -> Wall {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u64, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        Wall::from_nanos(nanos)
    }

    fn now_mono(&self) -> sp_sim::Mono {
        let nanos = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        sp_sim::Mono::from_nanos(nanos)
    }
}

/// Bundle of all trait-object backends mounted behind the Soundpost HTTPS API server.
pub struct ApiBackends {
    pub health: Arc<dyn HealthBackend>,
    pub auth: Arc<dyn AuthBackend>,
    pub admin: Arc<dyn AdminBackend>,
    pub ingest: Arc<dyn IngestBackend>,
    pub live: Arc<dyn LiveBackend>,
    pub query: Arc<dyn QueryBackend>,
    pub rules: Arc<dyn RulesBackend>,
    pub workflow: Arc<dyn WorkflowBackend>,
    pub artifacts: Arc<dyn ArtifactsBackend>,
    pub console: Arc<dyn ConsoleBackend>,
}

impl ApiBackends {
    /// Constructs [`ApiBackends`] with Phase 3 backends wired and Phase 4/5 seams defaulting to
    /// typed `Unsupported` (`R-48`).
    pub fn phase3(
        health: Arc<dyn HealthBackend>,
        auth: Arc<dyn AuthBackend>,
        admin: Arc<dyn AdminBackend>,
        ingest: Arc<dyn IngestBackend>,
        live: Arc<dyn LiveBackend>,
    ) -> Self {
        Self {
            health,
            auth,
            admin,
            ingest,
            live,
            query: Arc::new(UnsupportedQueryBackend),
            rules: Arc::new(UnsupportedRulesBackend),
            workflow: Arc::new(UnsupportedWorkflowBackend),
            artifacts: Arc::new(UnsupportedArtifactsBackend),
            console: Arc::new(UnsupportedConsoleBackend),
        }
    }
}
