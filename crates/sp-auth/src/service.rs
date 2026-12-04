// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Narrow injected [`AuthStore`] trait, [`InMemoryAuthStore`], and [`AuthService`] issuing genuine
//! [`Scope`], [`EraseCapability`], and [`MaintenanceCapability`] values.
//!
//! Enforces:
//! - `C01-4`: wrong-scope IDs are indistinguishable from `not_found`.
//! - `C02-4`: cache keys bind `(org, visibility_fingerprint, policy_epoch, delete_generation, ...)`,
//!   compute leases are capped at `<= 5 s`, and revalidation fences revocation/deletion/epoch moves.
//! - `C02-5` / `D4-4`: 15-minute `instance.admin` elevation requires fresh reauth, non-empty reason,
//!   committed audit ID, explicit target org set, and fail-closed per-query durable audit.
//! - `C02-6`: restricted raw reads require `raw.read` plus the named source-reader grant.
//! - `D4-3`: all 13 non-implying permissions, team grants, and write-only public browser keys.
//! - `O1-1`: internal per-org background worker principals (non-issuable from HTTP).
//! - `O93-1`: server tokens never hold `org.admin` or `instance.admin`.
//! - `R10-1`: strict organization isolation.

use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};

use sp_model::{Cause, Fault, Id, InvalidReason, Refusal, Stage};
use sp_sim::{Clock, Mono, Rng, Wall};

use crate::audit::{AuditEntry, AuditLog, AuditOutcome};
use crate::capability::{EraseCapability, MaintenanceCapability};
use crate::elevation::{ELEVATION_MAX_TTL_NS, ElevationRecord, validate_elevation_reason};
use crate::password::{
    MAX_PASSWORD_BYTES, PasswordHash, PasswordParams, RecoveryCodeHash, TotpSecret,
    dummy_verify_password, hash_password, verify_and_consume_recovery_code, verify_password,
    verify_totp,
};
use crate::scope::{Permission, PolicyEpoch, Scope, SourceName, VisibilityFingerprint};
use crate::seal::{EnvelopeKey, SealedEnvelope};
use crate::session::{
    IssuedSession, LoginThrottle, SessionConfig, SessionRecord, ThrottleConfig,
    session_token_digest,
};
use crate::token::{
    BootstrapTokenRecord, PublicBrowserKeyRecord, ServerTokenRecord, TokenDigest, TokenHashKey,
    TokenKind, derive_worker_principal, is_worker_permission_allowed, is_worker_principal,
};

/// Maximum compute lease duration before revalidation is required (`C02-4`).
pub const MAX_COMPUTE_LEASE: Duration = Duration::from_secs(5);
const MAX_COMPUTE_LEASE_NS: u64 = 5 * 1_000_000_000;
const TOTP_AAD_PREFIX: &[u8] = b"soundpost/user-totp/v1:";

type EffectiveEntitlements = (Vec<(Id, Permission)>, Vec<(Id, SourceName)>);

/// A persisted user record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    pub id: Id,
    pub email: String,
    pub password_hash: Option<PasswordHash>,
    pub is_instance_admin: bool,
    pub disabled: bool,
    pub totp_secret: Option<SealedEnvelope>,
    pub last_totp_step: Option<u64>,
    pub recovery_hashes: Vec<RecoveryCodeHash>,
}

/// A project inside one organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectRecord {
    pub id: Id,
    pub retired: bool,
    pub restricted_raw_sources: BTreeSet<SourceName>,
}

/// A team inside one organization granting explicit permissions on explicit projects (`D4-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamRecord {
    pub id: Id,
    pub org_id: Id,
    pub enabled: bool,
    pub members: BTreeSet<Id>,
    pub projects: BTreeSet<Id>,
    pub permissions: BTreeSet<Permission>,
}

/// An organization and its authorization state (`R10-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgRecord {
    pub id: Id,
    pub policy_epoch: PolicyEpoch,
    pub delete_generation: u64,
    pub retired: bool,
    pub projects: BTreeMap<Id, ProjectRecord>,
    pub admins: BTreeSet<Id>,
    pub members: BTreeSet<Id>,
    /// Direct user grants keyed by `(user_id, project_id)`.
    pub direct_grants: BTreeMap<(Id, Id), BTreeSet<Permission>>,
    /// Teams scoped strictly to this organization.
    pub teams: BTreeMap<Id, TeamRecord>,
    /// Named restricted-raw source-reader grants keyed by `(user_id, project_id)` (`C02-6`).
    pub source_reader_grants: BTreeMap<(Id, Id), BTreeSet<SourceName>>,
}

impl OrgRecord {
    pub fn new(id: Id) -> OrgRecord {
        OrgRecord {
            id,
            policy_epoch: PolicyEpoch::new(1),
            delete_generation: 0,
            retired: false,
            projects: BTreeMap::new(),
            admins: BTreeSet::new(),
            members: BTreeSet::new(),
            direct_grants: BTreeMap::new(),
            teams: BTreeMap::new(),
            source_reader_grants: BTreeMap::new(),
        }
    }

    /// Increments the organization's policy epoch on any grant/revocation change (`D4-6`).
    pub fn bump_policy_epoch(&mut self) -> PolicyEpoch {
        self.policy_epoch = PolicyEpoch::new(self.policy_epoch.get().saturating_add(1));
        self.policy_epoch
    }

    /// Increments the organization's delete generation on deletion/retirement (`C02-4`).
    pub fn bump_delete_generation(&mut self) -> u64 {
        self.delete_generation = self.delete_generation.saturating_add(1);
        self.delete_generation
    }

    /// Computes effective permissions held by `user_id` on `project_id` via direct grants and enabled teams.
    pub fn effective_project_permissions(
        &self,
        user_id: Id,
        project_id: Id,
    ) -> BTreeSet<Permission> {
        let mut perms = BTreeSet::new();
        if !self.members.contains(&user_id) {
            return perms;
        }
        if let Some(direct) = self.direct_grants.get(&(user_id, project_id)) {
            perms.extend(direct.iter().copied());
        }
        for team in self.teams.values() {
            if team.enabled
                && team.org_id == self.id
                && team.members.contains(&user_id)
                && team.projects.contains(&project_id)
            {
                perms.extend(team.permissions.iter().copied());
            }
        }
        perms
    }

    /// Computes named restricted-raw source-reader grants held by `user_id` on `project_id`.
    pub fn effective_source_grants(&self, user_id: Id, project_id: Id) -> BTreeSet<SourceName> {
        if !self.members.contains(&user_id) {
            return BTreeSet::new();
        }
        let Some(project) = self.projects.get(&project_id) else {
            return BTreeSet::new();
        };
        self.source_reader_grants
            .get(&(user_id, project_id))
            .map(|names| {
                names
                    .iter()
                    .filter(|n| project.restricted_raw_sources.contains(*n))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Narrow injected persistence seam consumed by [`AuthService`] (`C02-6`).
pub trait AuthStore {
    fn get_user(&self, id: Id) -> Result<Option<UserRecord>, Fault>;
    fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, Fault>;
    fn put_user(&mut self, user: UserRecord) -> Result<(), Fault>;

    fn get_org(&self, org: Id) -> Result<Option<OrgRecord>, Fault>;
    fn put_org(&mut self, org: OrgRecord) -> Result<(), Fault>;

    fn get_session_by_digest(&self, digest: &[u8; 32]) -> Result<Option<SessionRecord>, Fault>;
    fn get_session_by_id(&self, id: Id) -> Result<Option<SessionRecord>, Fault>;
    fn put_session(&mut self, session: SessionRecord) -> Result<(), Fault>;

    fn get_server_token_by_digest(
        &self,
        digest: TokenDigest,
    ) -> Result<Option<ServerTokenRecord>, Fault>;
    fn put_server_token(&mut self, token: ServerTokenRecord) -> Result<(), Fault>;

    fn get_browser_key_by_digest(
        &self,
        digest: TokenDigest,
    ) -> Result<Option<PublicBrowserKeyRecord>, Fault>;
    fn put_browser_key(&mut self, key: PublicBrowserKeyRecord) -> Result<(), Fault>;

    fn get_bootstrap(&self) -> Result<Option<BootstrapTokenRecord>, Fault>;
    fn put_bootstrap(&mut self, bootstrap: BootstrapTokenRecord) -> Result<(), Fault>;

    fn get_elevation(&self, audit_id: Id) -> Result<Option<ElevationRecord>, Fault>;
    fn put_elevation(&mut self, elevation: ElevationRecord) -> Result<(), Fault>;

    #[allow(clippy::too_many_arguments)]
    fn append_audit(
        &mut self,
        org: Option<Id>,
        principal: Id,
        action: &str,
        targets: Vec<Id>,
        reason: &str,
        policy_epoch: PolicyEpoch,
        outcome: AuditOutcome,
        request_id: Id,
        now: Wall,
    ) -> Result<AuditEntry, Fault>;
}

/// Deterministic in-memory implementation of [`AuthStore`] suitable for tests and simulations.
#[derive(Clone, Debug, Default)]
pub struct InMemoryAuthStore {
    pub users: BTreeMap<Id, UserRecord>,
    pub orgs: BTreeMap<Id, OrgRecord>,
    pub sessions_by_id: BTreeMap<Id, SessionRecord>,
    pub session_id_by_digest: BTreeMap<[u8; 32], Id>,
    pub server_tokens: BTreeMap<TokenDigest, ServerTokenRecord>,
    pub browser_keys: BTreeMap<TokenDigest, PublicBrowserKeyRecord>,
    pub bootstrap: Option<BootstrapTokenRecord>,
    pub elevations: BTreeMap<Id, ElevationRecord>,
    pub audit_log: AuditLog,
    /// Test fault-injection switch: when `true`, `append_audit` fails closed with `Unavailable`.
    pub fail_audit_commits: bool,
}

impl InMemoryAuthStore {
    pub fn new() -> InMemoryAuthStore {
        InMemoryAuthStore {
            audit_log: AuditLog::new(),
            ..Default::default()
        }
    }

    /// Sweeps expired sessions, expired elevations past 365-day retention, and audit entries past 365 days (`O47-1`).
    pub fn sweep_expired(&mut self, now: Wall, session_cfg: &SessionConfig) -> usize {
        let mut removed = 0;
        let expired_session_ids: Vec<Id> = self
            .sessions_by_id
            .iter()
            .filter(|(_, s)| s.validate(now, session_cfg).is_err())
            .map(|(&id, _)| id)
            .collect();
        for id in expired_session_ids {
            if let Some(s) = self.sessions_by_id.remove(&id) {
                self.session_id_by_digest.remove(&s.token_digest);
                removed += 1;
            }
        }
        let before_elev = self.elevations.len();
        self.elevations.retain(|_, e| !e.is_past_retention(now));
        removed += before_elev - self.elevations.len();
        removed += self.audit_log.prune_expired(now);
        removed
    }

    pub fn audit_entries(&self) -> &[AuditEntry] {
        self.audit_log.entries()
    }
}

impl AuthStore for InMemoryAuthStore {
    fn get_user(&self, id: Id) -> Result<Option<UserRecord>, Fault> {
        Ok(self.users.get(&id).cloned())
    }

    fn get_user_by_email(&self, email: &str) -> Result<Option<UserRecord>, Fault> {
        let want = email.trim().to_ascii_lowercase();
        Ok(self
            .users
            .values()
            .find(|u| u.email.trim().to_ascii_lowercase() == want)
            .cloned())
    }

    fn put_user(&mut self, user: UserRecord) -> Result<(), Fault> {
        if is_worker_principal(user.id) {
            return Err(Fault::from(Cause::Forbidden));
        }
        self.users.insert(user.id, user);
        Ok(())
    }

    fn get_org(&self, org: Id) -> Result<Option<OrgRecord>, Fault> {
        Ok(self.orgs.get(&org).cloned())
    }

    fn put_org(&mut self, org: OrgRecord) -> Result<(), Fault> {
        self.orgs.insert(org.id, org);
        Ok(())
    }

    fn get_session_by_digest(&self, digest: &[u8; 32]) -> Result<Option<SessionRecord>, Fault> {
        let Some(&id) = self.session_id_by_digest.get(digest) else {
            return Ok(None);
        };
        Ok(self.sessions_by_id.get(&id).cloned())
    }

    fn get_session_by_id(&self, id: Id) -> Result<Option<SessionRecord>, Fault> {
        Ok(self.sessions_by_id.get(&id).cloned())
    }

    fn put_session(&mut self, session: SessionRecord) -> Result<(), Fault> {
        if let Some(prev) = self.sessions_by_id.get(&session.id)
            && prev.token_digest != session.token_digest
        {
            self.session_id_by_digest.remove(&prev.token_digest);
        }
        self.session_id_by_digest
            .insert(session.token_digest, session.id);
        self.sessions_by_id.insert(session.id, session);
        Ok(())
    }

    fn get_server_token_by_digest(
        &self,
        digest: TokenDigest,
    ) -> Result<Option<ServerTokenRecord>, Fault> {
        Ok(self.server_tokens.get(&digest).cloned())
    }

    fn put_server_token(&mut self, token: ServerTokenRecord) -> Result<(), Fault> {
        self.server_tokens.insert(token.digest, token);
        Ok(())
    }

    fn get_browser_key_by_digest(
        &self,
        digest: TokenDigest,
    ) -> Result<Option<PublicBrowserKeyRecord>, Fault> {
        Ok(self.browser_keys.get(&digest).cloned())
    }

    fn put_browser_key(&mut self, key: PublicBrowserKeyRecord) -> Result<(), Fault> {
        self.browser_keys.insert(key.digest, key);
        Ok(())
    }

    fn get_bootstrap(&self) -> Result<Option<BootstrapTokenRecord>, Fault> {
        Ok(self.bootstrap.clone())
    }

    fn put_bootstrap(&mut self, bootstrap: BootstrapTokenRecord) -> Result<(), Fault> {
        self.bootstrap = Some(bootstrap);
        Ok(())
    }

    fn get_elevation(&self, audit_id: Id) -> Result<Option<ElevationRecord>, Fault> {
        Ok(self.elevations.get(&audit_id).cloned())
    }

    fn put_elevation(&mut self, elevation: ElevationRecord) -> Result<(), Fault> {
        self.elevations.insert(elevation.audit_id, elevation);
        Ok(())
    }

    fn append_audit(
        &mut self,
        org: Option<Id>,
        principal: Id,
        action: &str,
        targets: Vec<Id>,
        reason: &str,
        policy_epoch: PolicyEpoch,
        outcome: AuditOutcome,
        request_id: Id,
        now: Wall,
    ) -> Result<AuditEntry, Fault> {
        if self.fail_audit_commits {
            return Err(Fault::at(Stage::NotCommitted, Cause::FailedClosed));
        }
        self.audit_log
            .append(
                org,
                principal,
                action,
                targets,
                reason,
                policy_epoch,
                outcome,
                request_id,
                now,
            )
            .cloned()
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))
    }
}

/// Validated HTTP credential produced exclusively by [`AuthService`] (`C02-4`).
///
/// Internal workers never use `Credential`; they use [`AuthService::authorize_worker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    principal: Id,
    kind: CredentialKind,
    is_instance_admin: bool,
    expires_at: Wall,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CredentialKind {
    Session {
        session_id: Id,
        reauthenticated_at: Wall,
    },
    ServerToken {
        token_digest: TokenDigest,
    },
}

impl Credential {
    pub fn principal(&self) -> Id {
        self.principal
    }

    pub fn is_instance_admin(&self) -> bool {
        self.is_instance_admin
    }

    pub fn is_server_token(&self) -> bool {
        matches!(self.kind, CredentialKind::ServerToken { .. })
    }

    pub fn expires_at(&self) -> Wall {
        self.expires_at
    }

    pub fn token_digest(&self) -> Option<TokenDigest> {
        match self.kind {
            CredentialKind::Session { .. } => None,
            CredentialKind::ServerToken { token_digest } => Some(token_digest),
        }
    }

    pub fn session_id(&self) -> Option<Id> {
        match self.kind {
            CredentialKind::Session { session_id, .. } => Some(session_id),
            CredentialKind::ServerToken { .. } => None,
        }
    }
}

/// Cache key binding `(org, visibility_fingerprint, policy_epoch, delete_generation, profile,
/// query, time_params)` (`C02-4`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub org: Id,
    pub visibility_fingerprint: VisibilityFingerprint,
    pub policy_epoch: PolicyEpoch,
    pub delete_generation: u64,
    pub profile: String,
    pub query: String,
    pub time_params: String,
}

/// Production authorization service built over a narrow [`AuthStore`].
pub struct AuthService<S: AuthStore> {
    store: S,
    token_hash_key: TokenHashKey,
    session_config: SessionConfig,
    password_params: PasswordParams,
    throttle: LoginThrottle,
}

impl<S: AuthStore> AuthService<S> {
    /// Creates an [`AuthService`] with production Argon2id parameters (64 MiB).
    pub fn new(
        store: S,
        token_hash_key: TokenHashKey,
        session_config: SessionConfig,
        throttle_config: ThrottleConfig,
    ) -> AuthService<S> {
        AuthService {
            store,
            token_hash_key,
            session_config,
            password_params: PasswordParams::PRODUCTION,
            throttle: LoginThrottle::new(throttle_config),
        }
    }

    /// Overrides the Argon2id parameters (use [`PasswordParams::fast_for_tests`] in tests only).
    pub fn with_password_params(mut self, params: PasswordParams) -> Self {
        self.password_params = params;
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn token_hash_key(&self) -> &TokenHashKey {
        &self.token_hash_key
    }

    pub fn session_config(&self) -> &SessionConfig {
        &self.session_config
    }

    /// Consumes the one-time bootstrap admin token (`C02-5`), creates the initial `instance.admin`
    /// account with an Argon2id password hash, and issues its first session.
    ///
    /// Verifies the bootstrap token BEFORE running the KDF so unauthenticated callers cannot trigger
    /// Argon2id work.
    #[allow(clippy::too_many_arguments)]
    pub fn bootstrap_admin(
        &mut self,
        raw_bootstrap_token: &str,
        email: &str,
        password: &str,
        request_id: Id,
        clock: &dyn Clock,
        rng: &mut dyn Rng,
    ) -> Result<(Id, IssuedSession), Fault> {
        let mut bootstrap = self
            .store
            .get_bootstrap()?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if !bootstrap.matches(raw_bootstrap_token, &self.token_hash_key) {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        if !is_valid_email(email) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let pw_hash = hash_password(password, self.password_params, rng)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        bootstrap
            .consume(raw_bootstrap_token, &self.token_hash_key)
            .map_err(|_| Fault::from(Cause::Unauthenticated))?;

        let user_id = next_nonzero_id(rng);
        let session_id = next_nonzero_id(rng);
        let now = clock.now_wall();
        let (issued, session) =
            SessionRecord::issue(session_id, user_id, now, &self.session_config, rng);
        self.store.put_bootstrap(bootstrap)?;
        self.store.put_user(UserRecord {
            id: user_id,
            email: email.trim().to_ascii_lowercase(),
            password_hash: Some(pw_hash),
            is_instance_admin: true,
            disabled: false,
            totp_secret: None,
            last_totp_step: None,
            recovery_hashes: Vec::new(),
        })?;
        self.store.put_session(session)?;
        let _ = self.store.append_audit(
            None,
            user_id,
            "bootstrap_admin",
            vec![user_id],
            "initial installation bootstrap",
            PolicyEpoch::new(0),
            AuditOutcome::Allowed,
            request_id,
            now,
        )?;
        Ok((user_id, issued))
    }

    /// Authenticates a local account using Argon2id password verification + optional TOTP/recovery
    /// second factor, applying the per-node sliding-window login throttle (`O47-1`).
    #[allow(clippy::too_many_arguments)]
    pub fn login_local(
        &mut self,
        email: &str,
        password: &str,
        second_factor: Option<&str>,
        client_source: Option<&str>,
        envelope_key: Option<&EnvelopeKey>,
        recovery_hmac_key: Option<&[u8; 32]>,
        clock: &dyn Clock,
        rng: &mut dyn Rng,
    ) -> Result<IssuedSession, Fault> {
        if self
            .throttle
            .check_login(email, client_source, clock)
            .is_err()
        {
            return Err(Fault::at(
                Stage::NotCommitted,
                Cause::RetryableRefusal(Refusal::RateLimited),
            ));
        }

        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            self.throttle
                .record_login_failure(email, client_source, clock);
            return Err(Fault::from(Cause::Unauthenticated));
        }

        let now = clock.now_wall();
        let maybe_user = self.store.get_user_by_email(email)?;
        let Some(mut user) = maybe_user else {
            dummy_verify_password(password, self.password_params);
            self.throttle
                .record_login_failure(email, client_source, clock);
            return Err(Fault::from(Cause::Unauthenticated));
        };
        if user.disabled || is_worker_principal(user.id) {
            dummy_verify_password(password, self.password_params);
            self.throttle
                .record_login_failure(email, client_source, clock);
            return Err(Fault::from(Cause::Unauthenticated));
        }
        let Some(ref stored_hash) = user.password_hash else {
            dummy_verify_password(password, self.password_params);
            self.throttle
                .record_login_failure(email, client_source, clock);
            return Err(Fault::from(Cause::Unauthenticated));
        };
        if !verify_password(password, stored_hash) {
            self.throttle
                .record_login_failure(email, client_source, clock);
            return Err(Fault::from(Cause::Unauthenticated));
        }

        // If TOTP is enrolled on this account, require a valid TOTP step or single-use recovery code.
        if let Some(ref sealed_totp) = user.totp_secret {
            let Some(code) = second_factor else {
                self.throttle
                    .record_login_failure(email, client_source, clock);
                return Err(Fault::from(Cause::Unauthenticated));
            };
            let mut factor_ok = false;
            if let Some(ek) = envelope_key {
                let aad = totp_aad(user.id);
                if let Ok(plain) = ek.open(sealed_totp, &aad)
                    && let Ok(secret) = TotpSecret::from_bytes(plain.expose())
                    && let Some(step) = verify_totp(&secret, code, now, user.last_totp_step)
                {
                    user.last_totp_step = Some(step);
                    factor_ok = true;
                }
            }
            if !factor_ok
                && let Some(rkey) = recovery_hmac_key
                && verify_and_consume_recovery_code(rkey, code, &mut user.recovery_hashes)
            {
                factor_ok = true;
            }
            if !factor_ok {
                self.throttle
                    .record_login_failure(email, client_source, clock);
                return Err(Fault::from(Cause::Unauthenticated));
            }
            self.store.put_user(user.clone())?;
        }

        let session_id = next_nonzero_id(rng);
        let (issued, session) =
            SessionRecord::issue(session_id, user.id, now, &self.session_config, rng);
        self.store.put_session(session)?;
        self.throttle.record_login_success(email);
        Ok(issued)
    }

    /// Rotates an active session (revoking the old session immediately and issuing a fresh
    /// session + CSRF pair with a fresh `reauthenticated_at` timestamp).
    pub fn rotate_session(
        &mut self,
        credential: &Credential,
        clock: &dyn Clock,
        rng: &mut dyn Rng,
    ) -> Result<IssuedSession, Fault> {
        let session_id = credential
            .session_id()
            .ok_or_else(|| Fault::from(Cause::Forbidden))?;
        let now = clock.now_wall();
        let _ = self.validate_credential_live(credential, now)?;
        let mut session = self
            .store
            .get_session_by_id(session_id)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        let new_id = next_nonzero_id(rng);
        let (issued, fresh_record) = session.rotate(new_id, now, &self.session_config, rng);
        self.store.put_session(session)?;
        self.store.put_session(fresh_record)?;
        Ok(issued)
    }

    /// Revokes an active session immediately (logout).
    pub fn revoke_session(&mut self, credential: &Credential) -> Result<(), Fault> {
        let session_id = credential
            .session_id()
            .ok_or_else(|| Fault::from(Cause::Forbidden))?;
        let Some(mut session) = self.store.get_session_by_id(session_id)? else {
            return Ok(());
        };
        if session.user_id != credential.principal {
            return Err(Fault::from(Cause::Forbidden));
        }
        session.revoke();
        self.store.put_session(session)?;
        Ok(())
    }

    /// Authenticates a raw HTTP session cookie token into a validated [`Credential`] (`C02-4`).
    pub fn authenticate_session(
        &self,
        raw_session_token: &str,
        clock: &dyn Clock,
    ) -> Result<Credential, Fault> {
        let digest = session_token_digest(raw_session_token);
        let session = self
            .store
            .get_session_by_digest(&digest)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        let now = clock.now_wall();
        session
            .verify_token(raw_session_token, now, &self.session_config)
            .map_err(|_| Fault::from(Cause::Unauthenticated))?;
        if is_worker_principal(session.user_id) {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        let user = self
            .store
            .get_user(session.user_id)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if user.disabled {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        Ok(Credential {
            principal: user.id,
            kind: CredentialKind::Session {
                session_id: session.id,
                reauthenticated_at: session.reauthenticated_at,
            },
            is_instance_admin: user.is_instance_admin,
            expires_at: session.expires_at,
        })
    }

    /// Authenticates a raw HTTP server bearer token (`sp_srv_...`) into a validated [`Credential`] (`C02-4`).
    pub fn authenticate_server_token(
        &self,
        raw_token: &str,
        clock: &dyn Clock,
    ) -> Result<Credential, Fault> {
        let digest = self
            .token_hash_key
            .digest(TokenKind::Server, raw_token)
            .map_err(|_| Fault::from(Cause::Unauthenticated))?;
        let record = self
            .store
            .get_server_token_by_digest(digest)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        let now = clock.now_wall();
        if !record.is_active(now) || is_worker_principal(record.principal) {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        // Defense-in-depth for O93-1: even a corrupted record holding org.admin / instance.admin is refused.
        if record.permissions.contains(&Permission::OrgAdmin)
            || record.permissions.contains(&Permission::InstanceAdmin)
        {
            return Err(Fault::from(Cause::Forbidden));
        }
        let user = self
            .store
            .get_user(record.principal)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if user.disabled {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        Ok(Credential {
            principal: user.id,
            kind: CredentialKind::ServerToken {
                token_digest: digest,
            },
            // Server tokens NEVER act as instance.admin.
            is_instance_admin: false,
            expires_at: record.expires_at,
        })
    }

    /// Authorizes `credential` for `(org, projects, action)` and issues a genuine [`Scope`] with a
    /// `<= 5 s` compute lease (`C01-4`, `C02-4`, `C02-6`, `D4-3`, `R10-1`).
    ///
    /// Wrong-scope IDs (unknown org, retired org, non-member, project in another org, missing grant)
    /// are all indistinguishable from `not_found` (`C01-4`).
    pub fn authorize(
        &self,
        credential: &Credential,
        org_id: Id,
        projects: &[Id],
        action: Permission,
        clock: &dyn Clock,
    ) -> Result<Scope, Fault> {
        if action != Permission::OrgAdmin && projects.is_empty() {
            return Err(Fault::from(Cause::NotFound));
        }
        let now_wall = clock.now_wall();
        let now_mono = clock.now_mono();
        let live = self.validate_credential_live(credential, now_wall)?;
        let org = self
            .store
            .get_org(org_id)?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        if org.retired {
            return Err(Fault::from(Cause::NotFound));
        }

        let is_org_admin =
            live.server_token.is_none() && org.admins.contains(&credential.principal);

        // Verify requested action on every requested project (no cross-org leakage, C01-4).
        if action == Permission::OrgAdmin {
            // Server tokens NEVER hold org.admin (O93-1).
            if !is_org_admin {
                return Err(Fault::from(Cause::NotFound));
            }
        }
        for &project_id in projects {
            let Some(proj) = org.projects.get(&project_id) else {
                return Err(Fault::from(Cause::NotFound));
            };
            if proj.retired {
                return Err(Fault::from(Cause::NotFound));
            }
            if action != Permission::OrgAdmin {
                let effective = org.effective_project_permissions(credential.principal, project_id);
                if !effective.contains(&action) {
                    return Err(Fault::from(Cause::NotFound));
                }
                if let Some(ref tok) = live.server_token
                    && !tok.allows(org_id, project_id, action, now_wall)
                {
                    return Err(Fault::from(Cause::NotFound));
                }
            }
        }

        // Build exact effective entitlements across the organization so the VisibilityFingerprint
        // covers every project/action and named restricted-source reader grant (C02-2, C02-6).
        let (all_grants, all_sources) = self.collect_effective_entitlements(
            &org,
            credential.principal,
            live.server_token.as_ref(),
            now_wall,
        );

        let lease = compute_lease_deadline(now_mono, now_wall, live.effective_expires_at)?;
        let mut scope = Scope::issue(
            org.id,
            credential.principal,
            org.policy_epoch,
            all_grants,
            all_sources,
        )
        .with_lease(lease);
        if is_org_admin {
            scope = scope.with_org_admin();
        }

        // Final check: confirm the issued scope indeed allows every requested `(project, action)`.
        for &project_id in projects {
            if !scope.allows(project_id, action) {
                return Err(Fault::from(Cause::NotFound));
            }
        }
        Ok(scope)
    }

    /// Authorizes a named restricted-raw source read (`C02-6`): requires `raw.read` on `project_id`
    /// AND the specific named source-reader grant on `project_id`.
    pub fn authorize_restricted_raw(
        &self,
        credential: &Credential,
        org_id: Id,
        project_id: Id,
        source: &SourceName,
        clock: &dyn Clock,
    ) -> Result<Scope, Fault> {
        let scope = self.authorize(
            credential,
            org_id,
            &[project_id],
            Permission::RawRead,
            clock,
        )?;
        if !scope.allows_source(project_id, source) {
            return Err(Fault::from(Cause::NotFound));
        }
        Ok(scope)
    }

    /// Reconstructs a live session [`Credential`] from a verified `session_id` without re-hashing
    /// the raw cookie (for backend seams that carry `CallerIdentity`).
    pub fn reconstruct_session_credential(
        &self,
        session_id: Id,
        clock: &dyn Clock,
    ) -> Result<Credential, Fault> {
        let session = self
            .store
            .get_session_by_id(session_id)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        let now = clock.now_wall();
        if session.revoked || now >= session.expires_at {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        let user = self
            .store
            .get_user(session.user_id)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if user.disabled || is_worker_principal(user.id) {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        Ok(Credential {
            principal: user.id,
            kind: CredentialKind::Session {
                session_id: session.id,
                reauthenticated_at: session.reauthenticated_at,
            },
            is_instance_admin: user.is_instance_admin,
            expires_at: session.expires_at,
        })
    }

    /// Reconstructs a live server-token [`Credential`] from its stored [`TokenDigest`].
    pub fn reconstruct_server_token_credential(
        &self,
        digest: TokenDigest,
        clock: &dyn Clock,
    ) -> Result<Credential, Fault> {
        let record = self
            .store
            .get_server_token_by_digest(digest)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        let now = clock.now_wall();
        if !record.is_active(now) || is_worker_principal(record.principal) {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        let user = self
            .store
            .get_user(record.principal)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if user.disabled {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        Ok(Credential {
            principal: user.id,
            kind: CredentialKind::ServerToken {
                token_digest: digest,
            },
            is_instance_admin: false,
            expires_at: record.expires_at,
        })
    }

    /// Issues a short-lived ingest [`Scope`] bound to an already-verified private or browser source
    /// credential (`(org_id, project_id, source_id)`).
    pub fn authorize_source_ingest(
        &self,
        org_id: Id,
        project_id: Id,
        source_id: Id,
        clock: &dyn Clock,
    ) -> Result<Scope, Fault> {
        let org = self
            .store
            .get_org(org_id)?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        let Some(proj) = org.projects.get(&project_id) else {
            return Err(Fault::from(Cause::NotFound));
        };
        if org.retired || proj.retired {
            return Err(Fault::from(Cause::NotFound));
        }
        let lease = clock.now_mono().plus(MAX_COMPUTE_LEASE);
        Ok(Scope::issue(
            org.id,
            source_id,
            org.policy_epoch,
            [(project_id, Permission::TelemetryIngest)],
            [],
        )
        .with_lease(lease))
    }

    /// Authorizes a public browser write-only key (`sp_pub_`) for ingestion from an exact configured
    /// HTTPS origin (`D4-3`). Never grants any read permission or restricted-raw source access.
    pub fn authorize_public_browser_key(
        &self,
        raw_key: &str,
        org_id: Id,
        project_id: Id,
        origin: &str,
        clock: &dyn Clock,
    ) -> Result<Scope, Fault> {
        let digest = self
            .token_hash_key
            .digest(TokenKind::PublicBrowser, raw_key)
            .map_err(|_| Fault::from(Cause::Forbidden))?;
        let key = self
            .store
            .get_browser_key_by_digest(digest)?
            .ok_or_else(|| Fault::from(Cause::Forbidden))?;
        if !key.allows_browser_ingest(org_id, project_id, origin) {
            return Err(Fault::from(Cause::Forbidden));
        }
        let org = self
            .store
            .get_org(org_id)?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        let Some(proj) = org.projects.get(&project_id) else {
            return Err(Fault::from(Cause::NotFound));
        };
        if org.retired || proj.retired {
            return Err(Fault::from(Cause::NotFound));
        }
        let lease = clock.now_mono().plus(MAX_COMPUTE_LEASE);
        Ok(Scope::issue(
            org.id,
            key.id,
            org.policy_epoch,
            [(project_id, Permission::TelemetryIngest)],
            [],
        )
        .with_lease(lease))
    }

    /// Derives a scoped internal background worker [`Scope`] for one organization (`O1-1`).
    ///
    /// Non-issuable from HTTP credentials; re-derived on every pass and audited under its own
    /// deterministic `system:runner` identity.
    pub fn authorize_worker(
        &self,
        org_id: Id,
        projects: &[Id],
        action: Permission,
        clock: &dyn Clock,
    ) -> Result<Scope, Fault> {
        if !is_worker_permission_allowed(action) {
            return Err(Fault::from(Cause::Forbidden));
        }
        if action != Permission::OrgAdmin && projects.is_empty() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let org = self
            .store
            .get_org(org_id)?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        if org.retired {
            return Err(Fault::from(Cause::NotFound));
        }
        let mut grants = Vec::with_capacity(projects.len());
        for &project_id in projects {
            let Some(proj) = org.projects.get(&project_id) else {
                return Err(Fault::from(Cause::NotFound));
            };
            if proj.retired {
                return Err(Fault::from(Cause::NotFound));
            }
            grants.push((project_id, action));
        }
        let principal = derive_worker_principal(org_id);
        let lease = clock.now_mono().plus(MAX_COMPUTE_LEASE);
        let mut scope =
            Scope::issue(org.id, principal, org.policy_epoch, grants, []).with_lease(lease);
        if action == Permission::OrgAdmin {
            scope = scope.with_org_admin();
        }
        Ok(scope)
    }

    /// Starts an `instance.admin` elevation (`C02-5`, `D4-4`): requires session credential of an
    /// `instance.admin`, fresh reauthentication, non-empty reason, explicit existing target orgs,
    /// and commits the `elevate` audit record BEFORE returning the 15-minute [`ElevationRecord`].
    pub fn begin_elevation(
        &mut self,
        credential: &Credential,
        reason: &str,
        target_orgs: &[Id],
        request_id: Id,
        clock: &dyn Clock,
        rng: &mut dyn Rng,
    ) -> Result<ElevationRecord, Fault> {
        let session_id = credential
            .session_id()
            .ok_or_else(|| Fault::from(Cause::Forbidden))?;
        if self
            .throttle
            .check_and_record_elevation_start(session_id, clock)
            .is_err()
        {
            return Err(Fault::at(
                Stage::NotCommitted,
                Cause::RetryableRefusal(Refusal::RateLimited),
            ));
        }
        let now = clock.now_wall();
        let live = self.validate_credential_live(credential, now)?;
        let session = self
            .store
            .get_session_by_id(session_id)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if !live.user.is_instance_admin || !session.is_fresh(now, &self.session_config) {
            return Err(Fault::from(Cause::Forbidden));
        }
        validate_elevation_reason(reason).map_err(|_| Fault::from(Cause::Forbidden))?;
        if target_orgs.is_empty() {
            return Err(Fault::from(Cause::Forbidden));
        }
        for &org_id in target_orgs {
            let org = self
                .store
                .get_org(org_id)?
                .ok_or_else(|| Fault::from(Cause::NotFound))?;
            if org.retired {
                return Err(Fault::from(Cause::NotFound));
            }
        }
        // Generate an unpredictable per-elevation audit ID distinct from the caller's request_id.
        let audit_id = next_nonzero_id(rng);
        // Fail-closed: commit the durable audit record BEFORE constructing or storing the elevation.
        let audit_entry = self.store.append_audit(
            None,
            live.user.id,
            "elevate",
            target_orgs.to_vec(),
            reason,
            PolicyEpoch::new(0),
            AuditOutcome::Allowed,
            request_id,
            now,
        )?;
        let elevation = ElevationRecord::new(
            audit_id,
            audit_entry.seq,
            live.user.id,
            session_id,
            true,
            true,
            reason,
            target_orgs.iter().copied(),
            now,
        )
        .map_err(|_| Fault::from(Cause::Forbidden))?;
        self.store.put_elevation(elevation.clone())?;
        Ok(elevation)
    }

    /// Authorizes one per-organization elevated read (`C02-5`, `D4-4`), committing a durable
    /// `elevated_read` audit record BEFORE returning the per-org [`Scope`] (fail-closed).
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_elevated_read(
        &mut self,
        credential: &Credential,
        elevation_audit_id: Id,
        org_id: Id,
        projects: &[Id],
        action: Permission,
        request_id: Id,
        clock: &dyn Clock,
    ) -> Result<Scope, Fault> {
        let session_id = credential
            .session_id()
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if self
            .throttle
            .check_elevation_read(session_id, clock)
            .is_err()
        {
            return Err(Fault::at(
                Stage::NotCommitted,
                Cause::RetryableRefusal(Refusal::RateLimited),
            ));
        }
        let now_wall = clock.now_wall();
        let now_mono = clock.now_mono();
        let live = self.validate_credential_live(credential, now_wall)?;
        if !live.user.is_instance_admin {
            return Err(Fault::from(Cause::Forbidden));
        }
        let Some(elevation) = self.store.get_elevation(elevation_audit_id)? else {
            self.throttle.record_elevation_read_miss(session_id, clock);
            return Err(Fault::from(Cause::NotFound));
        };
        if elevation
            .check_org_access(credential.principal, session_id, org_id, now_wall)
            .is_err()
        {
            self.throttle.record_elevation_read_miss(session_id, clock);
            return Err(Fault::from(Cause::NotFound));
        }
        let org = self
            .store
            .get_org(org_id)?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        if org.retired || projects.is_empty() {
            return Err(Fault::from(Cause::NotFound));
        }
        let mut grants = Vec::with_capacity(projects.len());
        for &project_id in projects {
            let Some(proj) = org.projects.get(&project_id) else {
                return Err(Fault::from(Cause::NotFound));
            };
            if proj.retired {
                return Err(Fault::from(Cause::NotFound));
            }
            grants.push((project_id, action));
        }
        let mut targets = Vec::with_capacity(1 + projects.len());
        targets.push(org_id);
        targets.extend_from_slice(projects);
        // Fail-closed: durable per-query audit MUST commit before returning the Scope.
        let _ = self.store.append_audit(
            Some(org_id),
            credential.principal,
            "elevated_read",
            targets,
            &elevation.reason,
            org.policy_epoch,
            AuditOutcome::Allowed,
            request_id,
            now_wall,
        )?;
        let min_exp = live.effective_expires_at.min(elevation.expires_at);
        let lease = compute_lease_deadline(now_mono, now_wall, min_exp)?;
        Ok(
            Scope::issue(org.id, credential.principal, org.policy_epoch, grants, [])
                .with_elevation_audit(elevation.audit_id)
                .with_lease(lease),
        )
    }

    /// Durably commits a read-release audit record before elevated bytes are returned (`C02-5`).
    pub fn commit_elevated_release(
        &mut self,
        credential: &Credential,
        scope: &mut Scope,
        action: &str,
        targets: &[Id],
        request_id: Id,
        clock: &dyn Clock,
    ) -> Result<Option<AuditEntry>, Fault> {
        let Some(elev_id) = scope.elevation_audit() else {
            return Ok(None);
        };
        self.revalidate(Some(credential), scope, clock)?;
        let mut all_targets = Vec::with_capacity(1 + targets.len());
        all_targets.push(elev_id);
        all_targets.extend_from_slice(targets);
        let entry = self.store.append_audit(
            Some(scope.org()),
            scope.principal(),
            action,
            all_targets,
            "elevated response released",
            scope.policy_epoch(),
            AuditOutcome::Allowed,
            request_id,
            clock.now_wall(),
        )?;
        Ok(Some(entry))
    }

    /// Revalidates `scope` against current control state and refreshes its `<= 5 s` compute lease (`C02-4`).
    pub fn revalidate(
        &self,
        credential: Option<&Credential>,
        scope: &mut Scope,
        clock: &dyn Clock,
    ) -> Result<(), Fault> {
        let now_wall = clock.now_wall();
        let now_mono = clock.now_mono();
        let org = self
            .store
            .get_org(scope.org())?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        if org.retired || org.policy_epoch != scope.policy_epoch() {
            return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
        }

        // Check worker scopes (O1-1).
        if is_worker_principal(scope.principal()) {
            if scope.principal() != derive_worker_principal(scope.org()) {
                return Err(Fault::from(Cause::Forbidden));
            }
            for (project_id, perm) in scope.granted_entries() {
                if !is_worker_permission_allowed(perm) {
                    return Err(Fault::from(Cause::Forbidden));
                }
                let Some(proj) = org.projects.get(&project_id) else {
                    return Err(Fault::from(Cause::NotFound));
                };
                if proj.retired {
                    return Err(Fault::from(Cause::NotFound));
                }
            }
            scope.refresh_lease(now_mono.plus(MAX_COMPUTE_LEASE));
            return Ok(());
        }

        // Non-worker scope requires a matching live credential.
        let cred = credential.ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if cred.principal != scope.principal() {
            return Err(Fault::from(Cause::Forbidden));
        }
        let live = self.validate_credential_live(cred, now_wall)?;
        let mut min_exp = live.effective_expires_at;

        if let Some(elev_id) = scope.elevation_audit() {
            if !live.user.is_instance_admin {
                return Err(Fault::from(Cause::Forbidden));
            }
            let session_id = cred
                .session_id()
                .ok_or_else(|| Fault::from(Cause::Forbidden))?;
            let elevation = self
                .store
                .get_elevation(elev_id)?
                .ok_or_else(|| Fault::from(Cause::NotFound))?;
            elevation
                .check_org_access(cred.principal, session_id, scope.org(), now_wall)
                .map_err(|_| Fault::from(Cause::Forbidden))?;
            min_exp = min_exp.min(elevation.expires_at);
            for (project_id, _) in scope.granted_entries() {
                let Some(proj) = org.projects.get(&project_id) else {
                    return Err(Fault::from(Cause::NotFound));
                };
                if proj.retired {
                    return Err(Fault::from(Cause::NotFound));
                }
            }
        } else {
            if scope.is_org_admin()
                && (live.server_token.is_some() || !org.admins.contains(&cred.principal))
            {
                return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
            }
            let (all_grants, all_sources) = self.collect_effective_entitlements(
                &org,
                cred.principal,
                live.server_token.as_ref(),
                now_wall,
            );
            let fresh = Scope::issue(
                org.id,
                cred.principal,
                org.policy_epoch,
                all_grants,
                all_sources,
            );
            if fresh.fingerprint() != scope.fingerprint() {
                return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
            }
            for (project_id, _) in scope.granted_entries() {
                let Some(proj) = org.projects.get(&project_id) else {
                    return Err(Fault::from(Cause::NotFound));
                };
                if proj.retired {
                    return Err(Fault::from(Cause::NotFound));
                }
            }
        }

        let lease = compute_lease_deadline(now_mono, now_wall, min_exp)?;
        scope.refresh_lease(lease);
        Ok(())
    }

    /// Revalidates `scope` and derives a [`CacheKey`] binding `(org, visibility_fingerprint,
    /// policy_epoch, delete_generation, profile, query, time_params)` (`C02-4`).
    pub fn build_cache_key(
        &self,
        credential: Option<&Credential>,
        scope: &mut Scope,
        profile: impl Into<String>,
        query: impl Into<String>,
        time_params: impl Into<String>,
        clock: &dyn Clock,
    ) -> Result<CacheKey, Fault> {
        self.revalidate(credential, scope, clock)?;
        let org = self
            .store
            .get_org(scope.org())?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        Ok(CacheKey {
            org: org.id,
            visibility_fingerprint: scope.fingerprint(),
            policy_epoch: org.policy_epoch,
            delete_generation: org.delete_generation,
            profile: profile.into(),
            query: query.into(),
            time_params: time_params.into(),
        })
    }

    /// Issues an [`EraseCapability`] for `org_id` after verifying fresh admin authority and
    /// committing a durable audit record.
    pub fn issue_erase_capability(
        &mut self,
        credential: &Credential,
        org_id: Id,
        reason: &str,
        request_id: Id,
        clock: &dyn Clock,
    ) -> Result<EraseCapability, Fault> {
        let session_id = credential
            .session_id()
            .ok_or_else(|| Fault::from(Cause::Forbidden))?;
        let now = clock.now_wall();
        let _ = self.validate_credential_live(credential, now)?;
        let session = self
            .store
            .get_session_by_id(session_id)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if !session.is_fresh(now, &self.session_config) {
            return Err(Fault::from(Cause::Forbidden));
        }
        validate_elevation_reason(reason).map_err(|_| Fault::from(Cause::Forbidden))?;
        let org = self
            .store
            .get_org(org_id)?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        let user = self
            .store
            .get_user(credential.principal)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if !user.is_instance_admin && !org.admins.contains(&user.id) {
            return Err(Fault::from(Cause::NotFound));
        }
        let _ = self.store.append_audit(
            Some(org.id),
            user.id,
            "issue_erase_capability",
            vec![org.id],
            reason,
            org.policy_epoch,
            AuditOutcome::Allowed,
            request_id,
            now,
        )?;
        Ok(EraseCapability::issue(org.id, user.id, org.policy_epoch))
    }

    /// Issues a [`MaintenanceCapability`] for the internal background worker of `org_id` (`O1-1`).
    /// Never takes an HTTP credential.
    pub fn issue_maintenance_capability(&self, org_id: Id) -> Result<MaintenanceCapability, Fault> {
        let _org = self
            .store
            .get_org(org_id)?
            .ok_or_else(|| Fault::from(Cause::NotFound))?;
        Ok(MaintenanceCapability::issue(derive_worker_principal(
            org_id,
        )))
    }

    fn validate_credential_live(
        &self,
        credential: &Credential,
        now: Wall,
    ) -> Result<LiveCredential, Fault> {
        if is_worker_principal(credential.principal) {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        let user = self
            .store
            .get_user(credential.principal)?
            .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
        if user.disabled {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        match &credential.kind {
            CredentialKind::Session { session_id, .. } => {
                let session = self
                    .store
                    .get_session_by_id(*session_id)?
                    .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
                if session.user_id != user.id {
                    return Err(Fault::from(Cause::Unauthenticated));
                }
                session
                    .validate(now, &self.session_config)
                    .map_err(|_| Fault::from(Cause::Unauthenticated))?;
                let idle_ns =
                    u64::try_from(self.session_config.idle_timeout.as_nanos()).unwrap_or(u64::MAX);
                let idle_deadline =
                    Wall::from_nanos(session.last_seen_at.as_nanos().saturating_add(idle_ns));
                let effective_expires_at = session.expires_at.min(idle_deadline);
                Ok(LiveCredential {
                    user,
                    server_token: None,
                    effective_expires_at,
                })
            }
            CredentialKind::ServerToken { token_digest } => {
                let tok = self
                    .store
                    .get_server_token_by_digest(*token_digest)?
                    .ok_or_else(|| Fault::from(Cause::Unauthenticated))?;
                if tok.principal != user.id || !tok.is_active(now) {
                    return Err(Fault::from(Cause::Unauthenticated));
                }
                if tok.permissions.contains(&Permission::OrgAdmin)
                    || tok.permissions.contains(&Permission::InstanceAdmin)
                {
                    return Err(Fault::from(Cause::Forbidden));
                }
                let effective_expires_at = tok.expires_at;
                Ok(LiveCredential {
                    user,
                    server_token: Some(tok),
                    effective_expires_at,
                })
            }
        }
    }

    fn collect_effective_entitlements(
        &self,
        org: &OrgRecord,
        principal: Id,
        server_token: Option<&ServerTokenRecord>,
        now: Wall,
    ) -> EffectiveEntitlements {
        let mut grants = Vec::new();
        let mut sources = Vec::new();
        let is_org_admin = server_token.is_none() && org.admins.contains(&principal);
        for (&project_id, proj) in &org.projects {
            if proj.retired {
                continue;
            }
            if is_org_admin {
                grants.push((project_id, Permission::OrgAdmin));
            }
            let effective = org.effective_project_permissions(principal, project_id);
            for perm in effective {
                if let Some(tok) = server_token
                    && !tok.allows(org.id, project_id, perm, now)
                {
                    continue;
                }
                grants.push((project_id, perm));
            }
            let has_raw = grants
                .iter()
                .any(|&(p, perm)| p == project_id && perm == Permission::RawRead);
            if has_raw {
                for src in org.effective_source_grants(principal, project_id) {
                    sources.push((project_id, src));
                }
            }
        }
        (grants, sources)
    }
}

struct LiveCredential {
    user: UserRecord,
    server_token: Option<ServerTokenRecord>,
    effective_expires_at: Wall,
}

fn compute_lease_deadline(now_mono: Mono, now_wall: Wall, expires_at: Wall) -> Result<Mono, Fault> {
    if expires_at <= now_wall {
        return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
    }
    let remaining_ns = expires_at.as_nanos().saturating_sub(now_wall.as_nanos());
    let lease_ns = remaining_ns
        .min(MAX_COMPUTE_LEASE_NS)
        .min(ELEVATION_MAX_TTL_NS);
    if lease_ns == 0 {
        return Err(Fault::at(Stage::NotCommitted, Cause::ReadBehind));
    }
    Ok(now_mono.plus(Duration::from_nanos(lease_ns)))
}

/// Builds the AAD bytes used to bind a user's sealed TOTP secret to that user's ID.
pub fn totp_aad(user_id: Id) -> Vec<u8> {
    let mut aad = Vec::with_capacity(TOTP_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(TOTP_AAD_PREFIX);
    aad.extend_from_slice(user_id.as_bytes());
    aad
}

fn is_valid_email(email: &str) -> bool {
    let trimmed = email.trim();
    if trimmed.len() != email.len() || trimmed.len() < 3 || trimmed.len() > 254 {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@')
}

fn next_nonzero_id(rng: &mut dyn Rng) -> Id {
    loop {
        let mut bytes = [0u8; 16];
        rng.fill_bytes(&mut bytes);
        if let Ok(id) = Id::from_bytes(bytes) {
            return id;
        }
    }
}
