// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Durable [`sp_auth::service::AuthStore`] backed by real [`sp_control::store::ControlDomain`]
//! (`RegistryLedger`, `InstanceLedger`, `AuditLedger`, and `AuthorityPublisher`).
//!
//! Every write commits durably to the control WAL and 2PC `redb` store before updating the
//! in-memory read index, and fails closed if the control domain is latched or refuses the write.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sp_auth::audit::{AuditEntry, AuditLog, AuditOutcome};
use sp_auth::elevation::ElevationRecord;
use sp_auth::password::{PasswordHash, RecoveryCodeHash};
use sp_auth::seal::SealedEnvelope;
use sp_auth::service::{AuthStore, OrgRecord, ProjectRecord, TeamRecord, UserRecord};
use sp_auth::session::SessionRecord;
use sp_auth::token::{
    BootstrapTokenRecord, PublicBrowserKeyRecord, ServerTokenRecord, TokenDigest,
    is_worker_principal,
};
use sp_auth::{PolicyEpoch, SourceName};
use sp_control::audit::AuditAction;
use sp_control::command::{Body, Command, CommandScope, Precondition};
use sp_control::store::ControlDomain;
use sp_durablefs::DurableDisk;
use sp_model::{Cause, Fault, Id, InvalidReason, Outcome, Stage, sha256};
use sp_sim::{Clock, Wall};

use crate::crypto::{OsRng, decode_hex_32, hex_encode};

const INST_BOOTSTRAP_KEY: &str = "auth/bootstrap";
const INST_SESS_META_PREFIX: &str = "auth/sess/";
const INST_USER_META_PREFIX: &str = "auth/user/";
const INST_BKEY_PREFIX: &str = "auth/bkey/";
const INST_ORG_META_PREFIX: &str = "auth/orgm/";

#[derive(Clone, Serialize, Deserialize)]
struct PersistedBootstrap {
    digest_hex: String,
    consumed: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedSessionMeta {
    id: String,
    user_id: String,
    token_digest_hex: String,
    csrf_token: String,
    created_at_ns: u64,
    last_seen_at_ns: u64,
    reauthenticated_at_ns: u64,
    expires_at_ns: u64,
    revoked: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedUserMeta {
    last_totp_step: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedOrgMeta {
    delete_generation: u64,
    retired: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct PersistedBrowserKey {
    id: String,
    org_id: String,
    project_id: String,
    source_id: String,
    digest_hex: String,
    allowed_origins: Vec<String>,
    revoked: bool,
}

/// Durable [`AuthStore`] implementation backed directly by [`ControlDomain`].
pub struct ControlRegistryStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    control: Arc<Mutex<ControlDomain<D>>>,
    clock: Arc<dyn Clock + Send + Sync>,
    users: BTreeMap<Id, UserRecord>,
    orgs: BTreeMap<Id, OrgRecord>,
    sessions_by_id: BTreeMap<Id, SessionRecord>,
    session_id_by_digest: BTreeMap<[u8; 32], Id>,
    server_tokens: BTreeMap<TokenDigest, ServerTokenRecord>,
    browser_keys: BTreeMap<TokenDigest, PublicBrowserKeyRecord>,
    bootstrap: Option<BootstrapTokenRecord>,
    elevations: BTreeMap<Id, ElevationRecord>,
    audit_log: AuditLog,
}

impl<D> ControlRegistryStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    /// Hydrates a [`ControlRegistryStore`] from the durable state currently loaded in `control`.
    pub fn open(
        control: Arc<Mutex<ControlDomain<D>>>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        let mut store = Self {
            control,
            clock,
            users: BTreeMap::new(),
            orgs: BTreeMap::new(),
            sessions_by_id: BTreeMap::new(),
            session_id_by_digest: BTreeMap::new(),
            server_tokens: BTreeMap::new(),
            browser_keys: BTreeMap::new(),
            bootstrap: None,
            elevations: BTreeMap::new(),
            audit_log: AuditLog::new(),
        };
        store.hydrate_from_control();
        store
    }

    /// Re-synchronizes the auth read projection from `ControlDomain::state()`.
    pub fn hydrate_from_control(&mut self) {
        let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        let state = ctl.state();
        let reg = state.registry();

        // 1. Bootstrap token record from InstanceLedger or RegistryLedger::bootstrap.
        if let Some(inst) = state.instances().get(INST_BOOTSTRAP_KEY)
            && let Ok(p) = serde_json::from_slice::<PersistedBootstrap>(&inst.value)
            && let Ok(digest_bytes) = decode_hex_32(&p.digest_hex)
        {
            self.bootstrap = Some(BootstrapTokenRecord::from_persisted(
                TokenDigest::from_bytes(digest_bytes),
                p.consumed || reg.bootstrap().is_some(),
            ));
        } else if let Some(b) = reg.bootstrap() {
            self.bootstrap = Some(BootstrapTokenRecord::from_persisted(
                TokenDigest::from_bytes(b.bootstrap_token_hash),
                true,
            ));
        }

        // 2. Users + TOTP metadata.
        self.users.clear();
        for u in reg.users().values() {
            let pw = if u.password_hash.is_empty() {
                None
            } else {
                std::str::from_utf8(&u.password_hash)
                    .ok()
                    .and_then(|s| PasswordHash::parse(s).ok())
            };
            let meta_key = format!("{INST_USER_META_PREFIX}{}", u.user);
            let meta_step = state
                .instances()
                .get(&meta_key)
                .and_then(|rec| serde_json::from_slice::<PersistedUserMeta>(&rec.value).ok())
                .and_then(|m| m.last_totp_step);
            let (totp_secret, last_totp_step, recovery_hashes) = match reg.totp(u.user) {
                Some(t) if t.enabled => {
                    let env = std::str::from_utf8(&t.encrypted_secret_envelope)
                        .ok()
                        .and_then(|s| SealedEnvelope::decode_compact(s).ok())
                        .or_else(|| {
                            serde_json::from_slice::<SealedEnvelope>(&t.encrypted_secret_envelope)
                                .ok()
                        });
                    let recov = t
                        .recovery_code_hashes
                        .iter()
                        .copied()
                        .map(RecoveryCodeHash::from_bytes)
                        .collect();
                    let step = if t.last_used_step > 0 {
                        Some(t.last_used_step.max(meta_step.unwrap_or(0)))
                    } else {
                        meta_step
                    };
                    (env, step, recov)
                }
                _ => (None, meta_step, Vec::new()),
            };
            self.users.insert(
                u.user,
                UserRecord {
                    id: u.user,
                    email: u.email.clone(),
                    password_hash: pw,
                    is_instance_admin: u.instance_admin,
                    disabled: !u.enabled,
                    totp_secret,
                    last_totp_step,
                    recovery_hashes,
                },
            );
        }

        // 3. Organizations, projects, memberships, grants, teams, restricted-raw readers.
        self.orgs.clear();
        for o in reg.orgs().values() {
            let mut rec = OrgRecord::new(o.org);
            let auth_epoch = state
                .authority()
                .org(o.org)
                .map_or(1, |a| a.policy_epoch.max(1));
            rec.policy_epoch = PolicyEpoch::new(auth_epoch);
            rec.retired = !o.enabled || state.authority().org(o.org).is_some_and(|a| a.closing);
            let meta_key = format!("{INST_ORG_META_PREFIX}{}", o.org);
            if let Some(inst) = state.instances().get(&meta_key)
                && let Ok(om) = serde_json::from_slice::<PersistedOrgMeta>(&inst.value)
            {
                rec.delete_generation = om.delete_generation;
                rec.retired = rec.retired || om.retired;
            }
            self.orgs.insert(o.org, rec);
        }

        for p in reg.projects().values() {
            let org = self
                .orgs
                .entry(p.org)
                .or_insert_with(|| OrgRecord::new(p.org));
            let closing = state
                .authority()
                .projects()
                .get(&(p.org, p.project))
                .is_some_and(|pa| pa.closing);
            org.projects.insert(
                p.project,
                ProjectRecord {
                    id: p.project,
                    retired: !p.enabled || closing,
                    restricted_raw_sources: BTreeSet::new(),
                },
            );
        }

        for src in reg.sources().values() {
            if src.class == sp_control::registry::SourceClassPolicy::RestrictedRaw
                && let Some(org) = self.orgs.get_mut(&src.org)
                && let Some(proj) = org.projects.get_mut(&src.project)
            {
                if let Ok(sn) = SourceName::new(&src.name) {
                    proj.restricted_raw_sources.insert(sn);
                }
                if let Ok(sid) = SourceName::new(&src.source.to_string()) {
                    proj.restricted_raw_sources.insert(sid);
                }
            }
        }

        for m in reg.memberships().values() {
            if !m.active {
                continue;
            }
            let org = self
                .orgs
                .entry(m.org)
                .or_insert_with(|| OrgRecord::new(m.org));
            org.members.insert(m.user);
            if m.org_admin {
                org.admins.insert(m.user);
            }
        }

        for g in reg.role_grants().values() {
            if !g.enabled {
                continue;
            }
            let org = self
                .orgs
                .entry(g.org)
                .or_insert_with(|| OrgRecord::new(g.org));
            org.direct_grants
                .entry((g.principal, g.project))
                .or_default()
                .extend(g.permissions.iter().copied());
        }

        for t in reg.teams().values() {
            let org = self
                .orgs
                .entry(t.org)
                .or_insert_with(|| OrgRecord::new(t.org));
            org.teams.insert(
                t.team,
                TeamRecord {
                    id: t.team,
                    org_id: t.org,
                    enabled: t.enabled,
                    members: t.members.clone(),
                    projects: t.projects.clone(),
                    permissions: t.permissions.clone(),
                },
            );
        }

        for rr in reg.restricted_readers().values() {
            if !rr.enabled {
                continue;
            }
            if let Some(org) = self.orgs.get_mut(&rr.org) {
                let entry = org
                    .source_reader_grants
                    .entry((rr.principal, rr.project))
                    .or_default();
                if let Ok(sn) = SourceName::new(&rr.source_name) {
                    entry.insert(sn);
                }
                if let Ok(sid) = SourceName::new(&rr.source.to_string()) {
                    entry.insert(sid);
                }
            }
        }

        // Also project named source-reader ACLs persisted under `src_acl/{org}/{source}` so
        // structured sources that explicitly list artifact/source readers grant `allows_source`.
        for (k, v) in state.instances().iter() {
            let Some(rest) = k.strip_prefix("src_acl/") else {
                continue;
            };
            let Some((org_s, src_s)) = rest.split_once('/') else {
                continue;
            };
            let (Ok(org_id), Ok(src_id)) = (org_s.parse::<Id>(), src_s.parse::<Id>()) else {
                continue;
            };
            let Ok(acl) = serde_json::from_slice::<serde_json::Value>(&v.value) else {
                continue;
            };
            if acl.get("enabled").and_then(serde_json::Value::as_bool) == Some(false) {
                continue;
            }
            let Some(src_rec) = reg
                .sources()
                .values()
                .find(|s| s.org == org_id && s.source == src_id && !s.revoked)
            else {
                continue;
            };
            let Ok(sn) = SourceName::new(&src_rec.name) else {
                continue;
            };
            if let Some(readers) = acl.get("readers").and_then(serde_json::Value::as_array)
                && !readers.is_empty()
                && let Some(org) = self.orgs.get_mut(&org_id)
            {
                if let Some(proj) = org.projects.get_mut(&src_rec.project) {
                    proj.restricted_raw_sources.insert(sn.clone());
                    if let Ok(sid) = SourceName::new(&src_rec.source.to_string()) {
                        proj.restricted_raw_sources.insert(sid);
                    }
                }
                for rv in readers {
                    if let Some(rs) = rv.as_str()
                        && let Ok(principal) = rs.parse::<Id>()
                    {
                        let entry = org
                            .source_reader_grants
                            .entry((principal, src_rec.project))
                            .or_default();
                        entry.insert(sn.clone());
                        if let Ok(sid) = SourceName::new(&src_rec.source.to_string()) {
                            entry.insert(sid);
                        }
                    }
                }
            }
        }

        // 4. Sessions (from InstanceLedger mirrors).
        self.sessions_by_id.clear();
        self.session_id_by_digest.clear();
        for (k, inst) in state.instances().iter() {
            if !k.starts_with(INST_SESS_META_PREFIX) {
                continue;
            }
            if let Ok(ps) = serde_json::from_slice::<PersistedSessionMeta>(&inst.value)
                && let (Ok(id), Ok(user_id), Ok(digest)) = (
                    ps.id.parse::<Id>(),
                    ps.user_id.parse::<Id>(),
                    decode_hex_32(&ps.token_digest_hex),
                )
            {
                let sess = SessionRecord {
                    id,
                    user_id,
                    token_digest: digest,
                    csrf_token: ps.csrf_token,
                    created_at: Wall::from_nanos(ps.created_at_ns),
                    last_seen_at: Wall::from_nanos(ps.last_seen_at_ns),
                    reauthenticated_at: Wall::from_nanos(ps.reauthenticated_at_ns),
                    expires_at: Wall::from_nanos(ps.expires_at_ns),
                    revoked: ps.revoked,
                };
                self.session_id_by_digest.insert(digest, id);
                self.sessions_by_id.insert(id, sess);
            }
        }

        // 5. Server tokens (directly from RegistryLedger::api_tokens + release.write InstanceLedger records).
        self.server_tokens.clear();
        for tok in reg.api_tokens().values() {
            let digest = TokenDigest::from_bytes(tok.token_hash);
            self.server_tokens.insert(
                digest,
                ServerTokenRecord {
                    id: tok.token_id,
                    org: tok.org,
                    principal: tok.principal,
                    projects: tok.projects.clone(),
                    permissions: tok.permissions.clone(),
                    release_write: false,
                    issued_at: Wall::from_nanos(u64::try_from(tok.issued_at_ns).unwrap_or(0)),
                    expires_at: Wall::from_nanos(u64::try_from(tok.expires_at_ns).unwrap_or(0)),
                    digest,
                    revoked: tok.revoked,
                },
            );
        }
        for (k, inst) in state.instances().iter() {
            if !k.starts_with("tok/release/") {
                continue;
            }
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&inst.value)
                && let (Some(id_s), Some(org_s), Some(p_s), Some(d_s)) = (
                    v.get("id").and_then(serde_json::Value::as_str),
                    v.get("org").and_then(serde_json::Value::as_str),
                    v.get("p").and_then(serde_json::Value::as_str),
                    v.get("d").and_then(serde_json::Value::as_str),
                )
                && let (Ok(id), Ok(org), Ok(principal), Ok(digest_bytes)) = (
                    id_s.parse::<Id>(),
                    org_s.parse::<Id>(),
                    p_s.parse::<Id>(),
                    decode_hex_32(d_s),
                )
            {
                let digest = TokenDigest::from_bytes(digest_bytes);
                let mut projects = BTreeSet::new();
                if let Some(arr) = v.get("pr").and_then(serde_json::Value::as_array) {
                    for pv in arr {
                        if let Some(ps) = pv.as_str()
                            && let Ok(pid) = ps.parse::<Id>()
                        {
                            projects.insert(pid);
                        }
                    }
                }
                let issued_at = v.get("i").and_then(serde_json::Value::as_u64).unwrap_or(0);
                let expires_at = v.get("e").and_then(serde_json::Value::as_u64).unwrap_or(0);
                let revoked = v
                    .get("r")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                self.server_tokens.insert(
                    digest,
                    ServerTokenRecord {
                        id,
                        org,
                        principal,
                        projects,
                        permissions: BTreeSet::new(),
                        release_write: true,
                        issued_at: Wall::from_nanos(issued_at),
                        expires_at: Wall::from_nanos(expires_at),
                        digest,
                        revoked,
                    },
                );
            }
        }

        // 6. Browser keys: hydrate directly from durable `RegistryLedger::sources()` (no 512-byte
        // InstanceLedger cap on `allowed_origins`), plus any legacy InstanceLedger mirrors.
        self.browser_keys.clear();
        for src in reg.sources().values() {
            if src.kind != sp_control::registry::SourceKind::Browser {
                continue;
            }
            let digest = TokenDigest::from_bytes(src.credential_hash);
            self.browser_keys.insert(
                digest,
                PublicBrowserKeyRecord {
                    id: src.source,
                    org: src.org,
                    project: src.project,
                    source_id: src.source,
                    allowed_origins: src.allowed_origins.clone(),
                    rate_limit_per_min: 600,
                    digest,
                    revoked: src.revoked,
                },
            );
        }
        for (k, inst) in state.instances().iter() {
            if !k.starts_with(INST_BKEY_PREFIX) {
                continue;
            }
            if let Ok(pb) = serde_json::from_slice::<PersistedBrowserKey>(&inst.value)
                && let (Ok(id), Ok(org_id), Ok(project_id), Ok(source_id), Ok(digest_bytes)) = (
                    pb.id.parse::<Id>(),
                    pb.org_id.parse::<Id>(),
                    pb.project_id.parse::<Id>(),
                    pb.source_id.parse::<Id>(),
                    decode_hex_32(&pb.digest_hex),
                )
            {
                let digest = TokenDigest::from_bytes(digest_bytes);
                if self.browser_keys.contains_key(&digest) {
                    continue;
                }
                let src_opt = reg.source(org_id, project_id, source_id);
                let revoked = pb.revoked || src_opt.is_some_and(|s| s.revoked);
                let allowed_origins = src_opt
                    .map(|s| s.allowed_origins.clone())
                    .filter(|o| !o.is_empty())
                    .unwrap_or(pb.allowed_origins);
                self.browser_keys.insert(
                    digest,
                    PublicBrowserKeyRecord {
                        id,
                        org: org_id,
                        project: project_id,
                        source_id,
                        allowed_origins,
                        rate_limit_per_min: 600,
                        digest,
                        revoked,
                    },
                );
            }
        }

        // 7. Elevations (from RegistryLedger::elevations).
        self.elevations.clear();
        for ev in reg.elevations().values() {
            if ev.revoked {
                continue;
            }
            let issued_at = Wall::from_nanos(u64::try_from(ev.granted_at_ns).unwrap_or(0));
            let expires_at = Wall::from_nanos(u64::try_from(ev.expires_at_ns).unwrap_or(0));
            let rec = ElevationRecord {
                audit_id: ev.elevation_id,
                audit_seq: ev.version,
                principal: ev.principal,
                session_id: ev.session_id,
                reason: ev.reason.clone(),
                target_orgs: ev.orgs.clone(),
                issued_at,
                expires_at,
            };
            self.elevations.insert(ev.elevation_id, rec);
        }
    }

    pub fn audit_log(&self) -> &AuditLog {
        &self.audit_log
    }

    pub fn get_bootstrap_record(&self) -> Option<&BootstrapTokenRecord> {
        self.bootstrap.as_ref()
    }

    pub fn list_server_tokens_for_org(&self, org_id: Id) -> Vec<ServerTokenRecord> {
        self.server_tokens
            .values()
            .filter(|t| t.org == org_id)
            .cloned()
            .collect()
    }

    pub fn find_server_token_by_id(&self, org_id: Id, id: Id) -> Option<ServerTokenRecord> {
        self.server_tokens
            .values()
            .find(|t| t.org == org_id && t.id == id)
            .cloned()
    }

    pub fn find_server_token_by_token_id(&self, id: Id) -> Option<ServerTokenRecord> {
        self.server_tokens.values().find(|t| t.id == id).cloned()
    }

    pub fn put_browser_key_for_source(
        &mut self,
        source_id: Id,
        key: PublicBrowserKeyRecord,
    ) -> Result<(), Fault> {
        // When the backing `SourceRecord` already exists in `RegistryLedger`, it durably stores
        // `credential_hash`, `allowed_origins` (without the 512-byte InstanceLedger cap), and
        // `revoked`; only fall back to InstanceLedger when used standalone without a SourceRecord.
        let exists_in_registry = {
            let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            ctl.state()
                .registry()
                .source(key.org, key.project, source_id)
                .is_some()
        };
        if !exists_in_registry {
            let persisted = PersistedBrowserKey {
                id: key.id.to_string(),
                org_id: key.org.to_string(),
                project_id: key.project.to_string(),
                source_id: source_id.to_string(),
                digest_hex: hex_encode(key.digest.as_bytes()),
                allowed_origins: key.allowed_origins.clone(),
                revoked: key.revoked,
            };
            let bytes = serde_json::to_vec(&persisted)
                .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            self.commit_instance_kv(format!("{INST_BKEY_PREFIX}{}", key.id), bytes)?;
        }
        self.browser_keys.insert(key.digest, key);
        Ok(())
    }

    fn commit_control_body(&self, scope: CommandScope, body: Body) -> Result<(), Fault> {
        let now_ns = i64::try_from(self.clock.now_wall().as_nanos()).unwrap_or(i64::MAX);
        let cmd = Command {
            id: OsRng.random_id(),
            issued_at_ns: now_ns,
            scope,
            precondition: Precondition::None,
            body,
        };
        let mut ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        let (outcome, _) = ctl
            .commit_command(cmd, now_ns, 1)
            .map_err(|e| e.to_fault())?;
        match outcome {
            Outcome::Applied(_) => Ok(()),
            Outcome::NotCommitted(u) => Err(*u.fault()),
            Outcome::Ambiguous(u) => Err(*u.fault()),
            Outcome::AppliedRejected(r) => Err(*r.fault()),
        }
    }

    fn commit_instance_kv(&self, key: String, value: Vec<u8>) -> Result<(), Fault> {
        if value.len() > sp_control::command::MAX_INSTANCE_VALUE_BYTES {
            return Err(Fault::from(Cause::TooLarge));
        }
        self.commit_control_body(
            CommandScope::InstanceAdmin,
            Body::PutInstanceRecord { key, value },
        )
    }

    /// Commits a bump to an org's delete generation durably.
    pub fn persist_org_delete_generation(
        &mut self,
        org_id: Id,
        del_gen: u64,
        retired: bool,
    ) -> Result<(), Fault> {
        let meta = PersistedOrgMeta {
            delete_generation: del_gen,
            retired,
        };
        let bytes = serde_json::to_vec(&meta)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        self.commit_instance_kv(format!("{INST_ORG_META_PREFIX}{org_id}"), bytes)?;
        if let Some(org) = self.orgs.get_mut(&org_id) {
            org.delete_generation = del_gen;
            org.retired = retired;
        }
        Ok(())
    }
}

impl<D> AuthStore for ControlRegistryStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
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
        let pw_bytes = user
            .password_hash
            .as_ref()
            .map(|h| h.as_str().as_bytes().to_vec())
            .unwrap_or_else(|| b"unusable-no-local-password".to_vec());
        let rng = OsRng;
        self.commit_control_body(
            CommandScope::InstanceAdmin,
            Body::UpsertUser {
                user: user.id,
                email: user.email.clone(),
                password_hash: pw_bytes,
                instance_admin: user.is_instance_admin,
                enabled: !user.disabled,
                actor: user.id,
                audit_id: rng.random_id(),
                request_id: rng.random_id(),
                reason: "user_upsert".to_owned(),
            },
        )?;

        if user.totp_secret.is_some()
            || user.last_totp_step.is_some()
            || !user.recovery_hashes.is_empty()
        {
            if let Some(ref env) = user.totp_secret {
                let env_bytes = env
                    .encode_compact()
                    .map_err(|_| Fault::from(Cause::FailedClosed))?
                    .into_bytes();
                let recov: Vec<[u8; 32]> =
                    user.recovery_hashes.iter().map(|h| *h.as_bytes()).collect();
                self.commit_control_body(
                    CommandScope::LoginScoped { principal: user.id },
                    Body::SetTotp {
                        principal: user.id,
                        encrypted_secret_envelope: env_bytes,
                        key_id: env.key_id.clone(),
                        enabled: true,
                        recovery_code_hashes: recov,
                    },
                )?;
            }
            if user.last_totp_step.is_some() {
                let meta = PersistedUserMeta {
                    last_totp_step: user.last_totp_step,
                };
                if let Ok(bytes) = serde_json::to_vec(&meta) {
                    self.commit_instance_kv(format!("{INST_USER_META_PREFIX}{}", user.id), bytes)?;
                }
            }
        }
        self.users.insert(user.id, user);
        Ok(())
    }

    fn get_org(&self, org: Id) -> Result<Option<OrgRecord>, Fault> {
        let mut found = match self.orgs.get(&org) {
            Some(o) => o.clone(),
            None => return Ok(None),
        };
        // Always reflect the authoritative control policy_epoch & closing flag.
        let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(auth) = ctl.state().authority().org(org) {
            if auth.policy_epoch > found.policy_epoch.get() {
                found.policy_epoch = PolicyEpoch::new(auth.policy_epoch);
            }
            if auth.closing {
                found.retired = true;
            }
        }
        Ok(Some(found))
    }

    fn put_org(&mut self, org: OrgRecord) -> Result<(), Fault> {
        let rng = OsRng;
        let actor = org
            .admins
            .iter()
            .next()
            .copied()
            .unwrap_or_else(|| rng.random_id());
        let name = {
            let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            ctl.state()
                .registry()
                .org(org.id)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| format!("org-{}", &org.id.to_string()[..8]))
        };
        self.commit_control_body(
            CommandScope::InstanceAdmin,
            Body::UpsertOrg {
                org: org.id,
                name,
                enabled: !org.retired,
                actor,
                audit_id: rng.random_id(),
                request_id: rng.random_id(),
                reason: "org_sync".to_owned(),
            },
        )?;
        self.persist_org_delete_generation(org.id, org.delete_generation, org.retired)?;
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
        let ctl_sess = {
            let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            ctl.state()
                .registry()
                .session(session.user_id, session.id)
                .map(|s| s.revoked)
        };
        if session.revoked {
            if ctl_sess == Some(false) {
                self.commit_control_body(
                    CommandScope::LoginScoped {
                        principal: session.user_id,
                    },
                    Body::RevokeSession {
                        principal: session.user_id,
                        session_id: session.id,
                    },
                )?;
            }
        } else if ctl_sess.is_none() {
            let csrf_hash = sha256(session.csrf_token.as_bytes());
            let exp_ns = i64::try_from(session.expires_at.as_nanos()).unwrap_or(i64::MAX);
            self.commit_control_body(
                CommandScope::LoginScoped {
                    principal: session.user_id,
                },
                Body::CreateSession {
                    principal: session.user_id,
                    session_id: session.id,
                    session_token_hash: session.token_digest,
                    csrf_token_hash: csrf_hash,
                    expires_at_ns: exp_ns.max(1),
                },
            )?;
        }

        let ps = PersistedSessionMeta {
            id: session.id.to_string(),
            user_id: session.user_id.to_string(),
            token_digest_hex: hex_encode(&session.token_digest),
            csrf_token: session.csrf_token.clone(),
            created_at_ns: session.created_at.as_nanos(),
            last_seen_at_ns: session.last_seen_at.as_nanos(),
            reauthenticated_at_ns: session.reauthenticated_at.as_nanos(),
            expires_at_ns: session.expires_at.as_nanos(),
            revoked: session.revoked,
        };
        let bytes = serde_json::to_vec(&ps)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        self.commit_instance_kv(format!("{INST_SESS_META_PREFIX}{}", session.id), bytes)?;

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
        let rng = OsRng;
        if token.release_write && token.permissions.is_empty() {
            // `Body::IssueApiToken` requires non-empty standard permissions in `sp-control`;
            // persist narrow `release.write`-only tokens durably in InstanceLedger.
            let key = format!("tok/release/{}/{}", token.org, token.id);
            let doc = serde_json::json!({
                "id": token.id.to_string(),
                "org": token.org.to_string(),
                "p": token.principal.to_string(),
                "pr": token.projects.iter().map(Id::to_string).collect::<Vec<_>>(),
                "d": sp_model::format_hash_hex(token.digest.as_bytes()),
                "i": token.issued_at.as_nanos(),
                "e": token.expires_at.as_nanos(),
                "r": token.revoked,
            });
            if let Ok(val) = serde_json::to_vec(&doc)
                && val.len() <= sp_control::command::MAX_INSTANCE_VALUE_BYTES
            {
                let _ = self.commit_control_body(
                    CommandScope::InstanceAdmin,
                    Body::PutInstanceRecord { key, value: val },
                );
            }
            self.server_tokens.insert(token.digest, token);
            return Ok(());
        }
        let exists_in_ctl = {
            let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            ctl.state()
                .registry()
                .api_token(token.org, token.id)
                .is_some()
        };
        if token.revoked && exists_in_ctl {
            self.commit_control_body(
                CommandScope::OrgScoped { org: token.org },
                Body::RevokeApiToken {
                    org: token.org,
                    token_id: token.id,
                    actor: token.principal,
                    audit_id: rng.random_id(),
                    request_id: rng.random_id(),
                    reason: "token_revoke".to_owned(),
                },
            )?;
        } else if !exists_in_ctl {
            let exp_ns = i64::try_from(token.expires_at.as_nanos()).unwrap_or(i64::MAX);
            self.commit_control_body(
                CommandScope::OrgScoped { org: token.org },
                Body::IssueApiToken {
                    org: token.org,
                    token_id: token.id,
                    principal: token.principal,
                    token_hash: *token.digest.as_bytes(),
                    projects: token.projects.clone(),
                    permissions: token.permissions.clone(),
                    expires_at_ns: exp_ns.max(1),
                    actor: token.principal,
                    audit_id: rng.random_id(),
                    request_id: rng.random_id(),
                    reason: "token_issue".to_owned(),
                },
            )?;
        }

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
        let source_id = key.id;
        self.put_browser_key_for_source(source_id, key)
    }

    fn get_bootstrap(&self) -> Result<Option<BootstrapTokenRecord>, Fault> {
        Ok(self.bootstrap.clone())
    }

    fn put_bootstrap(&mut self, bootstrap: BootstrapTokenRecord) -> Result<(), Fault> {
        let pb = PersistedBootstrap {
            digest_hex: hex_encode(bootstrap.digest().as_bytes()),
            consumed: bootstrap.is_consumed(),
        };
        let bytes = serde_json::to_vec(&pb)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        self.commit_instance_kv(INST_BOOTSTRAP_KEY.to_owned(), bytes)?;
        self.bootstrap = Some(bootstrap);
        Ok(())
    }

    fn get_elevation(&self, audit_id: Id) -> Result<Option<ElevationRecord>, Fault> {
        Ok(self.elevations.get(&audit_id).cloned())
    }

    fn put_elevation(&mut self, elevation: ElevationRecord) -> Result<(), Fault> {
        let ttl_ns = i64::try_from(
            elevation
                .expires_at
                .as_nanos()
                .saturating_sub(elevation.issued_at.as_nanos()),
        )
        .unwrap_or(sp_control::registry::MAX_ELEVATION_LIFETIME_NS)
        .clamp(1, sp_control::registry::MAX_ELEVATION_LIFETIME_NS);
        let rng = OsRng;
        self.commit_control_body(
            CommandScope::LoginScoped {
                principal: elevation.principal,
            },
            Body::GrantElevation {
                elevation_id: elevation.audit_id,
                principal: elevation.principal,
                session_id: elevation.session_id,
                orgs: elevation.target_orgs.clone(),
                ttl_ns,
                audit_id: rng.random_id(),
                request_id: rng.random_id(),
                reason: elevation.reason.clone(),
            },
        )?;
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
        let ctl_org = {
            let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            if ctl.is_latched() {
                return Err(Fault::at(Stage::NotCommitted, Cause::Latched));
            }
            org.unwrap_or_else(|| ctl.state().control_group())
        };
        let target_id = targets.first().copied().unwrap_or(principal);
        let ctl_action = match action {
            "bootstrap_admin" => AuditAction::Bootstrap,
            "elevate" => AuditAction::ElevationGrant,
            "elevated_read" | "query.read" | "query.format" | "query.discover"
            | "query.exemplars" => AuditAction::ElevatedRead,
            "issue_erase_capability" => AuditAction::ScopeDeletion,
            _ => AuditAction::OrgUpsert,
        };
        let safe_reason = if reason.trim().is_empty() {
            "audit"
        } else {
            reason
        };
        self.commit_control_body(
            CommandScope::InstanceAdmin,
            Body::Audit {
                audit_id: OsRng.random_id(),
                principal,
                org: ctl_org,
                action: ctl_action,
                target_id,
                policy_epoch: policy_epoch.get(),
                outcome_code: u8::from(outcome == AuditOutcome::Allowed),
                request_id,
                reason: safe_reason.to_owned(),
            },
        )?;
        self.audit_log
            .append(
                org,
                principal,
                action,
                targets,
                safe_reason,
                policy_epoch,
                outcome,
                request_id,
                now,
            )
            .cloned()
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))
    }
}
