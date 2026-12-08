// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Production [`sp_httpapi::ArtifactsBackend`] backed by durable 256 KiB fragment storage
//! (`DiskBackedBlobStore`), per-record `ControlDomain` artifact reference commits
//! (`Body::CommitArtifactRef`), and chunk-by-chunk release revalidation (`C07-1`, `C07-2`,
//! `C11-3`, `O34-1`, `P-artifacts-1..4`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use sp_artifacts::artifacts::{
    ARTIFACT_BUNDLE_LIMIT, ArtifactAuthChannel, ArtifactAuthorizer, ArtifactBlobStore,
    ArtifactCancelProof, ArtifactControlStore, ArtifactQuotaReservation, ArtifactReferenceIntent,
    ArtifactSourcePolicy, BlobManifest, BlobReceipt, DiskBackedBlobStore, IdWrapper, IntentState,
    ReferenceLedger, is_retained_at, parse_multipart_upload,
};
use sp_auth::service::AuthStore;
use sp_auth::{Permission, Scope, SourceName};
use sp_control::command::{Body, Command, CommandScope, Precondition};
use sp_control::store::ControlDomain;
use sp_durablefs::DurableDisk;
use sp_httpapi::Bytes;
use sp_httpapi::backends::{
    ArtifactDownloadResponse, ArtifactReadOp, ArtifactReadRequest, ArtifactsBackend, AuthContext,
    BoxFuture, ByteChunkStream, CallerIdentity,
};
use sp_httpapi::fault_table::HttpFault;
use sp_model::{
    Cause, Fault, Id, InvalidReason, Outcome, format_canonical_i64, format_canonical_u64,
    format_hash_hex, sha256,
};
use sp_sim::Clock;
use sp_storage::entry::EntityKind;

use crate::crypto::OsRng;
use crate::node::AppCore;
use crate::phase5::state_store::Phase5StateStore;
use crate::phase5::{
    ClosingDiskAdapter, authorize_caller_scope, parse_id, state_delete_generation,
    state_org_closing, state_policy_epoch, state_project_closing,
};
use crate::registry_store::ControlRegistryStore;

/// Shared handle around [`DiskBackedBlobStore`] implementing [`ArtifactBlobStore`].
pub struct SharedBlobStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    inner: Arc<DiskBackedBlobStore<ClosingDiskAdapter<D>>>,
}

impl<D> Clone for SharedBlobStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<D> SharedBlobStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    pub fn new(inner: Arc<DiskBackedBlobStore<ClosingDiskAdapter<D>>>) -> Self {
        Self { inner }
    }

    pub fn inner(&self) -> &Arc<DiskBackedBlobStore<ClosingDiskAdapter<D>>> {
        &self.inner
    }
}

impl<D> ArtifactBlobStore for SharedBlobStore<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + 'static,
{
    fn write_blob(&self, manifest: &BlobManifest, bytes: &[u8]) -> Result<BlobReceipt, Fault> {
        self.inner.write_blob(manifest, bytes)
    }

    fn verify_blob(&self, receipt: &BlobReceipt) -> Result<(), Fault> {
        self.inner.verify_blob(receipt)
    }

    fn read_blob_fragment(&self, receipt: &BlobReceipt, ordinal: u32) -> Result<Vec<u8>, Fault> {
        self.inner.read_blob_fragment(receipt, ordinal)
    }

    fn gc_unreferenced_blob(&self, proof: &ArtifactCancelProof) -> Result<bool, Fault> {
        self.inner.gc_unreferenced_blob(proof)
    }
}

type ArtifactBindingKey = (Id, Id, Id, String, String);
type ArtifactBindingValue = (Id, [u8; 32], [u8; 32], Id);

#[derive(Default)]
struct ArtifactControlInner {
    reservations: BTreeMap<(Id, Id, Id, bool), ArtifactQuotaReservation>,
    bindings: BTreeMap<ArtifactBindingKey, ArtifactBindingValue>,
    intents: BTreeMap<(Id, Id, Id), ArtifactReferenceIntent>,
    cancellations: BTreeMap<(Id, Id, Id), ArtifactCancelProof>,
    ledgers: BTreeMap<(Id, Id, Id), ReferenceLedger>,
    org_quota_charged: BTreeMap<Id, u64>,
    deleted_roots: BTreeSet<(Id, Id, Id)>,
}

/// Durable [`ArtifactControlStore`] backed by [`ControlDomain`] (`Body::CommitArtifactRef`,
/// `Body::CancelArtifactRef`, live org `delete_generations` / `entity_deletions`) and atomic
/// on-disk [`Phase5StateStore`] persistence for full [`ArtifactReferenceIntent`] manifests,
/// [`ReferenceLedger`]s, and [`ArtifactCancelProof`]s across node restarts.
pub struct AppArtifactControl<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    control: Arc<Mutex<ControlDomain<D>>>,
    clock: Arc<dyn Clock + Send + Sync>,
    state_store: Arc<Phase5StateStore>,
    inner: Arc<Mutex<ArtifactControlInner>>,
}

impl<D> Clone for AppArtifactControl<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn clone(&self) -> Self {
        Self {
            control: self.control.clone(),
            clock: self.clock.clone(),
            state_store: self.state_store.clone(),
            inner: self.inner.clone(),
        }
    }
}

impl<D> AppArtifactControl<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(
        control: Arc<Mutex<ControlDomain<D>>>,
        clock: Arc<dyn Clock + Send + Sync>,
        state_store: Arc<Phase5StateStore>,
    ) -> Self {
        let mut inner = ArtifactControlInner::default();
        for intent in state_store.load_artifact_intents() {
            let org = intent.map.manifest.org.0;
            let project = intent.map.manifest.project.0;
            let root = intent.id.0;
            inner.bindings.insert(
                (
                    org,
                    project,
                    intent.map.manifest.build.0,
                    intent.map.manifest.debug_id.clone(),
                    intent.map.manifest.path.clone(),
                ),
                (
                    intent.map.manifest.source.0,
                    intent.map.manifest.generated_sha256,
                    intent.map.manifest.map_sha256,
                    root,
                ),
            );
            inner.intents.insert((org, project, root), intent);
        }
        inner.ledgers = state_store.load_artifact_ledgers();
        for proof in state_store.load_artifact_cancels() {
            inner
                .cancellations
                .insert((proof.org.0, proof.project.0, proof.root.0), proof);
        }
        {
            let ctl = control.lock().unwrap_or_else(PoisonError::into_inner);
            for (k, v) in ctl.state().instances().iter() {
                if k.starts_with("art/intent/")
                    && let Ok(intent) = serde_json::from_slice::<ArtifactReferenceIntent>(&v.value)
                {
                    let org = intent.map.manifest.org.0;
                    let project = intent.map.manifest.project.0;
                    let root = intent.id.0;
                    inner
                        .bindings
                        .entry((
                            org,
                            project,
                            intent.map.manifest.build.0,
                            intent.map.manifest.debug_id.clone(),
                            intent.map.manifest.path.clone(),
                        ))
                        .or_insert((
                            intent.map.manifest.source.0,
                            intent.map.manifest.generated_sha256,
                            intent.map.manifest.map_sha256,
                            root,
                        ));
                    inner.intents.entry((org, project, root)).or_insert(intent);
                }
            }
        }
        Self {
            control,
            clock,
            state_store,
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    pub fn mark_deleted(&self, org: Id, project: Id, root: Id) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .deleted_roots
            .insert((org, project, root));
    }

    fn commit_control(&self, org: Id, body: Body) -> Result<u64, Fault> {
        self.commit_scoped(CommandScope::OrgScoped { org }, body)
    }

    fn commit_scoped(&self, scope: CommandScope, body: Body) -> Result<u64, Fault> {
        let now_ns = i64::try_from(self.clock.now_wall().as_nanos()).unwrap_or(0);
        let cmd = Command {
            id: OsRng.random_id(),
            issued_at_ns: now_ns,
            scope,
            precondition: Precondition::None,
            body,
        };
        let mut ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        let (out, _cut) = ctl
            .commit_command(cmd, now_ns, 1)
            .map_err(|e| e.to_fault())?;
        ctl.authority().publish_from_state(ctl.state());
        match out {
            Outcome::Applied(_) => Ok(ctl.state().applied_index()),
            Outcome::NotCommitted(u) => Err(*u.fault()),
            Outcome::Ambiguous(u) => Err(*u.fault()),
            Outcome::AppliedRejected(r) => Err(*r.fault()),
        }
    }
}

impl<D> ArtifactControlStore for AppArtifactControl<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn reserve_artifact(
        &self,
        manifest: &BlobManifest,
        _source_name: &str,
    ) -> Result<ArtifactQuotaReservation, Fault> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let root_key = (manifest.org.0, manifest.project.0, manifest.root.0);
        if g.cancellations.contains_key(&root_key) {
            return Err(Fault::from(Cause::Conflict));
        }

        let bind_key = (
            manifest.org.0,
            manifest.project.0,
            manifest.build.0,
            manifest.debug_id.clone(),
            manifest.path.clone(),
        );
        if let Some(&(src, gen_h, map_h, existing_root)) = g.bindings.get(&bind_key)
            && (src != manifest.source.0
                || gen_h != manifest.generated_sha256
                || map_h != manifest.map_sha256
                || existing_root != manifest.root.0)
        {
            return Err(Fault::from(Cause::Conflict));
        }

        let res_key = (
            manifest.org.0,
            manifest.project.0,
            manifest.root.0,
            manifest.private_sources,
        );
        if let Some(existing) = g.reservations.get(&res_key) {
            if existing.manifest.hash != manifest.hash
                || existing.manifest.size != manifest.size
                || existing.manifest.generated_sha256 != manifest.generated_sha256
                || existing.manifest.map_sha256 != manifest.map_sha256
            {
                return Err(Fault::from(Cause::Conflict));
            }
            return Ok(existing.clone());
        }

        *g.org_quota_charged.entry(manifest.org.0).or_insert(0) += manifest.size;
        g.bindings.insert(
            bind_key,
            (
                manifest.source.0,
                manifest.generated_sha256,
                manifest.map_sha256,
                manifest.root.0,
            ),
        );

        let mut rid_bytes = [0u8; 16];
        rid_bytes.copy_from_slice(
            &sha256(
                &[
                    manifest.root.0.as_bytes().as_slice(),
                    &[u8::from(manifest.private_sources)],
                ]
                .concat(),
            )[..16],
        );
        if rid_bytes == [0u8; 16] {
            rid_bytes[15] = 1;
        }
        let reservation = ArtifactQuotaReservation {
            reservation_id: Id::from_bytes(rid_bytes).expect("nonzero"),
            org: manifest.org.0,
            project: manifest.project.0,
            source: manifest.source.0,
            root: manifest.root.0,
            charged_bytes: manifest.size,
            manifest: manifest.clone(),
        };
        g.reservations.insert(res_key, reservation.clone());
        Ok(reservation)
    }

    fn publish_artifact(
        &self,
        mut intent: ArtifactReferenceIntent,
    ) -> Result<ArtifactReferenceIntent, Fault> {
        let org = intent.map.manifest.org.0;
        let project = intent.map.manifest.project.0;
        let root = intent.id.0;
        let key = (org, project, root);

        {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if g.cancellations.contains_key(&key) {
                return Err(Fault::from(Cause::Conflict));
            }
            if let Some(existing) = g.intents.get(&key) {
                if existing.map.hash == intent.map.hash && existing.sources == intent.sources {
                    return Ok(existing.clone());
                }
                return Err(Fault::from(Cause::Conflict));
            }
        }

        let reservation_id = {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.reservations
                .get(&(org, project, root, false))
                .map(|r| r.reservation_id)
                .unwrap_or(root)
        };
        let total_bytes =
            intent.map.manifest.size + intent.sources.as_ref().map_or(0, |s| s.manifest.size);
        let fragment_count = (intent.map.fragments.len()
            + intent.sources.as_ref().map_or(0, |s| s.fragments.len()))
            as u32;

        // Commit per-record ArtifactRef durably in ControlDomain workflow_ledger (C07-2).
        let applied = self.commit_control(
            org,
            Body::CommitArtifactRef {
                org,
                project,
                artifact_id: root,
                owner_slot: intent.map.owner_slot,
                reservation_id,
                fragment_count,
                total_bytes,
                content_sha256: intent.map.hash,
                fragments_verified: true,
            },
        )?;
        intent.control_revision = applied;
        intent.state = IntentState::Published;

        // Atomically persist full intent descriptor (all 256 KiB fragment manifests & hashes)
        // on disk so published artifacts survive restarts without hitting InstanceLedger's 660 B cap.
        self.state_store
            .save_artifact_intent(&intent)
            .map_err(|_| Fault::from(Cause::FailedClosed))?;

        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.intents.insert(key, intent.clone());
        Ok(intent)
    }

    fn lookup_artifact(
        &self,
        org: Id,
        project: Id,
        id: Id,
    ) -> Result<Option<ArtifactReferenceIntent>, Fault> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(g.intents.get(&(org, project, id)).cloned())
    }

    fn cancel_artifact(
        &self,
        org: Id,
        project: Id,
        root: Id,
        command_id: Id,
    ) -> Result<ArtifactCancelProof, Fault> {
        let key = (org, project, root);
        let res = {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if g.intents.contains_key(&key) {
                return Err(Fault::from(Cause::Conflict));
            }
            if let Some(existing) = g.cancellations.get(&key) {
                return Ok(existing.clone());
            }
            g.reservations
                .get(&(org, project, root, false))
                .cloned()
                .ok_or_else(|| Fault::from(Cause::NotFound))?
        };
        let owner_slot = sp_artifacts::artifacts::artifact_owner_slot(org, project, root).get();
        let rev = self.commit_control(
            org,
            Body::CancelArtifactRef {
                org,
                project,
                artifact_id: root,
                owner_slot,
                reservation_id: res.reservation_id,
            },
        )?;
        let proof = ArtifactCancelProof {
            org: IdWrapper(org),
            project: IdWrapper(project),
            root: IdWrapper(root),
            command_id: IdWrapper(command_id),
            control_revision: rev,
            reservation_id: IdWrapper(res.reservation_id),
            manifest_hash: res.manifest.hash,
        };
        let _ = self.state_store.save_artifact_cancel(&proof);
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.cancellations.insert(key, proof.clone());
        Ok(proof)
    }

    fn verify_cancel_proof(&self, proof: &ArtifactCancelProof) -> Result<(), Fault> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (proof.org.0, proof.project.0, proof.root.0);
        if g.intents.contains_key(&key) {
            return Err(Fault::from(Cause::Conflict));
        }
        match g.cancellations.get(&key) {
            Some(stored) if stored == proof => Ok(()),
            _ => Err(Fault::from(Cause::Forbidden)),
        }
    }

    fn delete_generation(&self, org: Id) -> Result<u64, Fault> {
        let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(state_delete_generation(ctl.state(), org))
    }

    fn is_deleted(&self, org: Id, project: Id, root: Id) -> Result<bool, Fault> {
        if self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .deleted_roots
            .contains(&(org, project, root))
        {
            return Ok(true);
        }
        let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        let wf = ctl.state().workflow();
        let entity_deleted = wf.entity_deletions().values().any(|d| {
            d.org == org
                && d.project == project
                && d.kind == EntityKind::Artifact
                && d.entity_id == root
        });
        if entity_deleted {
            return Ok(true);
        }
        // Also respect org/project retirement or closing flags.
        let retired_org = state_org_closing(ctl.state(), org);
        let retired_proj = state_project_closing(ctl.state(), org, project);
        Ok(retired_org || retired_proj)
    }

    fn ledger(&self, org: Id, project: Id, root: Id) -> Result<ReferenceLedger, Fault> {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(g.ledgers
            .get(&(org, project, root))
            .cloned()
            .unwrap_or_default())
    }

    fn update_ledger<T>(
        &self,
        org: Id,
        project: Id,
        root: Id,
        f: impl FnOnce(&mut ReferenceLedger) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = g.ledgers.entry((org, project, root)).or_default();
        let out = f(entry)?;
        let _ = self
            .state_store
            .save_artifact_ledger(org, project, root, entry);
        Ok(out)
    }
}

/// Live [`ArtifactAuthorizer`] checking org policy epoch, active credentials, and source policy
/// status against `ControlDomain` + `AuthService` on every read/chunk release (`P-artifacts-3`).
pub struct AppArtifactAuthorizer<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    control: Arc<Mutex<ControlDomain<D>>>,
    auth: Arc<Mutex<sp_auth::service::AuthService<ControlRegistryStore<D>>>>,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl<D> Clone for AppArtifactAuthorizer<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn clone(&self) -> Self {
        Self {
            control: self.control.clone(),
            auth: self.auth.clone(),
            clock: self.clock.clone(),
        }
    }
}

impl<D> AppArtifactAuthorizer<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(
        control: Arc<Mutex<ControlDomain<D>>>,
        auth: Arc<Mutex<sp_auth::service::AuthService<ControlRegistryStore<D>>>>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        Self {
            control,
            auth,
            clock,
        }
    }
}

impl<D> ArtifactAuthorizer for AppArtifactAuthorizer<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn revalidate(&self, scope: &Scope) -> Result<(), Fault> {
        let now = self.clock.now_mono();
        if !scope.lease_valid(now) {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        let (current_epoch, member_active) = {
            let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
            if state_org_closing(ctl.state(), scope.org()) {
                return Err(Fault::from(Cause::Forbidden));
            }
            let epoch = state_policy_epoch(ctl.state(), scope.org());
            let active = ctl
                .state()
                .registry()
                .membership(scope.org(), scope.principal())
                .is_some_and(|m| m.active);
            (epoch, active)
        };
        if scope.policy_epoch().get() < current_epoch {
            return Err(Fault::from(Cause::Forbidden));
        }
        let auth = self.auth.lock().unwrap_or_else(PoisonError::into_inner);
        let is_admin = auth
            .store()
            .get_user(scope.principal())
            .ok()
            .flatten()
            .is_some_and(|u| u.is_instance_admin);
        if !member_active && !is_admin {
            return Err(Fault::from(Cause::Forbidden));
        }
        Ok(())
    }

    fn source_policy(
        &self,
        scope: &Scope,
        project: Id,
        source: Id,
        _build: Id,
        _require_source_content: bool,
    ) -> Result<ArtifactSourcePolicy, Fault> {
        let ctl = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        let reg = ctl.state().registry();
        let Some(src) = reg.source(scope.org(), project, source) else {
            return Err(Fault::from(Cause::NotFound));
        };
        let source_name = SourceName::new(&src.name)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let closed_or_revoked = src.revoked
            || state_org_closing(ctl.state(), scope.org())
            || state_project_closing(ctl.state(), scope.org(), project);
        let max_bytes = reg
            .typed_policy(scope.org(), project, source)
            .map(|p| p.byte_cap.min(ARTIFACT_BUNDLE_LIMIT))
            .filter(|&b| b > 0)
            .unwrap_or(ARTIFACT_BUNDLE_LIMIT);
        Ok(ArtifactSourcePolicy {
            source_name,
            max_bytes,
            policy_revision: src.active_policy_revision.max(1),
            allow_source_content: true,
            closed_or_revoked,
        })
    }
}

/// `'static + Send` chunk-by-chunk stream revalidating scope, policy epoch, source revocation,
/// effective retention, and delete generation BEFORE and AFTER every 256 KiB fragment fetch
/// (`P-artifacts-3`).
struct OwnedArtifactChunkStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
    scope: Scope,
    project: Id,
    id: Id,
    private: bool,
    receipt: BlobReceipt,
    generation: u64,
    next_ordinal: u32,
    aborted: bool,
}

impl<D> OwnedArtifactChunkStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn check_fence(&self, now_ns: i64) -> Result<(), HttpFault> {
        let p5 = &self.core.phase5;
        p5.artifacts_authorizer
            .revalidate(&self.scope)
            .map_err(HttpFault::from)?;
        if !self.scope.allows(self.project, Permission::ArtifactsRead) {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let intent = p5
            .artifacts_control
            .lookup_artifact(self.scope.org(), self.project, self.id)
            .map_err(HttpFault::from)?
            .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
        if intent.state != IntentState::Published
            || p5
                .artifacts_control
                .is_deleted(self.scope.org(), self.project, self.id)
                .map_err(HttpFault::from)?
        {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let policy = p5
            .artifacts_authorizer
            .source_policy(
                &self.scope,
                self.project,
                intent.map.manifest.source.0,
                intent.map.manifest.build.0,
                self.private,
            )
            .map_err(HttpFault::from)?;
        if policy.closed_or_revoked {
            return Err(HttpFault::from(Cause::NotFound));
        }
        if self.private {
            let sn = SourceName::new(&intent.source_name)
                .map_err(|_| HttpFault::from(Cause::Corrupt))?;
            if !self.scope.allows_source(self.project, &sn) {
                return Err(HttpFault::from(Cause::Forbidden));
            }
        }
        let ledger = p5
            .artifacts_control
            .ledger(self.scope.org(), self.project, self.id)
            .map_err(HttpFault::from)?;
        if !is_retained_at(intent.manifest_retain_until_ns, &ledger, now_ns) {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let current_receipt = if self.private {
            intent
                .sources
                .as_ref()
                .ok_or_else(|| HttpFault::from(Cause::NotFound))?
        } else {
            &intent.map
        };
        if current_receipt != &self.receipt {
            return Err(HttpFault::from(Cause::NotFound));
        }
        let current_gen = p5
            .artifacts_control
            .delete_generation(self.scope.org())
            .map_err(HttpFault::from)?;
        if current_gen != self.generation {
            return Err(HttpFault::from(Cause::NotFound));
        }
        Ok(())
    }
}

impl<D> ByteChunkStream for OwnedArtifactChunkStream<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn next_chunk(&mut self) -> BoxFuture<'_, Result<Option<Bytes>, HttpFault>> {
        Box::pin(async move {
            if self.aborted {
                return Err(HttpFault::from(Cause::Cancelled));
            }
            if (self.next_ordinal as usize) >= self.receipt.fragments.len() {
                return Ok(None);
            }
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(0);
            // Pre-release revalidation fence.
            if let Err(e) = self.check_fence(now_ns) {
                self.aborted = true;
                return Err(e);
            }
            let data = match self
                .core
                .phase5
                .blobs
                .read_blob_fragment(&self.receipt, self.next_ordinal)
            {
                Ok(d) => d,
                Err(e) => {
                    self.aborted = true;
                    return Err(HttpFault::from(e));
                }
            };
            // Post-fetch revalidation fence: discard bytes fetched while revocation landed!
            let post_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(now_ns);
            if let Err(e) = self.check_fence(post_ns) {
                self.aborted = true;
                return Err(e);
            }
            self.next_ordinal += 1;
            Ok(Some(Bytes::from(data)))
        })
    }
}

/// Production [`ArtifactsBackend`] wired into [`AppCore`].
pub struct AppArtifactsBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    core: Arc<AppCore<D>>,
}

impl<D> AppArtifactsBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    pub fn new(core: Arc<AppCore<D>>) -> Self {
        Self { core }
    }
}

impl<D> ArtifactsBackend for AppArtifactsBackend<D>
where
    D: DurableDisk + Send + 'static,
    D::File: Send + Sync + 'static,
{
    fn upload_artifact<'a>(
        &'a self,
        _ctx: AuthContext,
        caller: &'a CallerIdentity,
        content_type: String,
        body: Bytes,
    ) -> BoxFuture<'a, Result<serde_json::Value, HttpFault>> {
        Box::pin(async move {
            let (manifest, _raw_file) =
                parse_multipart_upload(&content_type, &body).map_err(HttpFault::from)?;
            let scope = authorize_caller_scope(
                &self.core,
                caller,
                manifest.org,
                manifest.project,
                Permission::ArtifactsWrite,
            )?;
            let channel = if caller.is_server_token {
                ArtifactAuthChannel::ServerToken
            } else {
                // Routes layer already enforced Same-Origin + CSRF for browser cookie sessions.
                ArtifactAuthChannel::BrowserSession {
                    same_origin_ok: true,
                    csrf_ok: true,
                }
            };
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(0);
            let intent = self
                .core
                .phase5
                .artifacts
                .put_multipart(&channel, false, &scope, &content_type, &body, now_ns)
                .map_err(HttpFault::from)?;
            Ok(serde_json::json!({
                "artifact_id": intent.id.0.to_string(),
                "id": intent.id.0.to_string(),
                "org": intent.map.manifest.org.0.to_string(),
                "project": intent.map.manifest.project.0.to_string(),
                "source": intent.map.manifest.source.0.to_string(),
                "build": intent.map.manifest.build.0.to_string(),
                "debug_id": intent.map.manifest.debug_id,
                "path": intent.map.manifest.path,
                "owner_slot": intent.map.owner_slot,
                "fragments": intent.map.fragments.len(),
                "size": format_canonical_u64(intent.map.manifest.size),
                "map_sha256": format_hash_hex(&intent.map.hash),
                "has_sources": intent.sources.is_some(),
                "control_revision": format_canonical_u64(intent.control_revision),
                "retain_until_ns": format_canonical_i64(intent.manifest_retain_until_ns),
            }))
        })
    }

    fn read_artifact<'a>(
        &'a self,
        caller: &'a CallerIdentity,
        req: ArtifactReadRequest,
    ) -> BoxFuture<'a, Result<ArtifactDownloadResponse, HttpFault>> {
        Box::pin(async move {
            let org_id = parse_id(&req.org)?;
            let project_id = parse_id(&req.project)?;
            let artifact_id = parse_id(&req.id)?;
            let private = req.operation == ArtifactReadOp::Sources;
            let scope = authorize_caller_scope(
                &self.core,
                caller,
                org_id,
                project_id,
                Permission::ArtifactsRead,
            )?;
            if private {
                // Explicit `raw.read` permission is required in addition to `artifacts.read`
                // AND a named source-reader grant (`P-artifacts-1`, `P-artifacts-3`).
                // Denials must be indistinguishable 404 NotFound (no existence oracle).
                let _raw_scope = authorize_caller_scope(
                    &self.core,
                    caller,
                    org_id,
                    project_id,
                    Permission::RawRead,
                )
                .map_err(|_| HttpFault::from(Cause::NotFound))?;
            }
            let now_ns = i64::try_from(self.core.clock.now_wall().as_nanos()).unwrap_or(0);
            let (headers, _borrow_stream) = self
                .core
                .phase5
                .artifacts
                .open_read_stream(scope.clone(), project_id, artifact_id, private, now_ns)
                .map_err(|e| {
                    if e.code() == sp_model::Code::Forbidden {
                        HttpFault::from(Cause::NotFound)
                    } else {
                        HttpFault::from(e)
                    }
                })?;
            let intent = self
                .core
                .phase5
                .artifacts_control
                .lookup_artifact(org_id, project_id, artifact_id)
                .map_err(HttpFault::from)?
                .ok_or_else(|| HttpFault::from(Cause::NotFound))?;
            let receipt = if private {
                intent
                    .sources
                    .ok_or_else(|| HttpFault::from(Cause::NotFound))?
            } else {
                intent.map
            };
            let generation = self
                .core
                .phase5
                .artifacts_control
                .delete_generation(org_id)
                .map_err(HttpFault::from)?;
            let stream = OwnedArtifactChunkStream {
                core: self.core.clone(),
                scope,
                project: project_id,
                id: artifact_id,
                private,
                receipt,
                generation,
                next_ordinal: 0,
                aborted: false,
            };
            Ok(ArtifactDownloadResponse {
                content_type: headers.content_type,
                content_length: headers.content_length,
                etag: headers.etag,
                content_disposition: headers.content_disposition,
                stream: Box::new(stream),
            })
        })
    }
}
