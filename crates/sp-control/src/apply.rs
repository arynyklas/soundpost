//! Pure deterministic control apply (`apply(&mut Txn, &ControlEntry) -> Outcome<CommandResult>`)
//! and bounded-turn writer fairness scheduler (`plan2` Task 2.17).
//!
//! Enforces:
//! * `C05-16`, `I-rep-5`: zero clocks, randomness, filesystem, or network calls inside apply.
//! * `C05-6`, `O4-1`, `I-ctl-4`: PR-3 lookup-first idempotency, changed-payload `Conflict`,
//!   replicated monotonic exclusion floor `Stale`, bounded pruning per command.
//! * `O107-1`, `C05-18`: writer fairness scheduler re-judging read-record preconditions after
//!   proposal drops and granting bounded reserved turns capped by a duty cap while other work
//!   continues.

use std::collections::{BTreeMap, VecDeque};

use sp_model::{Cause, Cursor, Id, InvalidReason, Outcome};
use sp_storage::reservation::CancelEvidenceOutcome;

use crate::audit::{AuditAction, AuditRecord};
use crate::command::{Body, Command, CommandResult, ControlEntry, RecordKey};
use crate::effects::{ControlEffect, OutboxRecord};
use crate::erase::{ErasureOpRecord, VoterDiskId};
use crate::fence::{BarrierSagaRecord, SagaKind, SagaPhase};
use crate::policy::SourcePolicyRecord;
use crate::pump::GroupEffectHwmRecord;
use crate::reserve::{
    CancelPhase, CanonicalSeriesId, ProjectSeriesRecord, QuotaRecord, QuotaTarget, ReleaseReason,
    ReservationRecord, ReservationState, validate_cancel_evidence,
};
use crate::retry::{CompactOutcome, RetryRecord};
use crate::state::ControlState;
use crate::table::{
    AdmissionRecord, AuthorityBarrierRecord, BookRecord, EvaluationRecord, InstanceRecord,
    LoginRecord, OrgAuthorityRecord, PlanRecord, ProjectAuthorityRecord, SettlementRecord,
    TableKind, WriteDelta,
};

/// Transactional pure apply context over [`ControlState`] collecting exact per-record mutations
/// ([`WriteDelta`]) and control-generated outbox effects ([`ControlEffect`]).
pub struct Txn<'a> {
    state: &'a mut ControlState,
    delta: WriteDelta,
    effects: Vec<ControlEffect>,
}

impl<'a> Txn<'a> {
    pub fn new(state: &'a mut ControlState) -> Txn<'a> {
        state.reset_txn_counters();
        Txn {
            state,
            delta: WriteDelta::default(),
            effects: Vec::new(),
        }
    }

    pub fn state(&self) -> &ControlState {
        self.state
    }

    pub fn into_parts(self) -> (WriteDelta, Vec<ControlEffect>) {
        (self.delta, self.effects)
    }

    fn emit_effect(&mut self, effect: ControlEffect) {
        let seq = self.state.next_outbox_seq;
        self.state.next_outbox_seq = self.state.next_outbox_seq.saturating_add(1);
        let rec = OutboxRecord {
            seq,
            effect: effect.clone(),
        };
        let (k, v) = self.state.outbox.put(rec);
        self.delta.push_put(TableKind::Outbox, k, v);
        self.effects.push(effect);
    }

    fn record_retry(
        &mut self,
        entry: &ControlEntry,
        content_digest: [u8; 32],
        outcome: CompactOutcome,
    ) {
        let rec = RetryRecord {
            command_id: entry.command.id,
            admission_seq: entry.admission_seq,
            admitted_at_ns: entry.admitted_at_ns,
            content_digest,
            outcome,
        };
        let (k, v) = self.state.retry.insert(rec);
        self.delta.push_put(TableKind::Retry, k, v);
        let pruned = self
            .state
            .retry
            .prune_bounded(self.state.last_admitted_at_ns);
        for key in pruned {
            self.delta.push_delete(TableKind::Retry, key);
        }
    }
}

/// Pure deterministic control apply (`plan2` Task 2.17: `apply(&mut Txn, &Entry) -> Outcome`).
///
/// Order of evaluation (PR-3 + C05-6 + C05-20 + O102-1):
/// 1. Advance `(applied_term, applied_index, last_admitted_at_ns)` monotonically.
/// 2. Lookup existing `entry.command.id` in `RetryTable` FIRST:
///    - identical `content_digest` -> return stored original outcome (applies once, zero state change);
///    - changed `content_digest` -> return `AppliedRejected(Cause::Conflict)`.
/// 3. Check replicated monotonic `exclusion_floor`:
///    - `entry.admission_seq <= exclusion_floor` -> return `AppliedRejected(Cause::ReadBehind)` (`Stale`).
/// 4. Validate closed command shape, scope, bounds, and `O102-1`/`C05-20` rules.
/// 5. Check `entry.command.precondition` against current per-record versions or global revision.
/// 6. Execute closed `Body` transition touching only affected per-record keys.
/// 7. Record compact `RetryRecord` (identity + digest + outcome, ZERO payload bytes) and run
///    bounded retry-table pruning.
pub fn apply(txn: &mut Txn<'_>, entry: &ControlEntry) -> Outcome<CommandResult> {
    if entry.term >= txn.state.applied_term {
        txn.state.applied_term = entry.term;
    }
    if entry.index > txn.state.applied_index {
        txn.state.applied_index = entry.index;
    }
    if entry.admitted_at_ns > txn.state.last_admitted_at_ns {
        txn.state.last_admitted_at_ns = entry.admitted_at_ns;
    }

    let content_digest = entry.command.content_digest();

    // Step 1 (PR-3): lookup existing command ID first.
    if let Some(existing) = txn.state.retry.get(&entry.command.id).cloned() {
        if existing.content_digest == content_digest {
            return existing.outcome.to_outcome();
        }
        return Outcome::applied_rejected(Cause::Conflict);
    }

    // Step 2 (PR-3): reject anything at or below the replicated exclusion floor as Stale, and
    // reject any colliding admission_seq already occupied by another command ID so in-memory and
    // redb retry tables remain strictly bijective.
    if entry.admission_seq == 0 || entry.admission_seq <= txn.state.retry.exclusion_floor() {
        return Outcome::applied_rejected(Cause::ReadBehind);
    }
    if txn.state.retry.contains_seq(entry.admission_seq) {
        return Outcome::applied_rejected(Cause::Conflict);
    }
    if entry.admission_seq > txn.state.last_admission_seq {
        txn.state.last_admission_seq = entry.admission_seq;
    }

    // Step 3: validate closed shape, scope, and invariants.
    if let Err(err) = entry.command.validate_shape() {
        let cause = err.to_cause();
        txn.record_retry(entry, content_digest, CompactOutcome::Rejected(cause));
        return Outcome::applied_rejected(cause);
    }

    // Step 4: check optimistic precondition.
    if !txn.state.check_precondition(&entry.command.precondition) {
        txn.record_retry(
            entry,
            content_digest,
            CompactOutcome::Rejected(Cause::Conflict),
        );
        return Outcome::applied_rejected(Cause::Conflict);
    }

    // Step 5: execute closed Body transition on affected per-record keys only.
    let applied_result: Result<Vec<RecordKey>, Cause> = match &entry.command.body {
        Body::AddNode(node) => {
            if let Some(table) = txn.state.layout.table_mut() {
                match table.register_node(node.clone()) {
                    Ok(()) => {
                        txn.state.layout.bump_node_version(node.node_id);
                        if let Some((k, v)) = txn.state.layout.encode_node_record(node.node_id) {
                            txn.delta.push_put(TableKind::Layout, k, v);
                        }
                        if let Some((k, v)) = txn.state.layout.encode_meta_record() {
                            txn.delta.push_put(TableKind::Layout, k, v);
                        }
                        Ok(vec![RecordKey::Node {
                            node_id: node.node_id,
                        }])
                    }
                    Err(e) => Err(e.to_cause()),
                }
            } else {
                Err(Cause::Invalid(InvalidReason::Route))
            }
        }
        Body::RemoveNode { node_id } => {
            if let Some(table) = txn.state.layout.table_mut() {
                match table.remove_node(*node_id) {
                    Ok(()) => {
                        // Reset version back to absent (0) to match deleted redb/snapshot record
                        // so live, reopened, and snapshotted voters remain bit-for-bit identical.
                        txn.state.layout.remove_node_version(*node_id);
                        txn.delta.push_delete(
                            TableKind::Layout,
                            crate::table::LayoutLedger::node_key(*node_id),
                        );
                        if let Some((k, v)) = txn.state.layout.encode_meta_record() {
                            txn.delta.push_put(TableKind::Layout, k, v);
                        }
                        Ok(vec![RecordKey::Node { node_id: *node_id }])
                    }
                    Err(e) => Err(e.to_cause()),
                }
            } else {
                Err(Cause::Invalid(InvalidReason::Route))
            }
        }
        Body::ReplaceNode {
            node_id,
            new_incarnation,
            storage_identity,
            failure_domain,
        } => {
            // Capture bootstrapping learners for `node_id` that will be superseded & retired by
            // `begin_replace_node` so their updated `retired=1` rows are written to `redb`.
            let prior_learners: Vec<u64> = txn
                .state
                .layout
                .maybe_table()
                .map(|t| {
                    t.groups()
                        .values()
                        .flat_map(|gl| gl.bootstrapping_learners.iter())
                        .filter(|l| l.node_id == *node_id)
                        .map(|l| l.raft_id)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(table) = txn.state.layout.table_mut() {
                match table.begin_replace_node(
                    *node_id,
                    *new_incarnation,
                    storage_identity.clone(),
                    Some(failure_domain.clone()),
                ) {
                    Ok(plan) => {
                        txn.state.layout.bump_node_version(*node_id);
                        if let Some((k, v)) = txn.state.layout.encode_node_record(*node_id) {
                            txn.delta.push_put(TableKind::Layout, k, v);
                        }
                        for (gk, _, alloc) in &plan {
                            if let Some((k, v)) = txn.state.layout.encode_group_record(*gk) {
                                txn.delta.push_put(TableKind::Layout, k, v);
                            }
                            if let Some((rk, rv)) =
                                txn.state.layout.encode_raft_id_record(alloc.raft_id)
                            {
                                txn.delta.push_put(TableKind::Layout, rk, rv);
                            }
                        }
                        // Persist every superseded learner RaftId marked retired by `begin_replace_node`.
                        for retired_rid in prior_learners {
                            if txn
                                .state
                                .layout
                                .maybe_table()
                                .is_some_and(|t| t.is_raft_id_retired(retired_rid))
                                && let Some((rk, rv)) =
                                    txn.state.layout.encode_raft_id_record(retired_rid)
                            {
                                txn.delta.push_put(TableKind::Layout, rk, rv);
                            }
                        }
                        if let Some((k, v)) = txn.state.layout.encode_meta_record() {
                            txn.delta.push_put(TableKind::Layout, k, v);
                        }
                        Ok(vec![RecordKey::Node { node_id: *node_id }])
                    }
                    Err(e) => Err(e.to_cause()),
                }
            } else {
                Err(Cause::Invalid(InvalidReason::Route))
            }
        }
        Body::SetLayout { group, voters } => {
            if let Some(table) = txn.state.layout.table_mut() {
                match table.set_group_intent(*group, voters.clone()) {
                    Ok(()) => {
                        let rev = table.group(*group).map_or(1, |g| g.layout_revision);
                        txn.state.layout.bump_group_version(*group);
                        if let Some((k, v)) = txn.state.layout.encode_group_record(*group) {
                            txn.delta.push_put(TableKind::Layout, k, v);
                        }
                        if let Some((k, v)) = txn.state.layout.encode_meta_record() {
                            txn.delta.push_put(TableKind::Layout, k, v);
                        }
                        txn.emit_effect(ControlEffect::LayoutIntentChanged {
                            group: *group,
                            layout_revision: rev,
                        });
                        Ok(vec![RecordKey::GroupLayout { group: *group }])
                    }
                    Err(e) => Err(e.to_cause()),
                }
            } else {
                Err(Cause::Invalid(InvalidReason::Route))
            }
        }
        Body::AdvancePolicyEpoch { org, new_epoch } => {
            let current = txn.state.authority.org(*org).cloned();
            let cur_epoch = current.as_ref().map_or(0, |r| r.policy_epoch);
            if *new_epoch < cur_epoch {
                Err(Cause::Conflict)
            } else {
                let rec = OrgAuthorityRecord {
                    org: *org,
                    policy_epoch: *new_epoch,
                    closing: current.as_ref().is_some_and(|r| r.closing),
                    version: current.as_ref().map_or(0, |r| r.version) + 1,
                };
                let (k, v) = txn.state.authority.put_org(rec);
                txn.delta.push_put(TableKind::Authority, k, v);
                txn.emit_effect(ControlEffect::PublishAuthority {
                    term: txn.state.applied_term,
                    applied_index: txn.state.applied_index,
                });
                Ok(vec![RecordKey::OrgAuthority { org: *org }])
            }
        }
        Body::SetClosingOrg { org, closing } => {
            let current = txn.state.authority.org(*org).cloned();
            let epoch = current.as_ref().map_or(1, |r| r.policy_epoch.max(1));
            let rec = OrgAuthorityRecord {
                org: *org,
                policy_epoch: epoch,
                closing: *closing,
                version: current.as_ref().map_or(0, |r| r.version) + 1,
            };
            let (k, v) = txn.state.authority.put_org(rec);
            txn.delta.push_put(TableKind::Authority, k, v);
            txn.emit_effect(ControlEffect::PublishAuthority {
                term: txn.state.applied_term,
                applied_index: txn.state.applied_index,
            });
            if *closing {
                txn.emit_effect(ControlEffect::BarrierRequested {
                    org: *org,
                    project: None,
                    epoch,
                });
            }
            Ok(vec![RecordKey::OrgAuthority { org: *org }])
        }
        Body::SetClosingProject {
            org,
            project,
            closing,
        } => {
            let cur_ver = txn.state.authority.project_version(*org, *project);
            let rec = ProjectAuthorityRecord {
                org: *org,
                project: *project,
                closing: *closing,
                version: cur_ver + 1,
            };
            let (k, v) = txn.state.authority.put_project(rec);
            txn.delta.push_put(TableKind::Authority, k, v);
            txn.emit_effect(ControlEffect::PublishAuthority {
                term: txn.state.applied_term,
                applied_index: txn.state.applied_index,
            });
            if *closing {
                let epoch = txn
                    .state
                    .authority
                    .org(*org)
                    .map_or(1, |r| r.policy_epoch.max(1));
                txn.emit_effect(ControlEffect::BarrierRequested {
                    org: *org,
                    project: Some(*project),
                    epoch,
                });
            }
            Ok(vec![RecordKey::ProjectAuthority {
                org: *org,
                project: *project,
            }])
        }
        Body::RecordAuthorityBarrier {
            org,
            project,
            barrier_epoch,
            tombstone,
        } => {
            let rec = AuthorityBarrierRecord {
                org: *org,
                project: *project,
                barrier_epoch: *barrier_epoch,
                tombstone: *tombstone,
                control_index: txn.state.applied_index,
            };
            let (k, v) = txn.state.authority.put_barrier(rec);
            txn.delta.push_put(TableKind::Authority, k, v);
            txn.emit_effect(ControlEffect::PublishAuthority {
                term: txn.state.applied_term,
                applied_index: txn.state.applied_index,
            });
            let key = match project {
                Some(p) => RecordKey::ProjectAuthority {
                    org: *org,
                    project: *p,
                },
                None => RecordKey::OrgAuthority { org: *org },
            };
            Ok(vec![key])
        }
        Body::PutBookRecord {
            org,
            book_id,
            value,
        } => {
            let ver = txn.state.books.version(*org, *book_id) + 1;
            let rec = BookRecord {
                org: *org,
                book_id: *book_id,
                version: ver,
                value: value.clone(),
            };
            let (k, v) = txn.state.books.put(rec);
            txn.delta.push_put(TableKind::Book, k, v);
            Ok(vec![RecordKey::Book {
                org: *org,
                book_id: *book_id,
            }])
        }
        Body::DeleteBookRecord { org, book_id } => {
            if let Some(k) = txn.state.books.delete(*org, *book_id) {
                txn.delta.push_delete(TableKind::Book, k);
            }
            Ok(vec![RecordKey::Book {
                org: *org,
                book_id: *book_id,
            }])
        }
        Body::PutInstanceRecord { key, value } => {
            let ver = txn.state.instances.version(key) + 1;
            let rec = InstanceRecord {
                key: key.clone(),
                version: ver,
                value: value.clone(),
            };
            let (k, v) = txn.state.instances.put(rec);
            txn.delta.push_put(TableKind::Instance, k, v);
            Ok(vec![RecordKey::InstanceRecord { key: key.clone() }])
        }
        Body::RecordLogin {
            principal,
            session_id,
            expires_at_ns,
            state_tag,
        } => {
            let ver = txn.state.logins.version(*principal, *session_id) + 1;
            let rec = LoginRecord {
                principal: *principal,
                session_id: *session_id,
                expires_at_ns: *expires_at_ns,
                state_tag: *state_tag,
                version: ver,
            };
            let (k, v) = txn.state.logins.put(rec);
            txn.delta.push_put(TableKind::Login, k, v);
            Ok(vec![RecordKey::LoginSession {
                principal: *principal,
                session_id: *session_id,
            }])
        }
        Body::PutAdmissionRecord {
            reservation_id,
            org,
            project,
            slot,
            policy_epoch,
            bytes,
            series,
            state,
        } => {
            let ver = txn.state.admissions.version(*reservation_id) + 1;
            let rec = AdmissionRecord {
                reservation_id: *reservation_id,
                org: *org,
                project: *project,
                slot: *slot,
                policy_epoch: *policy_epoch,
                bytes: *bytes,
                series: *series,
                state: *state,
                version: ver,
            };
            let (k, v) = txn.state.admissions.put(rec);
            txn.delta.push_put(TableKind::Admission, k, v);
            Ok(vec![RecordKey::Admission {
                reservation_id: *reservation_id,
            }])
        }
        Body::PutSettlementWindow {
            window_id,
            scope,
            admitted_bytes,
            settled_bytes,
            record_count,
        } => {
            let ver = txn.state.settlements.version(*window_id, *scope) + 1;
            let rec = SettlementRecord {
                window_id: *window_id,
                scope: *scope,
                admitted_bytes: *admitted_bytes,
                settled_bytes: *settled_bytes,
                record_count: *record_count,
                version: ver,
            };
            let (k, v) = txn.state.settlements.put(rec);
            txn.delta.push_put(TableKind::Settlement, k, v);
            Ok(vec![RecordKey::Settlement {
                window_id: *window_id,
                scope: *scope,
            }])
        }
        Body::ReserveAdmission {
            reservation_id,
            org,
            project,
            source,
            batch_id,
            batch_hash,
            slot,
            policy_epoch,
            admitted_bytes,
            new_canonical_series_ids,
            new_fields_count,
        } => {
            if txn.state.reservations.get(*reservation_id).is_some() {
                Err(Cause::Conflict)
            } else if txn
                .state
                .authority
                .org(*org)
                .is_some_and(|a| a.closing || *policy_epoch < a.policy_epoch)
                || txn
                    .state
                    .authority
                    .projects()
                    .get(&(*org, *project))
                    .is_some_and(|p| p.closing)
                || txn.state.sagas.iter().any(|(_, s)| {
                    s.org == *org
                        && (s.project.is_none() || s.project == Some(*project))
                        && (s.source.is_none() || s.source == Some(*source))
                        && (s.kind == SagaKind::Deletion || *policy_epoch <= s.closing_epoch)
                })
            {
                // Closing epoch / retired scope / revoked source denies new grants immediately (`C12-1`).
                Err(Cause::Forbidden)
            } else {
                // Canonical per-project series deduplication (`C12-15`): only series not yet
                // present for `(org, project)` count against cardinality. If another active
                // unfinalized reservation owns a matching series, bump its `ref_count` so
                // cancelling the first owner cannot drop a series still referenced by this batch.
                let mut actually_new: Vec<CanonicalSeriesId> = Vec::new();
                let mut shared_unfinalized: Vec<CanonicalSeriesId> = Vec::new();
                for &sid in new_canonical_series_ids {
                    if let Some(existing) = txn.state.series.get(*org, *project, sid) {
                        if !existing.finalized && !shared_unfinalized.contains(&sid) {
                            shared_unfinalized.push(sid);
                        }
                    } else if !actually_new.contains(&sid) {
                        actually_new.push(sid);
                    }
                }
                let charged_series = actually_new.len() as u64;
                let charged_fields = u64::from(*new_fields_count);

                let targets = [
                    QuotaTarget::Org { org: *org },
                    QuotaTarget::Project {
                        org: *org,
                        project: *project,
                    },
                    QuotaTarget::Source {
                        org: *org,
                        project: *project,
                        source: *source,
                    },
                ];
                let mut updated_quotas = Vec::with_capacity(3);
                let mut quota_ok = true;
                for target in targets {
                    let mut q = txn
                        .state
                        .quotas
                        .get(target)
                        .copied()
                        .unwrap_or_else(|| QuotaRecord::default_unlimited(target));
                    if !q.can_charge(*admitted_bytes, charged_series, charged_fields) {
                        quota_ok = false;
                        break;
                    }
                    q.bytes_used = q.bytes_used.saturating_add(*admitted_bytes);
                    q.series_used = q.series_used.saturating_add(charged_series);
                    q.fields_used = q.fields_used.saturating_add(charged_fields);
                    q.version = q.version.saturating_add(1);
                    updated_quotas.push(q);
                }

                if !quota_ok {
                    Err(Cause::QuotaExceeded)
                } else {
                    for q in updated_quotas {
                        let (k, v) = txn.state.quotas.put(q);
                        txn.delta.push_put(TableKind::Quota, k, v);
                    }
                    for &sid in &shared_unfinalized {
                        if let Some(mut sr) = txn.state.series.get(*org, *project, sid).copied() {
                            sr.ref_count = sr.ref_count.saturating_add(1);
                            let (k, v) = txn.state.series.put(sr);
                            txn.delta.push_put(TableKind::Series, k, v);
                        }
                    }
                    for &sid in &actually_new {
                        let (k, v) = txn.state.series.put(ProjectSeriesRecord {
                            org: *org,
                            project: *project,
                            series_id: sid,
                            owner_reservation: *reservation_id,
                            finalized: false,
                            ref_count: 1,
                        });
                        txn.delta.push_put(TableKind::Series, k, v);
                    }
                    let rec = ReservationRecord {
                        reservation_id: *reservation_id,
                        org: *org,
                        project: *project,
                        source: *source,
                        batch_id: *batch_id,
                        batch_hash: *batch_hash,
                        slot: *slot,
                        policy_epoch: *policy_epoch,
                        admitted_bytes: *admitted_bytes,
                        new_canonical_series_ids: actually_new,
                        charged_series,
                        charged_fields,
                        state: ReservationState::Reserved,
                        release_reason: ReleaseReason::None,
                        commit_index: txn.state.applied_index,
                        finalized_group: None,
                        finalized_index: 0,
                        finalize_count: 0,
                        cancel_fence_index: 0,
                        cancel_read_index: 0,
                        version: 1,
                    };
                    match txn.state.reservations.put(rec) {
                        Ok((k, v)) => {
                            txn.delta.push_put(TableKind::Reservation, k, v);
                            Ok(vec![RecordKey::Admission {
                                reservation_id: *reservation_id,
                            }])
                        }
                        Err(e) => Err(e.to_cause()),
                    }
                }
            }
        }
        Body::FinalizeAdmission {
            group,
            slot,
            index,
            reservation_id,
            batch_id,
            org,
        } => {
            let Some(mut res) = txn.state.reservations.get(*reservation_id).cloned() else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            if res.org != *org || res.batch_id != *batch_id || res.slot != *slot {
                Err(Cause::Conflict)
            } else if res.state == ReservationState::Released {
                // Invariant NoCommitAfterRelease: a released reservation cannot be finalized.
                Err(Cause::Conflict)
            } else {
                let hwm = txn.state.effect_hwms.high_water(*group);
                if *index <= hwm || res.state == ReservationState::Consumed {
                    // C05-17 / C12-2: idempotent no-op under duplicate delivery or re-pumped crash.
                    Ok(vec![RecordKey::Admission {
                        reservation_id: *reservation_id,
                    }])
                } else {
                    let hwm_ver = txn
                        .state
                        .effect_hwms
                        .get(*group)
                        .map_or(0, |r| r.version)
                        .saturating_add(1);
                    let (hk, hv) = txn.state.effect_hwms.put(GroupEffectHwmRecord {
                        group: *group,
                        high_water_index: *index,
                        version: hwm_ver,
                    });
                    txn.delta.push_put(TableKind::EffectHwm, hk, hv);

                    res.state = ReservationState::Consumed;
                    res.finalized_group = Some(*group);
                    res.finalized_index = *index;
                    res.finalize_count = res.finalize_count.saturating_add(1);
                    res.version = res.version.saturating_add(1);
                    let sids = res.new_canonical_series_ids.clone();
                    let res_org = res.org;
                    let res_proj = res.project;
                    for sid in sids {
                        if let Some(mut sr) = txn.state.series.get(res_org, res_proj, sid).copied()
                            && !sr.finalized
                        {
                            sr.finalized = true;
                            let (sk, sv) = txn.state.series.put(sr);
                            txn.delta.push_put(TableKind::Series, sk, sv);
                        }
                    }
                    match txn.state.reservations.put(res) {
                        Ok((k, v)) => {
                            txn.delta.push_put(TableKind::Reservation, k, v);
                            Ok(vec![
                                RecordKey::Admission {
                                    reservation_id: *reservation_id,
                                },
                                RecordKey::GroupEffectHwm { group: *group },
                            ])
                        }
                        Err(e) => Err(e.to_cause()),
                    }
                }
            }
        }
        Body::CancelReservation {
            reservation_id,
            org,
            phase,
        } => {
            let Some(mut res) = txn.state.reservations.get(*reservation_id).cloned() else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            if res.org != *org {
                Err(Cause::Forbidden)
            } else {
                match phase {
                    CancelPhase::Begin => match res.state {
                        ReservationState::Reserved => {
                            res.state = ReservationState::Cancelling;
                            res.version = res.version.saturating_add(1);
                            let slot = res.slot;
                            match txn.state.reservations.put(res) {
                                Ok((k, v)) => {
                                    txn.delta.push_put(TableKind::Reservation, k, v);
                                    txn.emit_effect(ControlEffect::CancelFenceRequested {
                                        reservation_id: *reservation_id,
                                        slot,
                                    });
                                    Ok(vec![RecordKey::Admission {
                                        reservation_id: *reservation_id,
                                    }])
                                }
                                Err(e) => Err(e.to_cause()),
                            }
                        }
                        ReservationState::Cancelling => {
                            txn.emit_effect(ControlEffect::CancelFenceRequested {
                                reservation_id: *reservation_id,
                                slot: res.slot,
                            });
                            Ok(vec![RecordKey::Admission {
                                reservation_id: *reservation_id,
                            }])
                        }
                        ReservationState::Consumed | ReservationState::Released => {
                            Err(Cause::Conflict)
                        }
                    },
                    CancelPhase::Complete { evidence } => {
                        match validate_cancel_evidence(&res, evidence) {
                            Err(cause) => Err(cause),
                            Ok(CancelEvidenceOutcome::FenceWon) => {
                                // Only remove & refund canonical series not referenced by another
                                // active or finalized reservation (`C12-15`).
                                let mut refunded_series = 0u64;
                                for &sid in &res.new_canonical_series_ids {
                                    if let Some(mut sr) =
                                        txn.state.series.get(res.org, res.project, sid).copied()
                                        && sr.owner_reservation == res.reservation_id
                                        && !sr.finalized
                                    {
                                        if sr.ref_count <= 1 {
                                            if let Some(dk) =
                                                txn.state.series.remove(res.org, res.project, sid)
                                            {
                                                txn.delta.push_delete(TableKind::Series, dk);
                                                refunded_series = refunded_series.saturating_add(1);
                                            }
                                        } else {
                                            sr.ref_count -= 1;
                                            let (sk, sv) = txn.state.series.put(sr);
                                            txn.delta.push_put(TableKind::Series, sk, sv);
                                        }
                                    }
                                }
                                // Refund org, project, and source charges ONLY after fence won under
                                // linearizable post-fence owner-group ReadIndex evidence (`C12-14`).
                                let targets = [
                                    QuotaTarget::Org { org: res.org },
                                    QuotaTarget::Project {
                                        org: res.org,
                                        project: res.project,
                                    },
                                    QuotaTarget::Source {
                                        org: res.org,
                                        project: res.project,
                                        source: res.source,
                                    },
                                ];
                                for target in targets {
                                    if let Some(mut q) = txn.state.quotas.get(target).copied() {
                                        q.bytes_used =
                                            q.bytes_used.saturating_sub(res.admitted_bytes);
                                        q.series_used =
                                            q.series_used.saturating_sub(refunded_series);
                                        q.fields_used =
                                            q.fields_used.saturating_sub(res.charged_fields);
                                        q.version = q.version.saturating_add(1);
                                        let (k, v) = txn.state.quotas.put(q);
                                        txn.delta.push_put(TableKind::Quota, k, v);
                                    }
                                }
                                res.state = ReservationState::Released;
                                res.release_reason = ReleaseReason::FenceEvidence;
                                res.cancel_fence_index = evidence.fence_index;
                                res.cancel_read_index = evidence.read_index;
                                res.version = res.version.saturating_add(1);
                                match txn.state.reservations.put(res) {
                                    Ok((k, v)) => {
                                        txn.delta.push_put(TableKind::Reservation, k, v);
                                        Ok(vec![RecordKey::Admission {
                                            reservation_id: *reservation_id,
                                        }])
                                    }
                                    Err(e) => Err(e.to_cause()),
                                }
                            }
                            Ok(CancelEvidenceOutcome::BatchWon {
                                batch_id,
                                batch_index,
                            }) => {
                                if batch_id != res.batch_id {
                                    Err(Cause::Conflict)
                                } else {
                                    res.state = ReservationState::Consumed;
                                    res.finalized_group = Some(evidence.group);
                                    res.finalized_index = batch_index;
                                    if res.finalize_count == 0 {
                                        res.finalize_count = 1;
                                    }
                                    res.cancel_fence_index = evidence.fence_index;
                                    res.cancel_read_index = evidence.read_index;
                                    res.version = res.version.saturating_add(1);
                                    for &sid in &res.new_canonical_series_ids {
                                        if let Some(mut sr) =
                                            txn.state.series.get(res.org, res.project, sid).copied()
                                            && !sr.finalized
                                        {
                                            sr.finalized = true;
                                            let (sk, sv) = txn.state.series.put(sr);
                                            txn.delta.push_put(TableKind::Series, sk, sv);
                                        }
                                    }
                                    match txn.state.reservations.put(res) {
                                        Ok((k, v)) => {
                                            txn.delta.push_put(TableKind::Reservation, k, v);
                                            Ok(vec![RecordKey::Admission {
                                                reservation_id: *reservation_id,
                                            }])
                                        }
                                        Err(e) => Err(e.to_cause()),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Body::SetQuota {
            target,
            byte_cap,
            series_cap,
            field_cap,
            principal,
            audit_id,
            request_id,
            reason,
        } => {
            let mut q = txn
                .state
                .quotas
                .get(*target)
                .copied()
                .unwrap_or_else(|| QuotaRecord::default_unlimited(*target));
            // Lowering a cap NEVER refunds or erases existing acknowledged usage (`C12-16`);
            // raising a cap is allowed only through this authorized audited command (`C12-3`, `C05-21`).
            q.byte_cap = *byte_cap;
            q.series_cap = *series_cap;
            q.field_cap = *field_cap;
            q.explicit_configured = true;
            q.version = q.version.saturating_add(1);
            let (qk, qv) = txn.state.quotas.put(q);
            txn.delta.push_put(TableKind::Quota, qk, qv);

            let org = target.org();
            let policy_epoch = txn
                .state
                .authority
                .org(org)
                .map_or(1, |a| a.policy_epoch.max(1));
            let audit_seq = txn.state.audits.next_seq();
            let audit = AuditRecord {
                seq: audit_seq,
                audit_id: *audit_id,
                principal: *principal,
                org,
                action: AuditAction::QuotaChange,
                target_id: match target {
                    QuotaTarget::Org { org } => *org,
                    QuotaTarget::Project { project, .. } => *project,
                    QuotaTarget::Source { source, .. } => *source,
                },
                policy_epoch,
                outcome_code: 0,
                request_id: *request_id,
                at_ns: entry.admitted_at_ns,
                reason: reason.clone(),
            };
            match txn.state.audits.append(audit) {
                Ok((ak, av)) => {
                    txn.delta.push_put(TableKind::Audit, ak, av);
                    Ok(vec![
                        RecordKey::Quota { target: *target },
                        RecordKey::Audit { seq: audit_seq },
                    ])
                }
                Err(e) => Err(e.to_cause()),
            }
        }
        Body::PolicyChange {
            org,
            project,
            source,
            policy_revision,
            policy_hash,
            tier,
            byte_cap,
            series_cap,
            field_cap,
            operation_id,
            target_slots,
        } => {
            // Validate saga preconditions BEFORE mutating any state (`C05-6`: atomic reject).
            if let Some(op) = operation_id {
                if txn.state.sagas.get(*op).is_some() {
                    return finalize_rejected(txn, entry, content_digest, Cause::Conflict);
                }
                if target_slots.len() > crate::fence::MAX_SAGA_SLOTS {
                    return finalize_rejected(txn, entry, content_digest, Cause::TooLarge);
                }
            }
            let cur_org = txn.state.authority.org(*org).cloned();
            let closing_epoch = cur_org.as_ref().map_or(1, |r| r.policy_epoch.max(1));
            let new_epoch = closing_epoch.saturating_add(1);
            let org_rec = OrgAuthorityRecord {
                org: *org,
                policy_epoch: new_epoch,
                closing: cur_org.as_ref().is_some_and(|r| r.closing),
                version: cur_org.as_ref().map_or(0, |r| r.version) + 1,
            };
            let (ok, ov) = txn.state.authority.put_org(org_rec);
            txn.delta.push_put(TableKind::Authority, ok, ov);

            let pol_ver = txn.state.policies.version(*org, *project, *source) + 1;
            let pol_rec = SourcePolicyRecord {
                org: *org,
                project: *project,
                source: *source,
                policy_epoch: new_epoch,
                policy_revision: *policy_revision,
                policy_hash: *policy_hash,
                tier: *tier,
                byte_cap: *byte_cap,
                series_cap: *series_cap,
                field_cap: *field_cap,
                version: pol_ver,
            };
            let (pk, pv) = txn.state.policies.put(pol_rec);
            txn.delta.push_put(TableKind::Policy, pk, pv);

            // C12-3: Until explicitly configured via audited `SetQuota`, shared Org/Project caps
            // derive from the first admitted source policy and tighten to the minimum (never raised
            // by a policy increase alone). Explicit Org/Project quotas remain authoritative.
            for target in [
                QuotaTarget::Org { org: *org },
                QuotaTarget::Project {
                    org: *org,
                    project: *project,
                },
            ] {
                let mut q = txn
                    .state
                    .quotas
                    .get(target)
                    .copied()
                    .unwrap_or_else(|| QuotaRecord::default_unlimited(target));
                if !q.explicit_configured {
                    q.apply_policy_caps(*byte_cap, *series_cap, *field_cap, *tier);
                    q.version = q.version.saturating_add(1);
                    let (qk, qv) = txn.state.quotas.put(q);
                    txn.delta.push_put(TableKind::Quota, qk, qv);
                }
            }
            // C12-16: The source tier follows its current fenced source policy, including
            // authorized increases, while preserving all existing charges.
            let src_target = QuotaTarget::Source {
                org: *org,
                project: *project,
                source: *source,
            };
            let mut src_q = txn
                .state
                .quotas
                .get(src_target)
                .copied()
                .unwrap_or_else(|| QuotaRecord::default_unlimited(src_target));
            src_q.apply_source_policy(*byte_cap, *series_cap, *field_cap, *tier);
            src_q.version = src_q.version.saturating_add(1);
            let (qk, qv) = txn.state.quotas.put(src_q);
            txn.delta.push_put(TableKind::Quota, qk, qv);

            let mut affected = vec![
                RecordKey::SourcePolicy {
                    org: *org,
                    project: *project,
                    source: *source,
                },
                RecordKey::OrgAuthority { org: *org },
            ];
            if let Some(op) = operation_id {
                let saga = BarrierSagaRecord {
                    operation_id: *op,
                    kind: SagaKind::SourcePolicyChange,
                    org: *org,
                    project: Some(*project),
                    source: Some(*source),
                    closing_epoch,
                    target_slots: target_slots.clone(),
                    recorded_barriers: BTreeMap::new(),
                    phase: SagaPhase::Fencing,
                    derived_effects_paused: true,
                    deleted_origin_suppressed: false,
                    version: 1,
                };
                let (sk, sv) = txn
                    .state
                    .sagas
                    .put(saga)
                    .expect("target_slots pre-validated against MAX_SAGA_SLOTS");
                txn.delta.push_put(TableKind::Saga, sk, sv);
                txn.emit_effect(ControlEffect::SagaBarrierRequested {
                    operation_id: *op,
                    org: *org,
                    project: Some(*project),
                    source: Some(*source),
                    closing_epoch,
                    slots: target_slots.clone(),
                });
                affected.push(RecordKey::Saga { operation_id: *op });
            }
            txn.emit_effect(ControlEffect::PublishAuthority {
                term: txn.state.applied_term,
                applied_index: txn.state.applied_index,
            });
            Ok(affected)
        }
        Body::BeginFence {
            operation_id,
            kind,
            org,
            project,
            source,
            target_slots,
        } => {
            if txn.state.sagas.get(*operation_id).is_some() {
                Err(Cause::Conflict)
            } else {
                let cur_org = txn.state.authority.org(*org).cloned();
                let closing_epoch = cur_org.as_ref().map_or(1, |r| r.policy_epoch.max(1));
                let new_epoch = closing_epoch.saturating_add(1);
                let mark_org_closing =
                    *kind == SagaKind::Deletion && project.is_none() && source.is_none();
                let org_rec = OrgAuthorityRecord {
                    org: *org,
                    policy_epoch: new_epoch,
                    closing: cur_org.as_ref().is_some_and(|r| r.closing) || mark_org_closing,
                    version: cur_org.as_ref().map_or(0, |r| r.version) + 1,
                };
                let (ok, ov) = txn.state.authority.put_org(org_rec);
                txn.delta.push_put(TableKind::Authority, ok, ov);

                if *kind == SagaKind::Deletion
                    && source.is_none()
                    && let Some(p) = project
                {
                    let pv = txn.state.authority.project_version(*org, *p) + 1;
                    let (pk, pval) = txn.state.authority.put_project(ProjectAuthorityRecord {
                        org: *org,
                        project: *p,
                        closing: true,
                        version: pv,
                    });
                    txn.delta.push_put(TableKind::Authority, pk, pval);
                }

                let saga = BarrierSagaRecord {
                    operation_id: *operation_id,
                    kind: *kind,
                    org: *org,
                    project: *project,
                    source: *source,
                    closing_epoch,
                    target_slots: target_slots.clone(),
                    recorded_barriers: BTreeMap::new(),
                    phase: SagaPhase::Fencing,
                    derived_effects_paused: true,
                    deleted_origin_suppressed: false,
                    version: 1,
                };
                match txn.state.sagas.put(saga) {
                    Ok((sk, sv)) => {
                        txn.delta.push_put(TableKind::Saga, sk, sv);
                        txn.emit_effect(ControlEffect::PublishAuthority {
                            term: txn.state.applied_term,
                            applied_index: txn.state.applied_index,
                        });
                        txn.emit_effect(ControlEffect::SagaBarrierRequested {
                            operation_id: *operation_id,
                            org: *org,
                            project: *project,
                            source: *source,
                            closing_epoch,
                            slots: target_slots.clone(),
                        });
                        Ok(vec![
                            RecordKey::Saga {
                                operation_id: *operation_id,
                            },
                            RecordKey::OrgAuthority { org: *org },
                        ])
                    }
                    Err(e) => Err(e.to_cause()),
                }
            }
        }
        Body::DeleteScope {
            operation_id,
            org,
            project,
            target_slots,
        } => {
            if txn.state.sagas.get(*operation_id).is_some() {
                Err(Cause::Conflict)
            } else {
                let cur_org = txn.state.authority.org(*org).cloned();
                let closing_epoch = cur_org.as_ref().map_or(1, |r| r.policy_epoch.max(1));
                let new_epoch = closing_epoch.saturating_add(1);
                let org_rec = OrgAuthorityRecord {
                    org: *org,
                    policy_epoch: new_epoch,
                    closing: cur_org.as_ref().is_some_and(|r| r.closing) || project.is_none(),
                    version: cur_org.as_ref().map_or(0, |r| r.version) + 1,
                };
                let (ok, ov) = txn.state.authority.put_org(org_rec);
                txn.delta.push_put(TableKind::Authority, ok, ov);

                if let Some(p) = project {
                    let pv = txn.state.authority.project_version(*org, *p) + 1;
                    let (pk, pval) = txn.state.authority.put_project(ProjectAuthorityRecord {
                        org: *org,
                        project: *p,
                        closing: true,
                        version: pv,
                    });
                    txn.delta.push_put(TableKind::Authority, pk, pval);
                }

                let saga = BarrierSagaRecord {
                    operation_id: *operation_id,
                    kind: SagaKind::Deletion,
                    org: *org,
                    project: *project,
                    source: None,
                    closing_epoch,
                    target_slots: target_slots.clone(),
                    recorded_barriers: BTreeMap::new(),
                    phase: SagaPhase::Fencing,
                    derived_effects_paused: true,
                    deleted_origin_suppressed: false,
                    version: 1,
                };
                match txn.state.sagas.put(saga) {
                    Ok((sk, sv)) => {
                        txn.delta.push_put(TableKind::Saga, sk, sv);
                        txn.emit_effect(ControlEffect::PublishAuthority {
                            term: txn.state.applied_term,
                            applied_index: txn.state.applied_index,
                        });
                        txn.emit_effect(ControlEffect::SagaBarrierRequested {
                            operation_id: *operation_id,
                            org: *org,
                            project: *project,
                            source: None,
                            closing_epoch,
                            slots: target_slots.clone(),
                        });
                        Ok(vec![
                            RecordKey::Saga {
                                operation_id: *operation_id,
                            },
                            RecordKey::OrgAuthority { org: *org },
                        ])
                    }
                    Err(e) => Err(e.to_cause()),
                }
            }
        }
        Body::RecordBarrier {
            operation_id,
            org,
            slot,
            barrier_index,
        } => {
            let Some(mut saga) = txn.state.sagas.get(*operation_id).cloned() else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            if saga.org != *org {
                Err(Cause::Forbidden)
            } else if saga.phase != SagaPhase::Fencing || !saga.target_slots.contains(slot) {
                Err(Cause::Conflict)
            } else if let Some(&existing) = saga.recorded_barriers.get(slot) {
                if existing == *barrier_index {
                    Ok(vec![RecordKey::Saga {
                        operation_id: *operation_id,
                    }])
                } else {
                    Err(Cause::Conflict)
                }
            } else {
                saga.recorded_barriers.insert(*slot, *barrier_index);
                saga.version = saga.version.saturating_add(1);
                match txn.state.sagas.put(saga) {
                    Ok((sk, sv)) => {
                        txn.delta.push_put(TableKind::Saga, sk, sv);
                        Ok(vec![RecordKey::Saga {
                            operation_id: *operation_id,
                        }])
                    }
                    Err(e) => Err(e.to_cause()),
                }
            }
        }
        Body::CompleteFence { operation_id, org } => {
            let Some(mut saga) = txn.state.sagas.get(*operation_id).cloned() else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            if saga.org != *org {
                Err(Cause::Forbidden)
            } else if saga.phase == SagaPhase::Complete {
                Ok(vec![RecordKey::Saga {
                    operation_id: *operation_id,
                }])
            } else if saga.phase != SagaPhase::Fencing || !saga.all_barriers_recorded() {
                // C12-9: unavailable slot / missing barrier blocks completion, never silently skips!
                Err(Cause::Conflict)
            } else {
                saga.phase = SagaPhase::Complete;
                saga.deleted_origin_suppressed = saga.kind == SagaKind::Deletion;
                saga.version = saga.version.saturating_add(1);
                let barrier_project = if saga.source.is_some() {
                    None
                } else {
                    saga.project
                };
                let existing_barrier = txn
                    .state
                    .authority
                    .barriers()
                    .get(&(saga.org, barrier_project))
                    .cloned();
                let next_epoch = saga.closing_epoch.saturating_add(1);
                let barrier_rec = AuthorityBarrierRecord {
                    org: saga.org,
                    project: barrier_project,
                    barrier_epoch: existing_barrier
                        .as_ref()
                        .map_or(next_epoch, |b| b.barrier_epoch.max(next_epoch)),
                    tombstone: existing_barrier.as_ref().is_some_and(|b| b.tombstone)
                        || (saga.kind == SagaKind::Deletion && saga.source.is_none()),
                    control_index: txn.state.applied_index,
                };
                let (bk, bv) = txn.state.authority.put_barrier(barrier_rec);
                txn.delta.push_put(TableKind::Authority, bk, bv);
                match txn.state.sagas.put(saga) {
                    Ok((sk, sv)) => {
                        txn.delta.push_put(TableKind::Saga, sk, sv);
                        txn.emit_effect(ControlEffect::PublishAuthority {
                            term: txn.state.applied_term,
                            applied_index: txn.state.applied_index,
                        });
                        Ok(vec![RecordKey::Saga {
                            operation_id: *operation_id,
                        }])
                    }
                    Err(e) => Err(e.to_cause()),
                }
            }
        }
        Body::Audit {
            audit_id,
            principal,
            org,
            action,
            target_id,
            policy_epoch,
            outcome_code,
            request_id,
            reason,
        } => {
            // O49-1: append-only per-record delta touching ONLY this new audit record key.
            let seq = txn.state.audits.next_seq();
            let rec = AuditRecord {
                seq,
                audit_id: *audit_id,
                principal: *principal,
                org: *org,
                action: *action,
                target_id: *target_id,
                policy_epoch: *policy_epoch,
                outcome_code: *outcome_code,
                request_id: *request_id,
                at_ns: entry.admitted_at_ns,
                reason: reason.clone(),
            };
            match txn.state.audits.append(rec) {
                Ok((k, v)) => {
                    txn.delta.push_put(TableKind::Audit, k, v);
                    Ok(vec![RecordKey::Audit { seq }])
                }
                Err(e) => Err(e.to_cause()),
            }
        }
        Body::SettleWindow {
            window_id,
            scope,
            add_admitted_bytes,
            add_settled_bytes,
            add_record_count,
        } => {
            // O46-1: accumulates per window so table cost grows per window, not per command.
            let prev = txn.state.settlements.get(*window_id, *scope).cloned();
            let rec = SettlementRecord {
                window_id: *window_id,
                scope: *scope,
                admitted_bytes: prev
                    .as_ref()
                    .map_or(0, |r| r.admitted_bytes)
                    .saturating_add(*add_admitted_bytes),
                settled_bytes: prev
                    .as_ref()
                    .map_or(0, |r| r.settled_bytes)
                    .saturating_add(*add_settled_bytes),
                record_count: prev
                    .as_ref()
                    .map_or(0, |r| r.record_count)
                    .saturating_add(*add_record_count),
                version: prev.as_ref().map_or(0, |r| r.version).saturating_add(1),
            };
            let (k, v) = txn.state.settlements.put(rec);
            txn.delta.push_put(TableKind::Settlement, k, v);
            Ok(vec![RecordKey::Settlement {
                window_id: *window_id,
                scope: *scope,
            }])
        }
        Body::PutPlanRecord {
            org,
            plan_id,
            payload_hash,
            cost_units,
        } => {
            let ver = txn.state.plans.version(*org, *plan_id) + 1;
            let rec = PlanRecord {
                org: *org,
                plan_id: *plan_id,
                payload_hash: *payload_hash,
                cost_units: *cost_units,
                version: ver,
            };
            let (k, v) = txn.state.plans.put(rec);
            txn.delta.push_put(TableKind::Plan, k, v);
            Ok(vec![RecordKey::Plan {
                org: *org,
                plan_id: *plan_id,
            }])
        }
        Body::PutEvaluationRecord {
            org,
            rule_id,
            eval_at_ns,
            state_tag,
            value_bits,
        } => {
            let ver = txn.state.evaluations.version(*org, *rule_id, *eval_at_ns) + 1;
            let rec = EvaluationRecord {
                org: *org,
                rule_id: *rule_id,
                eval_at_ns: *eval_at_ns,
                state_tag: *state_tag,
                value_bits: *value_bits,
                version: ver,
            };
            let (k, v) = txn.state.evaluations.put(rec);
            txn.delta.push_put(TableKind::Evaluation, k, v);
            Ok(vec![RecordKey::Evaluation {
                org: *org,
                rule_id: *rule_id,
                eval_at_ns: *eval_at_ns,
            }])
        }
        Body::BeginErasureOp {
            op_id,
            coverage_epoch,
            group,
            mode,
            deny_fence_index,
            deny_epoch,
            initial_voters,
        } => match mode.validate_phase2() {
            Err(cause) => Err(cause),
            Ok(()) => {
                if txn.state.erasure.get_op(*op_id, *coverage_epoch).is_some() {
                    Err(Cause::Conflict)
                } else {
                    let mut coverage_set = std::collections::BTreeSet::new();
                    let mut current_voters = BTreeMap::new();
                    for &d in initial_voters {
                        coverage_set.insert(d);
                        current_voters.insert(d.voter, d.incarnation);
                    }
                    let rec = ErasureOpRecord {
                        op_id: *op_id,
                        coverage_epoch: *coverage_epoch,
                        group: *group,
                        org: mode.org(),
                        mode: *mode,
                        deny_fence_index: *deny_fence_index,
                        deny_epoch: *deny_epoch,
                        control_commit_index: entry.index,
                        coverage_set,
                        current_voters,
                        retired_disks: std::collections::BTreeSet::new(),
                        proven_gone_disks: std::collections::BTreeSet::new(),
                        acks: BTreeMap::new(),
                        receipt: None,
                        version: 1,
                    };
                    let (k, v) = txn.state.erasure.put_op(rec);
                    txn.delta.push_put(TableKind::Erasure, k, v);
                    let mut scrub = txn.state.erasure.scrub().clone();
                    scrub.note_erasure_mode(*mode);
                    let (sk, sv) = txn.state.erasure.put_scrub(scrub);
                    txn.delta.push_put(TableKind::Erasure, sk, sv);
                    Ok(vec![RecordKey::ErasureOp {
                        op_id: *op_id,
                        coverage_epoch: *coverage_epoch,
                    }])
                }
            }
        },
        Body::RecordVoterErasureAck { ack } => {
            // O43-2: evidence-only, caller-bound, idempotent with zero idle churn.
            let Some(mut op) = txn
                .state
                .erasure
                .get_op(ack.op_id, ack.coverage_epoch)
                .cloned()
            else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            let disk = VoterDiskId {
                voter: ack.voter,
                incarnation: ack.incarnation,
            };
            if !op.coverage_set.contains(&disk) || ack.cut < op.deny_fence_index {
                return finalize_rejected(
                    txn,
                    entry,
                    content_digest,
                    Cause::Invalid(InvalidReason::Batch),
                );
            }
            if op.acks.get(&disk) == Some(ack) {
                // Already current: zero state mutation and zero idle churn (`O43-2`).
                Ok(Vec::new())
            } else if let Some(prev) = op.acks.get(&disk)
                && (ack.install_counter, ack.generation) < (prev.install_counter, prev.generation)
            {
                // Reject reordered/stale ack that would regress a newer (install_counter, gen).
                Err(Cause::Conflict)
            } else {
                op.acks.insert(disk, ack.clone());
                op.version = op.version.saturating_add(1);
                let (k, v) = txn.state.erasure.put_op(op);
                txn.delta.push_put(TableKind::Erasure, k, v);
                Ok(vec![RecordKey::ErasureOp {
                    op_id: ack.op_id,
                    coverage_epoch: ack.coverage_epoch,
                }])
            }
        }
        Body::WithdrawVoterErasureAck {
            voter,
            incarnation,
            op_id,
            coverage_epoch,
        } => {
            // O35-1, O43-2: evidence-only withdrawal on snapshot install; idempotent with zero churn.
            let Some(mut op) = txn.state.erasure.get_op(*op_id, *coverage_epoch).cloned() else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            let disk = VoterDiskId {
                voter: *voter,
                incarnation: *incarnation,
            };
            if op.acks.remove(&disk).is_some() {
                op.version = op.version.saturating_add(1);
                let (k, v) = txn.state.erasure.put_op(op);
                txn.delta.push_put(TableKind::Erasure, k, v);
                Ok(vec![RecordKey::ErasureOp {
                    op_id: *op_id,
                    coverage_epoch: *coverage_epoch,
                }])
            } else {
                Ok(Vec::new())
            }
        }
        Body::RegisterDiskReplacement {
            op_id,
            coverage_epoch,
            voter,
            old_incarnation,
            new_incarnation,
        } => {
            let Some(mut op) = txn.state.erasure.get_op(*op_id, *coverage_epoch).cloned() else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            let old_disk = VoterDiskId {
                voter: *voter,
                incarnation: *old_incarnation,
            };
            let new_disk = VoterDiskId {
                voter: *voter,
                incarnation: *new_incarnation,
            };
            if op.current_voters.get(voter) != Some(old_incarnation) {
                Err(Cause::Conflict)
            } else {
                // O43-1 & O74-1: new disk enters coverage_set with NO inherited ack; old disk
                // remains in coverage_set and retired_disks until proven gone or pre-acked.
                op.coverage_set.insert(old_disk);
                op.coverage_set.insert(new_disk);
                op.retired_disks.insert(old_disk);
                op.current_voters.insert(*voter, *new_incarnation);
                op.acks.remove(&new_disk);
                op.version = op.version.saturating_add(1);
                let (k, v) = txn.state.erasure.put_op(op);
                txn.delta.push_put(TableKind::Erasure, k, v);
                Ok(vec![RecordKey::ErasureOp {
                    op_id: *op_id,
                    coverage_epoch: *coverage_epoch,
                }])
            }
        }
        Body::ConfirmRetiredDiskGone {
            op_id,
            coverage_epoch,
            voter,
            incarnation,
        } => {
            let Some(mut op) = txn.state.erasure.get_op(*op_id, *coverage_epoch).cloned() else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            let disk = VoterDiskId {
                voter: *voter,
                incarnation: *incarnation,
            };
            if !op.retired_disks.contains(&disk) {
                Err(Cause::NotFound)
            } else {
                op.proven_gone_disks.insert(disk);
                op.version = op.version.saturating_add(1);
                let (k, v) = txn.state.erasure.put_op(op);
                txn.delta.push_put(TableKind::Erasure, k, v);
                Ok(vec![RecordKey::ErasureOp {
                    op_id: *op_id,
                    coverage_epoch: *coverage_epoch,
                }])
            }
        }
        Body::PlaceLegalHold { hold } => {
            let mut rec = hold.clone();
            rec.active = true;
            rec.version = txn.state.erasure.hold_version(rec.hold_id) + 1;
            let hold_id = rec.hold_id;
            let (k, v) = txn.state.erasure.put_hold(rec);
            txn.delta.push_put(TableKind::Erasure, k, v);
            Ok(vec![RecordKey::LegalHold { hold_id }])
        }
        Body::ReleaseLegalHold { hold_id, org } => {
            let Some(mut rec) = txn.state.erasure.get_hold(*hold_id).cloned() else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            if rec.org != *org {
                Err(Cause::Forbidden)
            } else {
                rec.active = false;
                rec.version = rec.version.saturating_add(1);
                let (k, v) = txn.state.erasure.put_hold(rec);
                txn.delta.push_put(TableKind::Erasure, k, v);
                Ok(vec![RecordKey::LegalHold { hold_id: *hold_id }])
            }
        }
        Body::RecordErasureReceipt { receipt } => {
            let Some(mut op) = txn
                .state
                .erasure
                .get_op(receipt.op_id, receipt.coverage_epoch)
                .cloned()
            else {
                return finalize_rejected(txn, entry, content_digest, Cause::NotFound);
            };
            if let crate::command::CommandScope::OrgScoped { org } = entry.command.scope
                && org != op.org
            {
                Err(Cause::Forbidden)
            } else if receipt.read_point < op.deny_fence_index
                || receipt.control_read_index < op.control_commit_index
            {
                Err(Cause::Invalid(InvalidReason::Batch))
            } else {
                op.receipt = Some(receipt.clone());
                op.version = op.version.saturating_add(1);
                let (k, v) = txn.state.erasure.put_op(op);
                txn.delta.push_put(TableKind::Erasure, k, v);
                Ok(vec![RecordKey::ErasureOp {
                    op_id: receipt.op_id,
                    coverage_epoch: receipt.coverage_epoch,
                }])
            }
        }
    };

    match applied_result {
        Ok(affected) => {
            // O43-2: evidence-only voter erasure acknowledgements/withdrawals NEVER bump global
            // control revision and NEVER alter authority preconditions of unrelated commands.
            if !entry.command.body.is_evidence_only() {
                txn.state.revision = txn.state.revision.saturating_add(1);
            }
            let res = CommandResult {
                revision: txn.state.revision,
                affected,
                cursor: Cursor {
                    group: txn.state.control_group,
                    index: txn.state.applied_index,
                },
            };
            txn.record_retry(entry, content_digest, CompactOutcome::Applied(res.clone()));
            Outcome::Applied(res)
        }
        Err(cause) => {
            txn.record_retry(entry, content_digest, CompactOutcome::Rejected(cause));
            Outcome::applied_rejected(cause)
        }
    }
}

/// Convenience wrapper running [`apply`] in a fresh [`Txn`] and returning `(outcome, delta, effects)`.
pub fn apply_entry(
    state: &mut ControlState,
    entry: &ControlEntry,
) -> (Outcome<CommandResult>, WriteDelta, Vec<ControlEffect>) {
    let mut txn = Txn::new(state);
    let outcome = apply(&mut txn, entry);
    let (delta, effects) = txn.into_parts();
    (outcome, delta, effects)
}

fn finalize_rejected(
    txn: &mut Txn<'_>,
    entry: &ControlEntry,
    content_digest: [u8; 32],
    cause: Cause,
) -> Outcome<CommandResult> {
    txn.record_retry(entry, content_digest, CompactOutcome::Rejected(cause));
    Outcome::applied_rejected(cause)
}

// ------------------------------------------------------------------------------------------------
// Bounded-turn writer fairness scheduler (O107-1, C05-18, Review Focus 6)
// ------------------------------------------------------------------------------------------------

/// Configuration for control writer fairness under saturating intake (`O107-1`, `C05-18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FairnessConfig {
    /// Number of proposal drops after which a writer earns a reserved fairness slot.
    pub escalation_drops: u32,
    /// Scheduling window length (in admitted proposal slots) over which the duty cap applies.
    pub duty_window: u32,
    /// Maximum reserved turns granted per `duty_window` (e.g., 1 of every 4 slots = 25% duty cap).
    pub duty_cap_reserved: u32,
    /// Maximum waiters held in the reserved fairness lane.
    pub max_reserved_waiters: usize,
}

impl Default for FairnessConfig {
    fn default() -> FairnessConfig {
        FairnessConfig {
            escalation_drops: 1,
            duty_window: 4,
            duty_cap_reserved: 1,
            max_reserved_waiters: 64,
        }
    }
}

/// Observable counters for writer fairness and proposal drop/retry verification (`O107-1`, `I-ctl-2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FairnessStats {
    pub proposals_admitted: u64,
    pub proposals_dropped: u64,
    pub reserved_turns_granted: u64,
    pub other_work_completed: u64,
    pub conflict_aborts_on_rejudge: u64,
    pub per_command_drops: BTreeMap<Id, u64>,
    pub per_command_retries: BTreeMap<Id, u64>,
}

#[derive(Clone, Debug)]
struct WriterTicket {
    command: Command,
    drops: u32,
    retries: u32,
    enqueued_tick: u64,
    in_reserved: bool,
}

/// Deterministic sans-IO control writer fairness scheduler (`O107-1`, `C05-18`).
///
/// Tracks dropped control proposals, re-judges their original read-record preconditions against the
/// live `ControlState` without ever silently adopting a different caller view, and promotes
/// repeatedly dropped writers into a FIFO reserved lane bounded by a strict duty cap so other
/// control work always continues.
#[derive(Clone, Debug)]
pub struct WriterFairnessScheduler {
    config: FairnessConfig,
    tickets: BTreeMap<Id, WriterTicket>,
    reserved_queue: VecDeque<Id>,
    window_slot: u32,
    window_reserved_used: u32,
    stats: FairnessStats,
}

impl WriterFairnessScheduler {
    pub fn new(config: FairnessConfig) -> WriterFairnessScheduler {
        assert!(config.duty_window >= 2, "duty_window must be >= 2");
        assert!(
            config.duty_cap_reserved >= 1 && config.duty_cap_reserved < config.duty_window,
            "duty_cap_reserved must be in 1..duty_window so other work continues"
        );
        WriterFairnessScheduler {
            config,
            tickets: BTreeMap::new(),
            reserved_queue: VecDeque::new(),
            window_slot: 0,
            window_reserved_used: 0,
            stats: FairnessStats::default(),
        }
    }

    pub fn config(&self) -> FairnessConfig {
        self.config
    }

    pub fn stats(&self) -> &FairnessStats {
        &self.stats
    }

    pub fn reserved_len(&self) -> usize {
        self.reserved_queue.len()
    }

    /// Registers a control command submitted by a writer.
    pub fn enqueue(&mut self, command: Command, tick: u64) {
        let id = command.id;
        self.tickets.entry(id).or_insert(WriterTicket {
            command,
            drops: 0,
            retries: 0,
            enqueued_tick: tick,
            in_reserved: false,
        });
    }

    /// Re-judges `cmd_id` after losing a proposal race (`O107-1`, `C05-18`).
    ///
    /// * If any record named in the command's original precondition changed in `state`, removes
    ///   the ticket and returns `Err(Cause::Conflict)` (never retries against a different view).
    /// * If all read-record preconditions still hold (regardless of unrelated commits), records
    ///   the drop and retry counters, escalates to the reserved fairness lane once
    ///   `drops >= escalation_drops`, and returns `Ok(retries)`.
    pub fn rejudge_after_drop(&mut self, cmd_id: &Id, state: &ControlState) -> Result<u32, Cause> {
        let Some(ticket) = self.tickets.get_mut(cmd_id) else {
            return Err(Cause::NotFound);
        };
        ticket.drops = ticket.drops.saturating_add(1);
        self.stats.proposals_dropped = self.stats.proposals_dropped.saturating_add(1);
        *self.stats.per_command_drops.entry(*cmd_id).or_insert(0) += 1;

        if !state.check_precondition(&ticket.command.precondition) {
            self.stats.conflict_aborts_on_rejudge =
                self.stats.conflict_aborts_on_rejudge.saturating_add(1);
            self.tickets.remove(cmd_id);
            self.reserved_queue.retain(|id| id != cmd_id);
            return Err(Cause::Conflict);
        }

        ticket.retries = ticket.retries.saturating_add(1);
        *self.stats.per_command_retries.entry(*cmd_id).or_insert(0) += 1;
        if ticket.drops >= self.config.escalation_drops
            && !ticket.in_reserved
            && self.reserved_queue.len() < self.config.max_reserved_waiters
        {
            ticket.in_reserved = true;
            self.reserved_queue.push_back(*cmd_id);
        }
        Ok(ticket.retries)
    }

    /// Selects the next proposal slot respecting the duty cap:
    /// * If a reserved writer is waiting AND this window has remaining reserved duty budget,
    ///   grants the slot to the oldest eligible reserved writer (re-verifying its preconditions).
    /// * Keeps the ticket tracked until [`Self::mark_completed`] (or a precondition [`Cause::Conflict`]
    ///   on drop) so a reserved proposal that is dropped again can still be re-judged and re-queued.
    /// * Otherwise admits normal/background work (counted in `other_work_completed`).
    pub fn next_admitted_reserved(&mut self, state: &ControlState) -> Option<Command> {
        let can_use_reserved = self.window_reserved_used < self.config.duty_cap_reserved;
        if can_use_reserved {
            while let Some(id) = self.reserved_queue.pop_front() {
                let Some(ticket) = self.tickets.get_mut(&id) else {
                    continue;
                };
                ticket.in_reserved = false;
                if !state.check_precondition(&ticket.command.precondition) {
                    self.tickets.remove(&id);
                    self.stats.conflict_aborts_on_rejudge =
                        self.stats.conflict_aborts_on_rejudge.saturating_add(1);
                    continue;
                }
                let _ = ticket.enqueued_tick;
                let cmd = ticket.command.clone();
                self.advance_window(true);
                self.stats.proposals_admitted = self.stats.proposals_admitted.saturating_add(1);
                self.stats.reserved_turns_granted =
                    self.stats.reserved_turns_granted.saturating_add(1);
                return Some(cmd);
            }
        }
        None
    }

    /// Records admission of a non-reserved background command on the current slot so the duty
    /// window advances and `other_work_completed` is tracked.
    pub fn record_other_work_admitted(&mut self) {
        self.advance_window(false);
        self.stats.proposals_admitted = self.stats.proposals_admitted.saturating_add(1);
        self.stats.other_work_completed = self.stats.other_work_completed.saturating_add(1);
    }

    /// Marks a tracked command completed (e.g. if it committed via the normal lane before needing
    /// its reserved turn).
    pub fn mark_completed(&mut self, cmd_id: &Id) {
        self.tickets.remove(cmd_id);
        self.reserved_queue.retain(|id| id != cmd_id);
    }

    fn advance_window(&mut self, used_reserved: bool) {
        if used_reserved {
            self.window_reserved_used += 1;
        }
        self.window_slot += 1;
        if self.window_slot >= self.config.duty_window {
            self.window_slot = 0;
            self.window_reserved_used = 0;
        }
    }
}
