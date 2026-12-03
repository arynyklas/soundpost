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

use crate::command::{Body, Command, CommandResult, ControlEntry, RecordKey};
use crate::effects::{ControlEffect, OutboxRecord};
use crate::retry::{CompactOutcome, RetryRecord};
use crate::state::ControlState;
use crate::table::{
    AdmissionRecord, AuthorityBarrierRecord, BookRecord, InstanceRecord, LoginRecord,
    OrgAuthorityRecord, ProjectAuthorityRecord, SettlementRecord, TableKind, WriteDelta,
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
    };

    match applied_result {
        Ok(affected) => {
            txn.state.revision = txn.state.revision.saturating_add(1);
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
