// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Retention policies, all four deletion modes (including multi-voter PR-12 entity mode), legal
//! holds, exact/conservative over-erasure range matching, restricted-raw expiry & free-text
//! redaction, unredacted operator gap/audit reasons, and the 90-day lifecycle evidence journal
//! (`C05-7`, `C11-4`, `D12-1`, `D12-7`, `D12-9`, `O3-1`, `O6-3`, `O11-1`, `O34-1`, `O45-1`,
//! `O46-2`, `O110-20`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{WorkflowError, WorkflowResult, sha256_parts};

/// Nanoseconds in one nominal 24-hour day.
pub const NS_PER_DAY: i64 = 24 * 60 * 60 * 1_000_000_000;
/// 90-day lifecycle evidence journal retention (`C05-7`, `D12-9`).
pub const LIFECYCLE_JOURNAL_DAYS: u32 = 90;
/// Default max backup retention (`D12-7`): 30 days.
pub const MAX_BACKUP_RETENTION_DAYS: u32 = 30;
/// Maximum byte length of unredacted operator audit / gap reasons (`O45-1`).
pub const MAX_OPERATOR_REASON_BYTES: usize = 64;
/// Default bounded settlement batch size (`O46-2`).
pub const MAX_SETTLE_BATCH: usize = 64;

/// Signal classes governed by retention policy (`D12-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionSignal {
    Metrics,
    Logs,
    Traces,
    Capability,
    Loss,
    Errors,
    Issues,
    Incidents,
    Conditions,
    Jobs,
    Replay,
    Profiles,
    Artifacts,
    Audit,
}

/// Effective retention policy in whole days (`D12-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub days: BTreeMap<RetentionSignal, u32>,
    /// Restricted-raw sources expire in 1 day (24 hours) by default (`O6-3`).
    pub restricted_raw_days: u32,
    pub artifact_days: u32,
    pub audit_days: u32,
}

impl Default for RetentionPolicy {
    /// Exact approved defaults (`D12-1`):
    /// - metrics / logs / traces / capability / loss: 14 days
    /// - errors / issues / incident timelines / conditions / job histories: 90 days
    /// - replay / profiles: 7 days
    /// - artifacts / symbols: 90 days (or until last referencing retained record expires)
    /// - audit: 365 days
    /// - restricted_raw: 1 day (24h)
    fn default() -> Self {
        let mut days = BTreeMap::new();
        for s in [
            RetentionSignal::Metrics,
            RetentionSignal::Logs,
            RetentionSignal::Traces,
            RetentionSignal::Capability,
            RetentionSignal::Loss,
        ] {
            days.insert(s, 14);
        }
        for s in [
            RetentionSignal::Errors,
            RetentionSignal::Issues,
            RetentionSignal::Incidents,
            RetentionSignal::Conditions,
            RetentionSignal::Jobs,
        ] {
            days.insert(s, 90);
        }
        days.insert(RetentionSignal::Replay, 7);
        days.insert(RetentionSignal::Profiles, 7);
        days.insert(RetentionSignal::Artifacts, 90);
        days.insert(RetentionSignal::Audit, 365);
        Self {
            days,
            restricted_raw_days: 1,
            artifact_days: 90,
            audit_days: 365,
        }
    }
}

impl RetentionPolicy {
    /// Returns retention days for a signal (restricted-raw overrides to shorter raw period, `O6-3`).
    pub fn days_for(&self, signal: RetentionSignal, restricted_raw: bool) -> u32 {
        if restricted_raw && self.restricted_raw_days > 0 {
            return self.restricted_raw_days;
        }
        self.days.get(&signal).copied().unwrap_or(14)
    }

    /// Computes admission deadline once at admission (`D12-1`: existing ACKed data keeps its
    /// deadline until expiry or authorized deletion).
    pub fn admission_deadline_ns(
        &self,
        admitted_at_ns: i64,
        signal: RetentionSignal,
        restricted_raw: bool,
    ) -> i64 {
        let d = i64::from(self.days_for(signal, restricted_raw));
        admitted_at_ns.saturating_add(d.saturating_mul(NS_PER_DAY))
    }

    /// Unified effective artifact retention deadline used by BOTH artifact reads AND artifact
    /// deletion/GC (`O34-1`, `D12-1`): `max(uploaded_at + artifact_days, max_referencing_deadline)`.
    pub fn effective_artifact_deadline_ns(
        &self,
        uploaded_at_ns: i64,
        referencing_deadlines_ns: &[i64],
    ) -> i64 {
        let base =
            uploaded_at_ns.saturating_add(i64::from(self.artifact_days).saturating_mul(NS_PER_DAY));
        referencing_deadlines_ns
            .iter()
            .copied()
            .fold(base, i64::max)
    }
}

/// Versioned org or project retention override (`D12-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionOverride {
    pub org_id: String,
    pub project_id: Option<String>,
    pub effective_at_ns: i64,
    pub days: BTreeMap<RetentionSignal, u32>,
    pub restricted_raw_days: Option<u32>,
    pub artifact_days: Option<u32>,
}

/// Resolves the effective retention policy at instant `at_ns` by layering org defaults then
/// project overrides whose `effective_at_ns <= at_ns` (`D12-1`).
pub fn resolve_retention_policy(
    overrides: &[RetentionOverride],
    org_id: &str,
    project_id: Option<&str>,
    at_ns: i64,
) -> RetentionPolicy {
    let mut out = RetentionPolicy::default();
    let mut apply = |ov: &RetentionOverride| {
        for (&sig, &d) in &ov.days {
            if d > 0 {
                out.days.insert(sig, d);
            }
        }
        if let Some(raw) = ov.restricted_raw_days
            && raw > 0
        {
            out.restricted_raw_days = raw;
        }
        if let Some(art) = ov.artifact_days
            && art > 0
        {
            out.artifact_days = art;
        }
    };

    // Org-level overrides first, ordered by effective_at_ns.
    let mut org_ovs: Vec<&RetentionOverride> = overrides
        .iter()
        .filter(|o| o.org_id == org_id && o.project_id.is_none() && o.effective_at_ns <= at_ns)
        .collect();
    org_ovs.sort_by_key(|o| o.effective_at_ns);
    for ov in org_ovs {
        apply(ov);
    }

    // Project-level overrides second.
    if let Some(pid) = project_id {
        let mut proj_ovs: Vec<&RetentionOverride> = overrides
            .iter()
            .filter(|o| {
                o.org_id == org_id
                    && o.project_id.as_deref() == Some(pid)
                    && o.effective_at_ns <= at_ns
            })
            .collect();
        proj_ovs.sort_by_key(|o| o.effective_at_ns);
        for ov in proj_ovs {
            apply(ov);
        }
    }
    out
}

/// All 4 deletion modes (`C11-4`, `D12-7`, `O110-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteMode {
    RetireOrg,
    RetireProject,
    HistoricalRange,
    /// Multi-voter entity-root deletion (replay, profile, artifact roots; PR-12 `O110-20`).
    Entity,
}

/// Entity root class for `DeleteMode::Entity` (`O110-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityRootKind {
    Replay,
    Profile,
    Artifact,
}

/// Target entity root for `DeleteMode::Entity`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntityRootRef {
    pub kind: EntityRootKind,
    pub id: String,
}

/// Deletion predicate persisted in control & authority tombstones (`C11-4`, `D12-7`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletePredicate {
    pub operation_id: String,
    pub org_id: String,
    pub mode: DeleteMode,
    pub generation: u64,
    pub project_ids: Vec<String>,
    pub signals: Vec<RetentionSignal>,
    pub start_ns: Option<i64>,
    pub end_ns: Option<i64>,
    pub entities: Vec<EntityRootRef>,
}

impl DeletePredicate {
    /// Computes canonical SHA-256 digest of this deletion predicate for the restore authority ledger.
    pub fn digest(&self) -> [u8; 32] {
        let raw = serde_json::to_vec(self).unwrap_or_default();
        sha256_parts(&[b"soundpost.delete.predicate.v1\0", &raw])
    }
}

/// Legal hold blocking physical deletion of overlapping scopes (`C11-4`, `D12-7`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalHold {
    pub hold_id: String,
    pub org_id: String,
    pub project_ids: Vec<String>,
    pub start_ns: Option<i64>,
    pub end_ns: Option<i64>,
    pub entities: Vec<EntityRootRef>,
    pub reason: String,
    pub actor: String,
    pub active: bool,
}

impl LegalHold {
    /// Reports whether this active legal hold overlaps the given deletion predicate.
    pub fn overlaps(&self, pred: &DeletePredicate) -> bool {
        if !self.active || self.org_id != pred.org_id {
            return false;
        }
        // Project overlap: empty project list means org-wide.
        let project_overlap = self.project_ids.is_empty()
            || pred.project_ids.is_empty()
            || self
                .project_ids
                .iter()
                .any(|p| pred.project_ids.contains(p));
        if !project_overlap {
            return false;
        }
        // Entity overlap for Entity mode.
        if pred.mode == DeleteMode::Entity && !self.entities.is_empty() {
            return self.entities.iter().any(|e| pred.entities.contains(e));
        }
        // Time range overlap for HistoricalRange.
        if let (Some(hs), Some(he), Some(ps), Some(pe)) =
            (self.start_ns, self.end_ns, pred.start_ns, pred.end_ns)
        {
            return hs <= pe && ps <= he;
        }
        true
    }
}

/// Phase of a deletion operation (`C11-4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletePhase {
    Held,
    Fencing,
    BarrierRecorded,
    AuthorityVerified,
    Complete,
}

/// Physical erasure status (`C11-4`, `D12-7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalStatus {
    Pending,
    Held,
    Done,
}

/// Over-erased record reporting (`O3-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverErasedReport {
    pub state_id: String,
    pub reason: String,
}

/// Deletion request submitted to `RetentionEngine::delete` (`C11-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRequest {
    pub command_id: String,
    pub org_id: String,
    pub mode: DeleteMode,
    pub project_ids: Vec<String>,
    pub signals: Vec<RetentionSignal>,
    pub start_ns: Option<i64>,
    pub end_ns: Option<i64>,
    pub entities: Vec<EntityRootRef>,
    pub reason: String,
    pub expected_voters: Vec<String>,
}

/// Multi-voter erasure proof for `DeleteMode::Entity` (PR-12 `O110-20`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityVoterProof {
    pub voter_id: String,
    pub generation: u64,
    pub root_digests: Vec<[u8; 32]>,
    pub acked_at_ns: i64,
}

/// Full deletion operation state tracked by `RetentionEngine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionOperation {
    pub command_id: String,
    pub predicate: DeletePredicate,
    pub phase: DeletePhase,
    pub physical: PhysicalStatus,
    pub physical_deadline_ns: i64,
    pub backup_deadline_ns: i64,
    pub blocking_holds: Vec<String>,
    pub expected_voters: BTreeSet<String>,
    pub voter_proofs: BTreeMap<String, EntityVoterProof>,
    pub authority_verified_seq: Option<u64>,
    pub over_erased: Vec<OverErasedReport>,
    pub reason: String,
}

/// Public receipt returned by `delete` and `poll_delete` (`C11-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteReceipt {
    pub operation_id: String,
    pub mode: DeleteMode,
    pub phase: DeletePhase,
    pub physical: PhysicalStatus,
    pub generation: u64,
    pub physical_deadline_ns: i64,
    pub backup_deadline_ns: i64,
    pub blocking_holds: Vec<String>,
    pub voter_acks: usize,
    pub required_voters: usize,
    pub over_erased: Vec<OverErasedReport>,
    pub safe_reason: String,
}

/// Validates an unredacted operator audit or evidence-gap reason (`O45-1`: 1..=64 bytes, no
/// control characters).
pub fn validate_operator_reason(reason: &str) -> WorkflowResult<()> {
    if reason.is_empty()
        || reason.len() > MAX_OPERATOR_REASON_BYTES
        || reason.chars().any(char::is_control)
    {
        return Err(WorkflowError::Invalid("operator_reason_invalid"));
    }
    Ok(())
}

/// Result of evaluating whether a stored record matches a historical-range deletion (`O3-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeMatchOutcome {
    /// Outside range; keep intact.
    Keep,
    /// Exact timestamp or recorded window overlaps range; delete without over-erasure.
    ExactDelete,
    /// State carries NO recorded time window; delete conservatively and report as over-erased (`O3-1`).
    ConservativeOverErase,
}

/// Evaluates `O3-1` exact & conservative over-erasure rules for a `HistoricalRange` predicate:
/// - Known exact timestamp: deleted iff `start <= ts <= end`.
/// - Unknown exact time but recorded window `[win_start, win_end]`: deleted iff window overlaps
///   `[start, end]` (no over-erasure flag).
/// - No recorded window at all: deleted conservatively and reported as over-erased (`O3-1`).
pub fn evaluate_range_deletion(
    delete_start_ns: i64,
    delete_end_ns: i64,
    exact_timestamp_ns: Option<i64>,
    recorded_window_ns: Option<(i64, i64)>,
) -> RangeMatchOutcome {
    if let Some(ts) = exact_timestamp_ns {
        if ts >= delete_start_ns && ts <= delete_end_ns {
            RangeMatchOutcome::ExactDelete
        } else {
            RangeMatchOutcome::Keep
        }
    } else if let Some((ws, we)) = recorded_window_ns {
        if ws <= delete_end_ns && delete_start_ns <= we {
            RangeMatchOutcome::ExactDelete
        } else {
            RangeMatchOutcome::Keep
        }
    } else {
        RangeMatchOutcome::ConservativeOverErase
    }
}

/// Free-text container subject to `O6-3` redaction on scope deletion while preserving unredacted
/// operator audit/gap reasons (`O45-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedTextRecord {
    pub org_id: String,
    pub project_id: String,
    pub free_text: String,
    pub operator_audit_reason: String,
    pub restricted_raw: bool,
    pub admitted_at_ns: i64,
    pub redacted: bool,
}

/// Applies `O6-3` & `O45-1` erasure redaction: redacts free-text inside a deleted scope (or
/// expired restricted-raw record), while keeping the `1..=64`-byte operator audit reason intact.
pub fn redact_scoped_record(
    record: &mut ScopedTextRecord,
    policy: &RetentionPolicy,
    scope_deleted: bool,
    now_ns: i64,
) -> bool {
    let raw_expired = record.restricted_raw
        && now_ns
            >= policy.admission_deadline_ns(record.admitted_at_ns, RetentionSignal::Logs, true);
    if scope_deleted || raw_expired {
        record.free_text = "[redacted]".to_owned();
        record.redacted = true;
        // O45-1: `record.operator_audit_reason` is NEVER redacted.
        return true;
    }
    false
}

/// Sans-IO retention and deletion coordinator (`C11-4`, `D12-7`, `O46-2`, `O110-20`).
#[derive(Clone, Debug, Default)]
pub struct RetentionEngine {
    delete_generations: BTreeMap<String, u64>,
    operations: BTreeMap<String, DeletionOperation>,
    by_command: BTreeMap<(String, String), String>,
    holds: BTreeMap<String, LegalHold>,
    next_op_seq: u64,
}

impl RetentionEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the monotonic deletion generation for an organization.
    pub fn delete_generation(&self, org_id: &str) -> u64 {
        self.delete_generations.get(org_id).copied().unwrap_or(0)
    }

    /// Installs or updates a legal hold (`C11-4`, `D12-7`).
    pub fn put_hold(&mut self, hold: LegalHold) -> WorkflowResult<()> {
        validate_operator_reason(&hold.reason)?;
        if hold.hold_id.is_empty() || hold.org_id.is_empty() || hold.actor.is_empty() {
            return Err(WorkflowError::Invalid("legal_hold_invalid"));
        }
        self.holds.insert(hold.hold_id.clone(), hold);
        Ok(())
    }

    /// Releases a legal hold so held deletions may resume (`C11-4`).
    pub fn release_hold(&mut self, org_id: &str, hold_id: &str) -> WorkflowResult<()> {
        let hold = self
            .holds
            .get_mut(hold_id)
            .ok_or(WorkflowError::NotFound("legal_hold_not_found"))?;
        if hold.org_id != org_id {
            return Err(WorkflowError::NotFound("legal_hold_not_found"));
        }
        hold.active = false;
        Ok(())
    }

    /// Begins a deletion saga (`C11-4`, `D12-7`, `O110-20`). Idempotent by `(org_id, command_id)`.
    pub fn delete(
        &mut self,
        req: DeleteRequest,
        now_ns: i64,
        physical_within_ns: i64,
        backup_within_ns: i64,
    ) -> WorkflowResult<DeleteReceipt> {
        validate_operator_reason(&req.reason)?;
        if req.command_id.is_empty() || req.org_id.is_empty() || now_ns <= 0 {
            return Err(WorkflowError::Invalid("delete_request_invalid"));
        }
        if let Some(op_id) = self
            .by_command
            .get(&(req.org_id.clone(), req.command_id.clone()))
        {
            if let Some(existing) = self.operations.get(op_id) {
                let expected_voters: BTreeSet<String> =
                    req.expected_voters.iter().cloned().collect();
                if existing.predicate.mode != req.mode
                    || existing.predicate.project_ids != req.project_ids
                    || existing.predicate.signals != req.signals
                    || existing.predicate.start_ns != req.start_ns
                    || existing.predicate.end_ns != req.end_ns
                    || existing.predicate.entities != req.entities
                    || existing.reason != req.reason
                    || existing.expected_voters != expected_voters
                {
                    return Err(WorkflowError::conflict("delete_command_reused"));
                }
            }
            return self.poll_delete(&req.org_id, op_id);
        }

        match req.mode {
            DeleteMode::RetireOrg => {}
            DeleteMode::RetireProject => {
                if req.project_ids.is_empty() {
                    return Err(WorkflowError::Invalid("delete_retire_project_empty"));
                }
            }
            DeleteMode::HistoricalRange => {
                let (Some(s), Some(e)) = (req.start_ns, req.end_ns) else {
                    return Err(WorkflowError::Invalid("delete_range_missing_bounds"));
                };
                if e < s {
                    return Err(WorkflowError::Invalid("delete_range_inverted"));
                }
            }
            DeleteMode::Entity => {
                if req.entities.is_empty() || req.expected_voters.is_empty() {
                    return Err(WorkflowError::Invalid(
                        "delete_entity_requires_roots_and_voters",
                    ));
                }
            }
        }

        // Cap backup deadline at MAX_BACKUP_RETENTION_DAYS (`D12-7`).
        let max_backup_ns = i64::from(MAX_BACKUP_RETENTION_DAYS).saturating_mul(NS_PER_DAY);
        let eff_backup_within = backup_within_ns.min(max_backup_ns);

        // Advance monotonic per-org delete generation BEFORE returning receipt (`C11-4`).
        let next_gen = self.delete_generation(&req.org_id) + 1;
        self.delete_generations.insert(req.org_id.clone(), next_gen);

        self.next_op_seq += 1;
        let op_id = format!("del-{:016x}", self.next_op_seq);
        let predicate = DeletePredicate {
            operation_id: op_id.clone(),
            org_id: req.org_id.clone(),
            mode: req.mode,
            generation: next_gen,
            project_ids: req.project_ids,
            signals: req.signals,
            start_ns: req.start_ns,
            end_ns: req.end_ns,
            entities: req.entities,
        };

        let blocking_holds: Vec<String> = self
            .holds
            .values()
            .filter(|h| h.overlaps(&predicate))
            .map(|h| h.hold_id.clone())
            .collect();

        let (phase, physical) = if !blocking_holds.is_empty() {
            (DeletePhase::Held, PhysicalStatus::Held)
        } else {
            (DeletePhase::Fencing, PhysicalStatus::Pending)
        };

        let op = DeletionOperation {
            command_id: req.command_id.clone(),
            predicate,
            phase,
            physical,
            physical_deadline_ns: now_ns.saturating_add(physical_within_ns.max(1)),
            backup_deadline_ns: now_ns.saturating_add(eff_backup_within.max(1)),
            blocking_holds,
            expected_voters: req.expected_voters.into_iter().collect(),
            voter_proofs: BTreeMap::new(),
            authority_verified_seq: None,
            over_erased: Vec::new(),
            reason: req.reason,
        };
        self.by_command
            .insert((req.org_id.clone(), req.command_id), op_id.clone());
        self.operations.insert(op_id.clone(), op);
        self.poll_delete(&req.org_id, &op_id)
    }

    /// Resumes a held deletion once all overlapping holds have been released (`C11-4`).
    pub fn resume_held(
        &mut self,
        org_id: &str,
        operation_id: &str,
    ) -> WorkflowResult<DeleteReceipt> {
        let op = self
            .operations
            .get_mut(operation_id)
            .ok_or(WorkflowError::NotFound("delete_operation_not_found"))?;
        if op.predicate.org_id != org_id {
            return Err(WorkflowError::NotFound("delete_operation_not_found"));
        }
        if op.phase != DeletePhase::Held {
            return self.poll_delete(org_id, operation_id);
        }
        let still_held: Vec<String> = self
            .holds
            .values()
            .filter(|h| h.overlaps(&op.predicate))
            .map(|h| h.hold_id.clone())
            .collect();
        op.blocking_holds = still_held;
        if op.blocking_holds.is_empty() {
            op.phase = DeletePhase::Fencing;
            op.physical = PhysicalStatus::Pending;
        }
        self.poll_delete(org_id, operation_id)
    }

    /// Records a multi-voter erasure proof for `DeleteMode::Entity` (PR-12 `O110-20`) or barrier
    /// acknowledgement for other modes.
    pub fn record_voter_proof(
        &mut self,
        org_id: &str,
        operation_id: &str,
        proof: EntityVoterProof,
    ) -> WorkflowResult<DeleteReceipt> {
        let op = self
            .operations
            .get_mut(operation_id)
            .ok_or(WorkflowError::NotFound("delete_operation_not_found"))?;
        if op.predicate.org_id != org_id {
            return Err(WorkflowError::NotFound("delete_operation_not_found"));
        }
        if op.phase == DeletePhase::Complete {
            return self.poll_delete(org_id, operation_id);
        }
        if op.phase == DeletePhase::Held {
            return Err(WorkflowError::conflict("delete_operation_held"));
        }
        let blocking_holds: Vec<String> = self
            .holds
            .values()
            .filter(|h| h.overlaps(&op.predicate))
            .map(|h| h.hold_id.clone())
            .collect();
        if !blocking_holds.is_empty() {
            op.blocking_holds = blocking_holds;
            op.phase = DeletePhase::Held;
            op.physical = PhysicalStatus::Held;
            return Err(WorkflowError::conflict("delete_operation_held"));
        }
        if proof.generation != op.predicate.generation {
            return Err(WorkflowError::Stale("delete_voter_generation_mismatch"));
        }
        if !op.expected_voters.is_empty() && !op.expected_voters.contains(&proof.voter_id) {
            return Err(WorkflowError::Forbidden("delete_unexpected_voter"));
        }
        if op.predicate.mode == DeleteMode::Entity && proof.root_digests.is_empty() {
            return Err(WorkflowError::Invalid("delete_entity_proof_empty"));
        }
        op.voter_proofs.insert(proof.voter_id.clone(), proof);
        let all_acked = op.expected_voters.is_empty()
            || op
                .expected_voters
                .iter()
                .all(|v| op.voter_proofs.contains_key(v));
        if all_acked && op.phase == DeletePhase::Fencing {
            op.phase = DeletePhase::BarrierRecorded;
        }
        self.poll_delete(org_id, operation_id)
    }

    /// Records over-erasure findings (`O3-1`) on a deletion operation.
    pub fn record_over_erased(
        &mut self,
        org_id: &str,
        operation_id: &str,
        report: OverErasedReport,
    ) -> WorkflowResult<()> {
        let op = self
            .operations
            .get_mut(operation_id)
            .ok_or(WorkflowError::NotFound("delete_operation_not_found"))?;
        if op.predicate.org_id != org_id {
            return Err(WorkflowError::NotFound("delete_operation_not_found"));
        }
        op.over_erased.push(report);
        Ok(())
    }

    /// Marks the deletion's restore-authority HEAD verified (`C12-6`) and completes the deletion
    /// ONLY when barriers/voters are satisfied AND (if `require_authority` is true) an authority
    /// HEAD sequence has been verified.
    pub fn complete_deletion(
        &mut self,
        org_id: &str,
        operation_id: &str,
        verified_authority_seq: Option<u64>,
        require_authority: bool,
    ) -> WorkflowResult<DeleteReceipt> {
        let op = self
            .operations
            .get_mut(operation_id)
            .ok_or(WorkflowError::NotFound("delete_operation_not_found"))?;
        if op.predicate.org_id != org_id {
            return Err(WorkflowError::NotFound("delete_operation_not_found"));
        }
        if op.phase == DeletePhase::Complete {
            return self.poll_delete(org_id, operation_id);
        }
        if op.phase == DeletePhase::Held {
            return Err(WorkflowError::conflict("delete_operation_held"));
        }
        let blocking_holds: Vec<String> = self
            .holds
            .values()
            .filter(|h| h.overlaps(&op.predicate))
            .map(|h| h.hold_id.clone())
            .collect();
        if !blocking_holds.is_empty() {
            op.blocking_holds = blocking_holds;
            op.phase = DeletePhase::Held;
            op.physical = PhysicalStatus::Held;
            return Err(WorkflowError::conflict("delete_operation_held"));
        }
        let all_acked = op.expected_voters.is_empty()
            || op
                .expected_voters
                .iter()
                .all(|v| op.voter_proofs.contains_key(v));
        if !all_acked {
            return Err(WorkflowError::conflict("delete_voters_incomplete"));
        }
        if require_authority {
            let Some(seq) = verified_authority_seq else {
                return Err(WorkflowError::conflict(
                    "delete_requires_verified_authority_head",
                ));
            };
            if seq == 0 {
                return Err(WorkflowError::Invalid("delete_authority_seq_zero"));
            }
            op.authority_verified_seq = Some(seq);
        }
        op.phase = DeletePhase::Complete;
        op.physical = PhysicalStatus::Done;
        // Advance monotonic delete generation on completion (`C11-4`).
        let next_gen = self.delete_generation(org_id) + 1;
        self.delete_generations.insert(org_id.to_owned(), next_gen);
        self.poll_delete(org_id, operation_id)
    }

    /// Polls a deletion receipt (`C11-4`).
    pub fn poll_delete(&self, org_id: &str, operation_id: &str) -> WorkflowResult<DeleteReceipt> {
        let op = self
            .operations
            .get(operation_id)
            .ok_or(WorkflowError::NotFound("delete_operation_not_found"))?;
        if op.predicate.org_id != org_id {
            return Err(WorkflowError::NotFound("delete_operation_not_found"));
        }
        Ok(DeleteReceipt {
            operation_id: op.predicate.operation_id.clone(),
            mode: op.predicate.mode,
            phase: op.phase,
            physical: op.physical,
            generation: op.predicate.generation,
            physical_deadline_ns: op.physical_deadline_ns,
            backup_deadline_ns: op.backup_deadline_ns,
            blocking_holds: op.blocking_holds.clone(),
            voter_acks: op.voter_proofs.len(),
            required_voters: op.expected_voters.len(),
            over_erased: op.over_erased.clone(),
            safe_reason: op.reason.clone(),
        })
    }

    /// Returns all completed deletion predicates ordered by generation (for RestoreAuthority).
    pub fn completed_tombstones(&self) -> Vec<DeletePredicate> {
        let mut ops: Vec<&DeletionOperation> = self
            .operations
            .values()
            .filter(|op| op.phase == DeletePhase::Complete)
            .collect();
        ops.sort_by_key(|op| (op.predicate.generation, op.predicate.operation_id.as_str()));
        ops.into_iter().map(|op| op.predicate.clone()).collect()
    }

    /// Bounded settlement pass (`O46-2`): processes at most `MAX_SETTLE_BATCH` pending operations.
    pub fn list_pending_settlement(&self, limit: usize) -> Vec<String> {
        let cap = limit.min(MAX_SETTLE_BATCH);
        self.operations
            .values()
            .filter(|op| !matches!(op.phase, DeletePhase::Complete | DeletePhase::Held))
            .take(cap)
            .map(|op| op.predicate.operation_id.clone())
            .collect()
    }
}

// ---------------------------------------------------------------------------
// 90-Day Lifecycle Evidence Journal with Explicit Durable Gap & Backpressure (C05-7, D12-9)

/// One entry in the 90-day lifecycle evidence journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceEntry {
    pub group_id: String,
    pub index: u64,
    pub admitted_at_ns: i64,
    pub expires_at_ns: i64,
}

/// Explicit durable gap committed BEFORE unprocessed evidence expires (`C05-7`, `D12-9`, `O45-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableEvidenceGap {
    pub gap_id: String,
    pub group_id: String,
    pub after_index: u64,
    pub through_index: u64,
    pub reason: String,
    pub committed_at_ns: i64,
}

impl DurableEvidenceGap {
    pub fn digest(&self) -> [u8; 32] {
        let raw = serde_json::to_vec(self).unwrap_or_default();
        sha256_parts(&[b"soundpost.evidence.gap.v1\0", &raw])
    }
}

/// 90-day lifecycle evidence journal enforcing `C05-7` & `D12-9`:
/// - Unprocessed evidence is NEVER silently expired: an explicit durable `DurableEvidenceGap`
///   MUST commit before the expired entries are pruned.
/// - If the gap commit fails (`gap_commit_ok = false`), the journal HOLDS the expired entries
///   and activates admission backpressure (`backpressure_active = true`) so new evidence cannot
///   push unprocessed history out without an explicit gap.
#[derive(Clone, Debug, Default)]
pub struct LifecycleEvidenceJournal {
    entries: BTreeMap<(String, u64), EvidenceEntry>,
    processed_cursor: BTreeMap<String, u64>,
    committed_gaps: Vec<DurableEvidenceGap>,
    backpressure_active: bool,
    next_gap_seq: u64,
}

impl LifecycleEvidenceJournal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reports whether admission backpressure is currently active due to an uncommittable gap (`D12-9`).
    pub fn backpressure_active(&self) -> bool {
        self.backpressure_active
    }

    /// Appends evidence into the 90-day journal. Fails with `Unavailable("evidence_gap_backpressure")`
    /// when backpressure is active (`D12-9`).
    pub fn append(
        &mut self,
        group_id: &str,
        index: u64,
        admitted_at_ns: i64,
    ) -> WorkflowResult<()> {
        if self.backpressure_active {
            return Err(WorkflowError::Unavailable("evidence_gap_backpressure"));
        }
        if group_id.is_empty() || index == 0 || admitted_at_ns <= 0 {
            return Err(WorkflowError::Invalid("evidence_entry_invalid"));
        }
        let expires_at_ns = admitted_at_ns
            .saturating_add(i64::from(LIFECYCLE_JOURNAL_DAYS).saturating_mul(NS_PER_DAY));
        self.entries.insert(
            (group_id.to_owned(), index),
            EvidenceEntry {
                group_id: group_id.to_owned(),
                index,
                admitted_at_ns,
                expires_at_ns,
            },
        );
        Ok(())
    }

    /// Advances the processed cursor for `group_id` (checkpointed in the same transaction as
    /// applying lifecycle effects, `C05-7`).
    pub fn checkpoint_processed(&mut self, group_id: &str, through_index: u64) {
        let cur = self
            .processed_cursor
            .entry(group_id.to_owned())
            .or_insert(0);
        if through_index > *cur {
            *cur = through_index;
        }
    }

    /// Expires entries whose 90-day deadline has passed as of `now_ns` (`C05-7`, `D12-9`):
    /// - Already-processed expired entries are pruned directly.
    /// - Unprocessed expired entries require committing a durable `DurableEvidenceGap` first via
    ///   `commit_gap_fn`. If `commit_gap_fn` returns `Err`, the journal HOLDS the unprocessed
    ///   entries and activates admission backpressure (`D12-9`).
    pub fn expire_with_gap<F>(
        &mut self,
        now_ns: i64,
        reason: &str,
        mut commit_gap_fn: F,
    ) -> WorkflowResult<usize>
    where
        F: FnMut(&DurableEvidenceGap) -> WorkflowResult<()>,
    {
        validate_operator_reason(reason)?;

        // Separate expired processed vs expired unprocessed per group.
        let mut to_prune_processed = Vec::new();
        let mut unprocessed_by_group: BTreeMap<String, Vec<u64>> = BTreeMap::new();

        for ((grp, idx), entry) in &self.entries {
            if now_ns < entry.expires_at_ns {
                continue;
            }
            let proc_idx = self.processed_cursor.get(grp).copied().unwrap_or(0);
            if *idx <= proc_idx {
                to_prune_processed.push((grp.clone(), *idx));
            } else {
                unprocessed_by_group
                    .entry(grp.clone())
                    .or_default()
                    .push(*idx);
            }
        }

        let mut pruned = 0usize;
        for key in to_prune_processed {
            if self.entries.remove(&key).is_some() {
                pruned += 1;
            }
        }

        for (grp, mut indices) in unprocessed_by_group {
            indices.sort_unstable();
            let after_index = self.processed_cursor.get(&grp).copied().unwrap_or(0);
            let through_index = *indices.last().unwrap_or(&after_index);
            self.next_gap_seq += 1;
            let gap = DurableEvidenceGap {
                gap_id: format!("gap-{:016x}", self.next_gap_seq),
                group_id: grp.clone(),
                after_index,
                through_index,
                reason: reason.to_owned(),
                committed_at_ns: now_ns,
            };
            if let Err(err) = commit_gap_fn(&gap) {
                // D12-9: uncommittable gap holds the journal and activates admission backpressure!
                self.backpressure_active = true;
                return Err(err);
            }
            self.committed_gaps.push(gap);
            self.checkpoint_processed(&grp, through_index);
            for idx in indices {
                if self.entries.remove(&(grp.clone(), idx)).is_some() {
                    pruned += 1;
                }
            }
        }

        self.backpressure_active = false;
        Ok(pruned)
    }

    pub fn committed_gaps(&self) -> &[DurableEvidenceGap] {
        &self.committed_gaps
    }

    pub fn retained_len(&self) -> usize {
        self.entries.len()
    }
}
