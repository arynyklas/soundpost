// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Error grouping v1, issue evidence, partial-order release regression, versioned idempotent
//! actions, audited migrations, hard bounds, and per-record issue book (`C07-4`, `D9-4`,
//! `D11-2`, `O37-1`, `O84-2`, `O85-2`, `R06-1`, `R12-1`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sp_model::Id;

use crate::releases::{ReleaseGraph, ReleaseOrder, relation};
use crate::{WorkflowError, WorkflowResult};

/// Error grouping algorithm version 1.
pub const GROUPING_VERSION_V1: u16 = 1;
/// Maximum in-app normalized stack frames included in a v1 fingerprint.
pub const MAX_IN_APP_FRAMES: usize = 8;
/// Maximum total stack frames accepted on an occurrence.
pub const MAX_OCCURRENCE_FRAMES: usize = 128;
/// Hard bound on evidence gap records per issue group (`O37-1`).
pub const MAX_GAPS_PER_GROUP: usize = 128;
/// Hard bound on retained command records per issue group (`O37-1`).
pub const MAX_COMMANDS_PER_GROUP: usize = 1024;

/// A normalized stack frame supplied to v1 error grouping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupingFrame {
    pub in_app: bool,
    pub module: String,
    pub artifact: String,
    pub function: String,
}

/// Sanitized error occurrence input for grouping (`D9-4`: never groups on raw message text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupingOccurrence {
    pub exception_class: String,
    pub mechanism: String,
    pub template: Option<String>,
    pub error_code: Option<String>,
    pub frames: Vec<GroupingFrame>,
    /// Raw exception message (explicitly ignored by `fingerprint_v1`, retained only to prove
    /// message changes never alter the fingerprint).
    #[serde(default)]
    pub raw_message_ignored: Option<String>,
}

/// Computes the deterministic v1 SHA-256 error-grouping fingerprint (`D9-4`):
/// `SHA-256("soundpost.error-grouping" || org || project || grouping_version || exception_class
///  || <=8 normalized in-app frames (module, artifact, function) [or mechanism + optional template]
///  || optional approved error_code)`.
///
/// Raw exception messages are NEVER hashed.
pub fn fingerprint_v1(
    grouping_version: u16,
    org_id: Id,
    project_id: Id,
    occ: &GroupingOccurrence,
) -> WorkflowResult<[u8; 32]> {
    if grouping_version == 0
        || !safe_identity(&occ.exception_class, 256)
        || occ.frames.len() > MAX_OCCURRENCE_FRAMES
    {
        return Err(WorkflowError::Invalid("grouping_invalid_occurrence"));
    }
    if let Some(code) = &occ.error_code
        && !safe_identity(code, 256)
    {
        return Err(WorkflowError::Invalid("grouping_invalid_error_code"));
    }

    let mut in_app_frames = Vec::with_capacity(MAX_IN_APP_FRAMES);
    for frame in &occ.frames {
        if !frame.in_app {
            continue;
        }
        if in_app_frames.len() == MAX_IN_APP_FRAMES {
            break;
        }
        if !safe_identity(&frame.module, 256)
            || !safe_identity(&frame.function, 256)
            || !safe_artifact(&frame.artifact)
        {
            return Err(WorkflowError::Invalid("grouping_invalid_frame"));
        }
        in_app_frames.push(frame);
    }

    let mut hasher = Sha256::new();
    write_part(&mut hasher, "soundpost.error-grouping");
    hasher.update(org_id.as_bytes());
    hasher.update(project_id.as_bytes());
    hasher.update(grouping_version.to_be_bytes());
    write_part(&mut hasher, &occ.exception_class);
    hasher.update([in_app_frames.len() as u8]);

    if !in_app_frames.is_empty() {
        for f in in_app_frames {
            write_part(&mut hasher, &f.module);
            write_part(&mut hasher, &f.artifact);
            write_part(&mut hasher, &f.function);
        }
    } else {
        if !safe_identity(&occ.mechanism, 256) {
            return Err(WorkflowError::Invalid("grouping_invalid_mechanism"));
        }
        write_part(&mut hasher, &occ.mechanism);
        match &occ.template {
            None => hasher.update([0u8]),
            Some(tpl) => {
                if !safe_identity(tpl, 256) {
                    return Err(WorkflowError::Invalid("grouping_invalid_template"));
                }
                hasher.update([1u8]);
                write_part(&mut hasher, tpl);
            }
        }
    }

    match &occ.error_code {
        None => hasher.update([0u8]),
        Some(code) => {
            hasher.update([1u8]);
            write_part(&mut hasher, code);
        }
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn write_part(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u32).to_be_bytes());
    hasher.update(value.as_bytes());
}

fn safe_identity(value: &str, max_len: usize) -> bool {
    if value.is_empty() || value.len() > max_len {
        return false;
    }
    value.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '.' | ':' | '/' | '<' | '>' | '-' | '+' | ' ' | '$')
    })
}

fn safe_artifact(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 512
        || value.starts_with('/')
        || value == "."
        || value == ".."
        || value.starts_with("../")
        || value.contains("/../")
        || value.ends_with("/..")
        || value.contains("//")
        || value.contains('\\')
        || value.contains(':')
        || value.contains('?')
        || value.contains('#')
        || value.contains('\0')
    {
        return false;
    }
    !value.chars().any(char::is_control)
}

/// Workflow state of an error issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueWorkflow {
    Open,
    Resolved,
    Ignored,
}

/// Source-declared release ancestry status for an occurrence (`D11-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AncestryStatus {
    Known,
    Unknown,
}

/// Deduplicated evidence attached to an issue (`C07-4`, `D11-2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueEvidence {
    pub occurrence_id: String,
    pub event_time_ns: i64,
    pub release_id: Option<String>,
    pub ancestry: AncestryStatus,
    pub error_code: Option<String>,
}

/// Explicit evidence gap record attached to an issue group (bounded to `MAX_GAPS_PER_GROUP`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueGap {
    pub gap_id: String,
    pub from_ns: i64,
    pub through_ns: i64,
    pub reason: String,
}

/// Audited grouping migration record (`D9-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupingMigration {
    pub migration_id: String,
    pub actor: String,
    pub reason: String,
    pub from_version: u16,
    pub to_version: u16,
    pub old_fingerprint: [u8; 32],
    pub new_fingerprint: [u8; 32],
    pub migrated_at_ns: i64,
}

/// Pure explainable regression decision (`D11-2`, `C07-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionDecision {
    pub eligible: bool,
    pub reason: String,
    pub frontier: Vec<String>,
    pub ancestry_known: bool,
}

/// Action kinds applied to an issue with `command_id` and `expected_version`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IssueActionKind {
    AssignOwner {
        owner: Option<String>,
    },
    Resolve {
        resolution_frontier: Vec<String>,
        fixed_descendants: Vec<String>,
        reason: String,
    },
    Ignore {
        reason: String,
    },
    Reopen {
        reason: String,
    },
    RecordGap {
        gap: IssueGap,
    },
    MigrateGrouping {
        to_version: u16,
        new_fingerprint: [u8; 32],
        reason: String,
    },
}

/// Versioned, idempotent command against an issue (`C07-4`, `O37-1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssueAction {
    pub command_id: String,
    pub expected_version: u64,
    pub actor: String,
    pub kind: IssueActionKind,
}

/// Stored command record for idempotency and audit replay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedIssueCommand {
    pub version: u64,
    pub at_ns: i64,
    pub action: IssueAction,
}

/// Authoritative state of one error issue group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub id: String,
    pub org_id: String,
    pub project_id: String,
    pub grouping_version: u16,
    pub fingerprint: [u8; 32],
    pub exception_class: String,
    pub workflow: IssueWorkflow,
    pub version: u64,
    pub owner: Option<String>,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
    pub observed_releases: Vec<String>,
    pub resolution_time_ns: Option<i64>,
    pub resolution_frontier: Vec<String>,
    pub fixed_descendants: Vec<String>,
    pub seen_occurrences: Vec<String>,
    pub gaps: Vec<IssueGap>,
    pub commands: Vec<AppliedIssueCommand>,
    pub migrations: Vec<GroupingMigration>,
    pub last_regression: Option<RegressionDecision>,
}

impl Issue {
    /// Creates a new open issue from an initial fingerprint and first occurrence.
    pub fn new(
        id: Id,
        org_id: Id,
        project_id: Id,
        grouping_version: u16,
        fingerprint: [u8; 32],
        exception_class: &str,
        first_seen_ns: i64,
    ) -> WorkflowResult<Self> {
        if grouping_version == 0 || exception_class.is_empty() || first_seen_ns <= 0 {
            return Err(WorkflowError::Invalid("issue_invalid_init"));
        }
        Ok(Self {
            id: id.to_string(),
            org_id: org_id.to_string(),
            project_id: project_id.to_string(),
            grouping_version,
            fingerprint,
            exception_class: exception_class.to_owned(),
            workflow: IssueWorkflow::Open,
            version: 1,
            owner: None,
            first_seen_ns,
            last_seen_ns: first_seen_ns,
            observed_releases: Vec::new(),
            resolution_time_ns: None,
            resolution_frontier: Vec::new(),
            fixed_descendants: Vec::new(),
            seen_occurrences: Vec::new(),
            gaps: Vec::new(),
            commands: Vec::new(),
            migrations: Vec::new(),
            last_regression: None,
        })
    }
}

/// Pure partial-order regression evaluator (`C07-4`, `D11-2`, `R12-1`).
///
/// Unknown release ancestry is NEVER sorted lexically or guessed from version text; it is surfaced
/// visibly (`ancestry_known = false`) and evaluated strictly against the explicit resolution time.
pub fn regresses(
    issue: &Issue,
    evidence: &IssueEvidence,
    graph: &ReleaseGraph,
) -> RegressionDecision {
    let known_in_graph = evidence_ancestry(issue, evidence, graph);
    match issue.workflow {
        IssueWorkflow::Resolved => {}
        IssueWorkflow::Ignored => {
            return RegressionDecision {
                eligible: false,
                reason: "ignored: workflow is explicit, no regression evaluation".to_owned(),
                frontier: Vec::new(),
                ancestry_known: known_in_graph,
            };
        }
        IssueWorkflow::Open => {
            return RegressionDecision {
                eligible: false,
                reason: "not resolved: no regression evaluation".to_owned(),
                frontier: Vec::new(),
                ancestry_known: known_in_graph,
            };
        }
    }

    let fixed = !issue.fixed_descendants.is_empty();
    let frontier = if fixed {
        issue.fixed_descendants.clone()
    } else {
        issue.resolution_frontier.clone()
    };

    let Some(res_time) = issue.resolution_time_ns else {
        return RegressionDecision {
            eligible: false,
            reason: "resolved issue has no resolution boundary".to_owned(),
            frontier,
            ancestry_known: false,
        };
    };

    let mut matched = false;
    let mut ancestry_known = false;
    if known_in_graph && !frontier.is_empty() {
        let ev_rel = evidence.release_id.as_deref().unwrap_or_default();
        let mut all_known = true;
        for f in &frontier {
            match relation(graph, ev_rel, f) {
                ReleaseOrder::Same | ReleaseOrder::Descendant => {
                    matched = true;
                }
                ReleaseOrder::Unknown => {
                    all_known = false;
                }
                ReleaseOrder::Ancestor | ReleaseOrder::Concurrent => {}
            }
        }
        ancestry_known = matched || all_known;
    }

    if evidence.event_time_ns <= res_time {
        RegressionDecision {
            eligible: false,
            reason:
                "evidence at or before the resolution boundary: late history, never a regression"
                    .to_owned(),
            frontier,
            ancestry_known,
        }
    } else if !ancestry_known {
        RegressionDecision {
            eligible: true,
            reason: "ancestry unknown: event after the explicit resolution boundary".to_owned(),
            frontier,
            ancestry_known: false,
        }
    } else if matched && fixed {
        RegressionDecision {
            eligible: true,
            reason: "release is the fix frontier or a descendant of it".to_owned(),
            frontier,
            ancestry_known: true,
        }
    } else if matched {
        RegressionDecision {
            eligible: true,
            reason: "release is in or descends from the observed resolution frontier".to_owned(),
            frontier,
            ancestry_known: true,
        }
    } else if fixed {
        RegressionDecision {
            eligible: false,
            reason: "release is not the fix frontier or a descendant of it".to_owned(),
            frontier,
            ancestry_known: true,
        }
    } else {
        RegressionDecision {
            eligible: false,
            reason: "release is not in or a descendant of the observed resolution frontier"
                .to_owned(),
            frontier,
            ancestry_known: true,
        }
    }
}

fn evidence_ancestry(issue: &Issue, evidence: &IssueEvidence, graph: &ReleaseGraph) -> bool {
    if evidence.ancestry != AncestryStatus::Known {
        return false;
    }
    let Some(rel_id) = evidence.release_id.as_deref() else {
        return false;
    };
    let Some(rec) = graph.get(rel_id) else {
        return false;
    };
    rec.id == rel_id
        && (issue.org_id.is_empty()
            || (rec.org_id == issue.org_id && rec.project_id == issue.project_id))
}

/// Folds a deduplicated occurrence into an issue, reopening it on a qualifying regression.
///
/// Duplicate occurrence IDs are idempotent no-ops (`R12-1`: late or duplicate events cannot
/// manufacture regressions).
pub fn ingest_issue_evidence(
    current: &Issue,
    evidence: &IssueEvidence,
    graph: &ReleaseGraph,
) -> WorkflowResult<(Issue, RegressionDecision)> {
    if evidence.occurrence_id.is_empty() || evidence.event_time_ns <= 0 {
        return Err(WorkflowError::Invalid("issue_evidence_invalid"));
    }
    if current
        .seen_occurrences
        .iter()
        .any(|id| id == &evidence.occurrence_id)
    {
        return Ok((
            current.clone(),
            RegressionDecision {
                eligible: false,
                reason: "duplicate occurrence: idempotent no-op".to_owned(),
                frontier: current.resolution_frontier.clone(),
                ancestry_known: evidence_ancestry(current, evidence, graph),
            },
        ));
    }

    let decision = regresses(current, evidence, graph);
    let mut next = current.clone();
    next.seen_occurrences.push(evidence.occurrence_id.clone());
    next.first_seen_ns = next.first_seen_ns.min(evidence.event_time_ns);
    next.last_seen_ns = next.last_seen_ns.max(evidence.event_time_ns);
    if let Some(rel) = &evidence.release_id
        && !next.observed_releases.contains(rel)
    {
        next.observed_releases.push(rel.clone());
    }
    if decision.eligible && next.workflow == IssueWorkflow::Resolved {
        next.workflow = IssueWorkflow::Open;
        next.version += 1;
        next.last_regression = Some(decision.clone());
    }
    Ok((next, decision))
}

/// Applies an idempotent, versioned action to an issue (`C07-4`, `D9-4`, `O37-1`).
pub fn apply_issue_action(
    current: &Issue,
    action: IssueAction,
    at_ns: i64,
) -> WorkflowResult<Issue> {
    if action.command_id.is_empty() || action.actor.is_empty() || at_ns <= 0 {
        return Err(WorkflowError::Invalid("issue_action_invalid"));
    }

    // Idempotent replay of an already-applied command ID.
    if let Some(prev) = current
        .commands
        .iter()
        .find(|c| c.action.command_id == action.command_id)
    {
        if prev.action.actor != action.actor {
            return Err(WorkflowError::NotFound("issue_command_foreign_actor"));
        }
        if prev.action != action {
            return Err(WorkflowError::conflict("issue_command_reused"));
        }
        return Ok(current.clone());
    }

    if action.expected_version != current.version {
        return Err(WorkflowError::version_conflict(current.version));
    }
    if current.commands.len() >= MAX_COMMANDS_PER_GROUP {
        return Err(WorkflowError::Quota("issue_command_bound_exceeded"));
    }

    let mut next = current.clone();
    match &action.kind {
        IssueActionKind::AssignOwner { owner } => {
            if let Some(o) = owner
                && o.is_empty()
            {
                return Err(WorkflowError::Invalid("issue_owner_empty"));
            }
            next.owner = owner.clone();
        }
        IssueActionKind::Resolve {
            resolution_frontier,
            fixed_descendants,
            reason,
        } => {
            if reason.is_empty() || reason.len() > 256 {
                return Err(WorkflowError::Invalid("issue_resolve_reason_invalid"));
            }
            next.workflow = IssueWorkflow::Resolved;
            next.resolution_time_ns = Some(at_ns);
            next.resolution_frontier = if resolution_frontier.is_empty() {
                next.observed_releases.clone()
            } else {
                resolution_frontier.clone()
            };
            next.fixed_descendants = fixed_descendants.clone();
        }
        IssueActionKind::Ignore { reason } => {
            if reason.is_empty() || reason.len() > 256 {
                return Err(WorkflowError::Invalid("issue_ignore_reason_invalid"));
            }
            next.workflow = IssueWorkflow::Ignored;
        }
        IssueActionKind::Reopen { reason } => {
            if reason.is_empty() || reason.len() > 256 {
                return Err(WorkflowError::Invalid("issue_reopen_reason_invalid"));
            }
            next.workflow = IssueWorkflow::Open;
        }
        IssueActionKind::RecordGap { gap } => {
            if gap.gap_id.is_empty() || gap.reason.is_empty() || gap.through_ns < gap.from_ns {
                return Err(WorkflowError::Invalid("issue_gap_invalid"));
            }
            if next.gaps.len() >= MAX_GAPS_PER_GROUP {
                return Err(WorkflowError::Quota("issue_gap_bound_exceeded"));
            }
            next.gaps.push(gap.clone());
        }
        IssueActionKind::MigrateGrouping {
            to_version,
            new_fingerprint,
            reason,
        } => {
            if *to_version <= next.grouping_version || reason.is_empty() || reason.len() > 256 {
                return Err(WorkflowError::Invalid("issue_migration_invalid"));
            }
            let migration = GroupingMigration {
                migration_id: action.command_id.clone(),
                actor: action.actor.clone(),
                reason: reason.clone(),
                from_version: next.grouping_version,
                to_version: *to_version,
                old_fingerprint: next.fingerprint,
                new_fingerprint: *new_fingerprint,
                migrated_at_ns: at_ns,
            };
            next.grouping_version = *to_version;
            next.fingerprint = *new_fingerprint;
            next.migrations.push(migration);
        }
    }

    next.version += 1;
    next.commands.push(AppliedIssueCommand {
        version: next.version,
        at_ns,
        action,
    });
    Ok(next)
}

/// Per-record issue book (`O84-2`, `O85-2`): stores each issue independently keyed by
/// `(org_id, project_id, issue_id)` so single-record updates serialize only the touched record
/// rather than rewriting the whole project state.
#[derive(Clone, Debug, Default)]
pub struct IssueBook {
    records: BTreeMap<(String, String, String), Vec<u8>>,
    by_fingerprint: BTreeMap<(String, String, [u8; 32]), String>,
}

impl IssueBook {
    /// Creates an empty per-record issue book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Commits a single issue record in O(size of that record), independent of total book size.
    pub fn put(&mut self, issue: &Issue) -> WorkflowResult<usize> {
        let encoded =
            serde_json::to_vec(issue).map_err(|_| WorkflowError::Corrupt("issue_encode_failed"))?;
        let bytes = encoded.len();
        let key = (
            issue.org_id.clone(),
            issue.project_id.clone(),
            issue.id.clone(),
        );
        if let Some(prev_raw) = self.records.get(&key)
            && let Ok(prev) = serde_json::from_slice::<Issue>(prev_raw)
            && prev.fingerprint != issue.fingerprint
        {
            self.by_fingerprint
                .remove(&(prev.org_id, prev.project_id, prev.fingerprint));
        }
        self.by_fingerprint.insert(
            (
                issue.org_id.clone(),
                issue.project_id.clone(),
                issue.fingerprint,
            ),
            issue.id.clone(),
        );
        self.records.insert(key, encoded);
        Ok(bytes)
    }

    /// Reads and decodes a single issue record by scoped key.
    pub fn get(
        &self,
        org_id: &str,
        project_id: &str,
        issue_id: &str,
    ) -> WorkflowResult<Option<Issue>> {
        let key = (
            org_id.to_owned(),
            project_id.to_owned(),
            issue_id.to_owned(),
        );
        let Some(raw) = self.records.get(&key) else {
            return Ok(None);
        };
        let issue = serde_json::from_slice(raw)
            .map_err(|_| WorkflowError::Corrupt("issue_decode_failed"))?;
        Ok(Some(issue))
    }

    /// Looks up an issue by its `(org, project, fingerprint)`.
    pub fn find_by_fingerprint(
        &self,
        org_id: &str,
        project_id: &str,
        fingerprint: [u8; 32],
    ) -> WorkflowResult<Option<Issue>> {
        let Some(id) =
            self.by_fingerprint
                .get(&(org_id.to_owned(), project_id.to_owned(), fingerprint))
        else {
            return Ok(None);
        };
        self.get(org_id, project_id, id)
    }

    /// Lists all issues in one `(org, project)` scope.
    pub fn list_project(&self, org_id: &str, project_id: &str) -> WorkflowResult<Vec<Issue>> {
        let mut out = Vec::new();
        for ((o, p, _), raw) in &self.records {
            if o == org_id && p == project_id {
                let issue: Issue = serde_json::from_slice(raw)
                    .map_err(|_| WorkflowError::Corrupt("issue_decode_failed"))?;
                out.push(issue);
            }
        }
        Ok(out)
    }

    /// Deletes a single issue record (used by retention/deletion).
    pub fn remove(&mut self, org_id: &str, project_id: &str, issue_id: &str) -> bool {
        if let Ok(Some(issue)) = self.get(org_id, project_id, issue_id) {
            self.by_fingerprint.remove(&(
                org_id.to_owned(),
                project_id.to_owned(),
                issue.fingerprint,
            ));
        }
        self.records
            .remove(&(
                org_id.to_owned(),
                project_id.to_owned(),
                issue_id.to_owned(),
            ))
            .is_some()
    }

    /// Number of stored issue records across all scopes.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the book holds no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}
