//! Phase 5 per-record workflow, issue, incident, job, outbox, release/deploy, integration,
//! artifact, replay-index, lifecycle-evidence, and entity-deletion ledger tables
//! (`plan5` Tasks 5.1–5.6; obligations `O84-2`, `O85-2`, `O37-1`, `P-ingest-2`, `C05-7`, `C08-2`,
//! `C07-2`, `P-artifacts-4`, `P-replay-4`, `D12-9`, `O110-20`).
//!
//! Strictly per-record storage (NEVER whole-state blobs): every mutation encodes and persists only
//! the touched record key(s). Pure sans-IO core scanned by `cargo xtask lint-seams`.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use sp_model::{Cause, Id, ROUTE_SLOTS};
use sp_storage::entry::EntityKind;

use crate::command::{
    CommandError, push_bytes, push_str, read_bool, read_bytes, read_fixed_32, read_i64, read_id,
    read_str, read_u8, read_u16, read_u32, read_u64,
};
use crate::erase::{MAX_COVERAGE_DISKS, VoterDiskId};
use crate::table::LedgerTable;

// ------------------------------------------------------------------------------------------------
// Hard Bounds & Domain Constants (`O37-1`, `P-replay-4`, `D12-9`, `C07-2`, `C08-4`)
// ------------------------------------------------------------------------------------------------

/// Maximum gap records per issue group (`O37-1`).
pub const MAX_ISSUE_GAPS_PER_GROUP: usize = 128;

/// Maximum command records per issue group (`O37-1`).
pub const MAX_ISSUE_CMDS_PER_GROUP: usize = 1_024;

/// Maximum incident stubs per project (`O37-1`).
pub const MAX_INCIDENT_STUBS_PER_PROJECT: usize = 4_096;

/// Maximum counted late commands per incident (`O37-1`).
pub const MAX_INCIDENT_LATE_CMDS: usize = 64;

/// Maximum append-only checkpoints per replay root (`P-replay-4`).
pub const MAX_REPLAY_CHECKPOINTS: usize = 1_024;

/// Maximum delivery attempts for an outbox intent (`C08-4`).
pub const MAX_OUTBOX_ATTEMPTS: u16 = 12;

/// Maximum fragment size for private artifacts (`C07-2`, `P-artifacts-4`).
pub const MAX_ARTIFACT_FRAGMENT_BYTES: u64 = 256 * 1024;

/// Lifecycle safe evidence journal retention window: 90 days in nanoseconds (`D12-9`).
pub const LIFECYCLE_EVIDENCE_RETENTION_NS: i64 = 90 * 86_400 * 1_000_000_000;

pub const MAX_WORKFLOW_TITLE_BYTES: usize = 256;
pub const MAX_WORKFLOW_REASON_BYTES: usize = 256;
pub const MAX_WORKFLOW_NAME_BYTES: usize = 128;
pub const MAX_WORKFLOW_SHORT_BYTES: usize = 64;
pub const MAX_WORKFLOW_URL_BYTES: usize = 512;
pub const MAX_INTENT_PAYLOAD_BYTES: usize = 512;
pub const MAX_PARENT_RELEASES: usize = 8;

// 1-byte canonical key prefixes inside `WorkflowLedger` (19 distinct per-record namespaces).
const KEY_ISSUE_GROUP: u8 = b'G';
const KEY_ISSUE_GAP: u8 = b'P';
const KEY_ISSUE_CMD: u8 = b'C';
const KEY_INCIDENT: u8 = b'I';
const KEY_INCIDENT_LATE_CMD: u8 = b'L';
const KEY_JOB_DEF: u8 = b'J';
const KEY_JOB_RUN: u8 = b'R';
const KEY_JOB_ATTEMPT: u8 = b'A';
const KEY_OUTBOX_INTENT: u8 = b'O';
const KEY_RELEASE: u8 = b'E';
const KEY_DEPLOY: u8 = b'Y';
const KEY_GITLAB_LINK: u8 = b'X';
const KEY_EVENT_WEBHOOK: u8 = b'W';
const KEY_NOTIFICATION_DEST: u8 = b'N';
const KEY_ARTIFACT_REF: u8 = b'F';
const KEY_REPLAY_INDEX_HDR: u8 = b'K';
const KEY_REPLAY_CHECKPOINT: u8 = b'H';
const KEY_LIFECYCLE_EVIDENCE: u8 = b'V';
const KEY_LIFECYCLE_BACKPRESSURE: u8 = b'B';
const KEY_ENTITY_DELETION: u8 = b'D';

fn read_i32(src: &[u8], pos: &mut usize) -> Result<i32, CommandError> {
    if *pos + 4 > src.len() {
        return Err(CommandError::Truncated);
    }
    let v = i32::from_le_bytes(src[*pos..*pos + 4].try_into().expect("4 bytes"));
    *pos += 4;
    Ok(v)
}

fn encode_entity_kind(kind: EntityKind) -> u8 {
    match kind {
        EntityKind::Replay => 1,
        EntityKind::Profile => 2,
        EntityKind::Artifact => 3,
    }
}

fn decode_entity_kind(code: u8) -> Result<EntityKind, CommandError> {
    match code {
        1 => Ok(EntityKind::Replay),
        2 => Ok(EntityKind::Profile),
        3 => Ok(EntityKind::Artifact),
        _ => Err(CommandError::InvalidField("entity_kind")),
    }
}

// ------------------------------------------------------------------------------------------------
// 1–3. Issue Groups, Issue Gaps (<= 128), Issue Cmds (<= 1024) (`O84-2`, `O37-1`)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum IssueStatus {
    Open = 1,
    Resolved = 2,
    Ignored = 3,
    Archived = 4,
}

impl IssueStatus {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<IssueStatus> {
        match code {
            1 => Some(IssueStatus::Open),
            2 => Some(IssueStatus::Resolved),
            3 => Some(IssueStatus::Ignored),
            4 => Some(IssueStatus::Archived),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum IssueActionKind {
    Resolve = 1,
    Reopen = 2,
    Ignore = 3,
    Assign = 4,
    Unassign = 5,
    MigrateGrouping = 6,
}

impl IssueActionKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<IssueActionKind> {
        match code {
            1 => Some(IssueActionKind::Resolve),
            2 => Some(IssueActionKind::Reopen),
            3 => Some(IssueActionKind::Ignore),
            4 => Some(IssueActionKind::Assign),
            5 => Some(IssueActionKind::Unassign),
            6 => Some(IssueActionKind::MigrateGrouping),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueGroupRecord {
    pub org: Id,
    pub project: Id,
    pub group_id: Id,
    pub fingerprint: [u8; 32],
    pub grouping_version: u32,
    pub status: IssueStatus,
    pub owner: Option<Id>,
    pub title: String,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
    pub occurrence_count: u64,
    pub gap_count: u32,
    pub cmd_count: u32,
    pub resolved_in_release: Option<Id>,
    pub version: u64,
}

impl IssueGroupRecord {
    pub fn key_bytes(org: Id, project: Id, group_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_ISSUE_GROUP);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(group_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160 + self.title.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.group_id.as_bytes());
        out.extend_from_slice(&self.fingerprint);
        out.extend_from_slice(&self.grouping_version.to_le_bytes());
        out.push(self.status.code());
        match self.owner {
            None => out.push(0),
            Some(o) => {
                out.push(1);
                out.extend_from_slice(o.as_bytes());
            }
        }
        push_str(&mut out, &self.title);
        out.extend_from_slice(&self.first_seen_ns.to_le_bytes());
        out.extend_from_slice(&self.last_seen_ns.to_le_bytes());
        out.extend_from_slice(&self.occurrence_count.to_le_bytes());
        out.extend_from_slice(&self.gap_count.to_le_bytes());
        out.extend_from_slice(&self.cmd_count.to_le_bytes());
        match self.resolved_in_release {
            None => out.push(0),
            Some(r) => {
                out.push(1);
                out.extend_from_slice(r.as_bytes());
            }
        }
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<IssueGroupRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let group_id = read_id(src, &mut pos)?;
        let fingerprint = read_fixed_32(src, &mut pos)?;
        let grouping_version = read_u32(src, &mut pos)?;
        let status = IssueStatus::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("issue_status"))?;
        let owner = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let title = read_str(src, &mut pos, MAX_WORKFLOW_TITLE_BYTES, "issue_title")?;
        let first_seen_ns = read_i64(src, &mut pos)?;
        let last_seen_ns = read_i64(src, &mut pos)?;
        let occurrence_count = read_u64(src, &mut pos)?;
        let gap_count = read_u32(src, &mut pos)?;
        let cmd_count = read_u32(src, &mut pos)?;
        let resolved_in_release = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(IssueGroupRecord {
            org,
            project,
            group_id,
            fingerprint,
            grouping_version,
            status,
            owner,
            title,
            first_seen_ns,
            last_seen_ns,
            occurrence_count,
            gap_count,
            cmd_count,
            resolved_in_release,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueGapRecord {
    pub org: Id,
    pub project: Id,
    pub group_id: Id,
    pub gap_seq: u64,
    pub start_ns: i64,
    pub end_ns: i64,
    pub reason: String,
    pub version: u64,
}

impl IssueGapRecord {
    pub fn key_bytes(org: Id, project: Id, group_id: Id, gap_seq: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(57);
        k.push(KEY_ISSUE_GAP);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(group_id.as_bytes());
        k.extend_from_slice(&gap_seq.to_be_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 + self.reason.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.group_id.as_bytes());
        out.extend_from_slice(&self.gap_seq.to_le_bytes());
        out.extend_from_slice(&self.start_ns.to_le_bytes());
        out.extend_from_slice(&self.end_ns.to_le_bytes());
        push_str(&mut out, &self.reason);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<IssueGapRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let group_id = read_id(src, &mut pos)?;
        let gap_seq = read_u64(src, &mut pos)?;
        let start_ns = read_i64(src, &mut pos)?;
        let end_ns = read_i64(src, &mut pos)?;
        let reason = read_str(src, &mut pos, MAX_WORKFLOW_REASON_BYTES, "issue_gap_reason")?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(IssueGapRecord {
            org,
            project,
            group_id,
            gap_seq,
            start_ns,
            end_ns,
            reason,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueCmdRecord {
    pub org: Id,
    pub project: Id,
    pub group_id: Id,
    pub cmd_id: Id,
    pub actor: Id,
    pub action: IssueActionKind,
    pub applied_at_ns: i64,
    pub payload_digest: [u8; 32],
    pub result_version: u64,
}

impl IssueCmdRecord {
    pub fn key_bytes(org: Id, project: Id, group_id: Id, cmd_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(65);
        k.push(KEY_ISSUE_CMD);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(group_id.as_bytes());
        k.extend_from_slice(cmd_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(129);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.group_id.as_bytes());
        out.extend_from_slice(self.cmd_id.as_bytes());
        out.extend_from_slice(self.actor.as_bytes());
        out.push(self.action.code());
        out.extend_from_slice(&self.applied_at_ns.to_le_bytes());
        out.extend_from_slice(&self.payload_digest);
        out.extend_from_slice(&self.result_version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<IssueCmdRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let group_id = read_id(src, &mut pos)?;
        let cmd_id = read_id(src, &mut pos)?;
        let actor = read_id(src, &mut pos)?;
        let action = IssueActionKind::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("issue_action_kind"))?;
        let applied_at_ns = read_i64(src, &mut pos)?;
        let payload_digest = read_fixed_32(src, &mut pos)?;
        let result_version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(IssueCmdRecord {
            org,
            project,
            group_id,
            cmd_id,
            actor,
            action,
            applied_at_ns,
            payload_digest,
            result_version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 4–5. Incidents (<= 4096 stubs/project, retired never reopened) & Late Cmds (<= 64) (`O37-1`)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum IncidentStatus {
    Open = 1,
    Acknowledged = 2,
    Resolved = 3,
    /// Terminal state: once retired, an incident can NEVER be reopened (`O37-1`).
    Retired = 4,
}

impl IncidentStatus {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<IncidentStatus> {
        match code {
            1 => Some(IncidentStatus::Open),
            2 => Some(IncidentStatus::Acknowledged),
            3 => Some(IncidentStatus::Resolved),
            4 => Some(IncidentStatus::Retired),
            _ => None,
        }
    }

    pub const fn is_retired(self) -> bool {
        matches!(self, IncidentStatus::Retired)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentRecord {
    pub org: Id,
    pub project: Id,
    pub incident_id: Id,
    pub status: IncidentStatus,
    pub condition_fresh: bool,
    pub severity: u8,
    pub impact_revision: u64,
    pub ack_revision: u64,
    pub snooze_until_ns: i64,
    pub maintenance_until_ns: i64,
    pub late_cmd_count: u32,
    pub title: String,
    pub source_rule_id: Option<Id>,
    pub updated_at_ns: i64,
    pub version: u64,
}

impl IncidentRecord {
    pub fn key_bytes(org: Id, project: Id, incident_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_INCIDENT);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(incident_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(144 + self.title.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.incident_id.as_bytes());
        out.push(self.status.code());
        out.push(u8::from(self.condition_fresh));
        out.push(self.severity);
        out.extend_from_slice(&self.impact_revision.to_le_bytes());
        out.extend_from_slice(&self.ack_revision.to_le_bytes());
        out.extend_from_slice(&self.snooze_until_ns.to_le_bytes());
        out.extend_from_slice(&self.maintenance_until_ns.to_le_bytes());
        out.extend_from_slice(&self.late_cmd_count.to_le_bytes());
        push_str(&mut out, &self.title);
        match self.source_rule_id {
            None => out.push(0),
            Some(r) => {
                out.push(1);
                out.extend_from_slice(r.as_bytes());
            }
        }
        out.extend_from_slice(&self.updated_at_ns.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<IncidentRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let incident_id = read_id(src, &mut pos)?;
        let status = IncidentStatus::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("incident_status"))?;
        let condition_fresh = read_bool(src, &mut pos)?;
        let severity = read_u8(src, &mut pos)?;
        let impact_revision = read_u64(src, &mut pos)?;
        let ack_revision = read_u64(src, &mut pos)?;
        let snooze_until_ns = read_i64(src, &mut pos)?;
        let maintenance_until_ns = read_i64(src, &mut pos)?;
        let late_cmd_count = read_u32(src, &mut pos)?;
        let title = read_str(src, &mut pos, MAX_WORKFLOW_TITLE_BYTES, "incident_title")?;
        let source_rule_id = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let updated_at_ns = read_i64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(IncidentRecord {
            org,
            project,
            incident_id,
            status,
            condition_fresh,
            severity,
            impact_revision,
            ack_revision,
            snooze_until_ns,
            maintenance_until_ns,
            late_cmd_count,
            title,
            source_rule_id,
            updated_at_ns,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentLateCmdRecord {
    pub org: Id,
    pub project: Id,
    pub incident_id: Id,
    pub seq: u64,
    pub cmd_id: Id,
    pub actor: Id,
    pub received_at_ns: i64,
    pub stale_version: u64,
    pub reason: String,
}

impl IncidentLateCmdRecord {
    pub fn key_bytes(org: Id, project: Id, incident_id: Id, seq: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(57);
        k.push(KEY_INCIDENT_LATE_CMD);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(incident_id.as_bytes());
        k.extend_from_slice(&seq.to_be_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112 + self.reason.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.incident_id.as_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(self.cmd_id.as_bytes());
        out.extend_from_slice(self.actor.as_bytes());
        out.extend_from_slice(&self.received_at_ns.to_le_bytes());
        out.extend_from_slice(&self.stale_version.to_le_bytes());
        push_str(&mut out, &self.reason);
        out
    }

    pub fn decode(src: &[u8]) -> Result<IncidentLateCmdRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let incident_id = read_id(src, &mut pos)?;
        let seq = read_u64(src, &mut pos)?;
        let cmd_id = read_id(src, &mut pos)?;
        let actor = read_id(src, &mut pos)?;
        let received_at_ns = read_i64(src, &mut pos)?;
        let stale_version = read_u64(src, &mut pos)?;
        let reason = read_str(
            src,
            &mut pos,
            MAX_WORKFLOW_REASON_BYTES,
            "incident_late_cmd_reason",
        )?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(IncidentLateCmdRecord {
            org,
            project,
            incident_id,
            seq,
            cmd_id,
            actor,
            received_at_ns,
            stale_version,
            reason,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 6–8. Job Defs, Job Runs, Job Attempts (terminal attempt immutability `P-ingest-2`)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum JobOverlapPolicy {
    Allow = 0,
    Forbid = 1,
    Replace = 2,
}

impl JobOverlapPolicy {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<JobOverlapPolicy> {
        match code {
            0 => Some(JobOverlapPolicy::Allow),
            1 => Some(JobOverlapPolicy::Forbid),
            2 => Some(JobOverlapPolicy::Replace),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum JobRunState {
    Scheduled = 1,
    Running = 2,
    Succeeded = 3,
    Failed = 4,
    Cancelled = 5,
    TimedOut = 6,
    Missed = 7,
}

impl JobRunState {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<JobRunState> {
        match code {
            1 => Some(JobRunState::Scheduled),
            2 => Some(JobRunState::Running),
            3 => Some(JobRunState::Succeeded),
            4 => Some(JobRunState::Failed),
            5 => Some(JobRunState::Cancelled),
            6 => Some(JobRunState::TimedOut),
            7 => Some(JobRunState::Missed),
            _ => None,
        }
    }
}

/// Closed state machine for a job attempt (`P-ingest-2`).
/// Once in any terminal state (`Succeeded | Failed | Cancelled | TimedOut`), an attempt is
/// permanently immutable and cannot be rewritten by later ingestion or control commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum JobAttemptState {
    Pending = 1,
    Running = 2,
    Succeeded = 3,
    Failed = 4,
    Cancelled = 5,
    TimedOut = 6,
}

impl JobAttemptState {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<JobAttemptState> {
        match code {
            1 => Some(JobAttemptState::Pending),
            2 => Some(JobAttemptState::Running),
            3 => Some(JobAttemptState::Succeeded),
            4 => Some(JobAttemptState::Failed),
            5 => Some(JobAttemptState::Cancelled),
            6 => Some(JobAttemptState::TimedOut),
            _ => None,
        }
    }

    /// Returns `true` iff this state is terminal (`Succeeded | Failed | Cancelled | TimedOut`,
    /// `P-ingest-2`).
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            JobAttemptState::Succeeded
                | JobAttemptState::Failed
                | JobAttemptState::Cancelled
                | JobAttemptState::TimedOut
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobDefRecord {
    pub org: Id,
    pub project: Id,
    pub job_id: Id,
    pub name: String,
    pub timezone: String,
    pub schedule_expr: String,
    pub grace_ns: i64,
    pub timeout_ns: i64,
    pub overlap_policy: JobOverlapPolicy,
    pub enabled: bool,
    pub version: u64,
}

impl JobDefRecord {
    pub fn key_bytes(org: Id, project: Id, job_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_JOB_DEF);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(job_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            96 + self.name.len() + self.timezone.len() + self.schedule_expr.len(),
        );
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.job_id.as_bytes());
        push_str(&mut out, &self.name);
        push_str(&mut out, &self.timezone);
        push_str(&mut out, &self.schedule_expr);
        out.extend_from_slice(&self.grace_ns.to_le_bytes());
        out.extend_from_slice(&self.timeout_ns.to_le_bytes());
        out.push(self.overlap_policy.code());
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<JobDefRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let job_id = read_id(src, &mut pos)?;
        let name = read_str(src, &mut pos, MAX_WORKFLOW_NAME_BYTES, "job_name")?;
        let timezone = read_str(src, &mut pos, MAX_WORKFLOW_SHORT_BYTES, "job_timezone")?;
        let schedule_expr = read_str(src, &mut pos, MAX_WORKFLOW_NAME_BYTES, "job_schedule")?;
        let grace_ns = read_i64(src, &mut pos)?;
        let timeout_ns = read_i64(src, &mut pos)?;
        let overlap_policy = JobOverlapPolicy::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("job_overlap_policy"))?;
        let enabled = read_bool(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(JobDefRecord {
            org,
            project,
            job_id,
            name,
            timezone,
            schedule_expr,
            grace_ns,
            timeout_ns,
            overlap_policy,
            enabled,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobRunRecord {
    pub org: Id,
    pub project: Id,
    pub job_id: Id,
    pub run_id: Id,
    pub scheduled_at_ns: i64,
    pub schedule_zone: String,
    pub schedule_fold: u8,
    pub state: JobRunState,
    pub attempt_count: u32,
    pub updated_at_ns: i64,
    pub version: u64,
}

impl JobRunRecord {
    pub fn key_bytes(org: Id, project: Id, job_id: Id, run_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(65);
        k.push(KEY_JOB_RUN);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(job_id.as_bytes());
        k.extend_from_slice(run_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112 + self.schedule_zone.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.job_id.as_bytes());
        out.extend_from_slice(self.run_id.as_bytes());
        out.extend_from_slice(&self.scheduled_at_ns.to_le_bytes());
        push_str(&mut out, &self.schedule_zone);
        out.push(self.schedule_fold);
        out.push(self.state.code());
        out.extend_from_slice(&self.attempt_count.to_le_bytes());
        out.extend_from_slice(&self.updated_at_ns.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<JobRunRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let job_id = read_id(src, &mut pos)?;
        let run_id = read_id(src, &mut pos)?;
        let scheduled_at_ns = read_i64(src, &mut pos)?;
        let schedule_zone = read_str(src, &mut pos, MAX_WORKFLOW_SHORT_BYTES, "schedule_zone")?;
        let schedule_fold = read_u8(src, &mut pos)?;
        if schedule_fold > 1 {
            return Err(CommandError::InvalidField("schedule_fold"));
        }
        let state = JobRunState::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("job_run_state"))?;
        let attempt_count = read_u32(src, &mut pos)?;
        let updated_at_ns = read_i64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(JobRunRecord {
            org,
            project,
            job_id,
            run_id,
            scheduled_at_ns,
            schedule_zone,
            schedule_fold,
            state,
            attempt_count,
            updated_at_ns,
            version,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobAttemptRecord {
    pub org: Id,
    pub project: Id,
    pub job_id: Id,
    pub run_id: Id,
    pub attempt_id: Id,
    pub attempt_no: u32,
    pub state: JobAttemptState,
    pub started_at_ns: i64,
    pub finished_at_ns: i64,
    pub exit_code: i32,
    pub summary_digest: [u8; 32],
    pub version: u64,
}

impl JobAttemptRecord {
    pub fn key_bytes(org: Id, project: Id, job_id: Id, run_id: Id, attempt_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(81);
        k.push(KEY_JOB_ATTEMPT);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(job_id.as_bytes());
        k.extend_from_slice(run_id.as_bytes());
        k.extend_from_slice(attempt_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(145);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.job_id.as_bytes());
        out.extend_from_slice(self.run_id.as_bytes());
        out.extend_from_slice(self.attempt_id.as_bytes());
        out.extend_from_slice(&self.attempt_no.to_le_bytes());
        out.push(self.state.code());
        out.extend_from_slice(&self.started_at_ns.to_le_bytes());
        out.extend_from_slice(&self.finished_at_ns.to_le_bytes());
        out.extend_from_slice(&self.exit_code.to_le_bytes());
        out.extend_from_slice(&self.summary_digest);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<JobAttemptRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let job_id = read_id(src, &mut pos)?;
        let run_id = read_id(src, &mut pos)?;
        let attempt_id = read_id(src, &mut pos)?;
        let attempt_no = read_u32(src, &mut pos)?;
        let state = JobAttemptState::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("job_attempt_state"))?;
        let started_at_ns = read_i64(src, &mut pos)?;
        let finished_at_ns = read_i64(src, &mut pos)?;
        let exit_code = read_i32(src, &mut pos)?;
        let summary_digest = read_fixed_32(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(JobAttemptRecord {
            org,
            project,
            job_id,
            run_id,
            attempt_id,
            attempt_no,
            state,
            started_at_ns,
            finished_at_ns,
            exit_code,
            summary_digest,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 9. Outbox Intents (`C05-7`, `C08-2`)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum OutboxIntentKind {
    RuleRecording = 1,
    RuleCondition = 2,
    IncidentNotification = 3,
    EventWebhook = 4,
    LifecycleEvidence = 5,
}

impl OutboxIntentKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<OutboxIntentKind> {
        match code {
            1 => Some(OutboxIntentKind::RuleRecording),
            2 => Some(OutboxIntentKind::RuleCondition),
            3 => Some(OutboxIntentKind::IncidentNotification),
            4 => Some(OutboxIntentKind::EventWebhook),
            5 => Some(OutboxIntentKind::LifecycleEvidence),
            _ => None,
        }
    }
}

/// Delivery lifecycle state of an outbox intent (`C08-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum OutboxDeliveryOutcome {
    Pending = 0,
    Claimed = 1,
    Accepted = 2,
    Retry = 3,
    Terminal = 4,
    /// Ambiguous external delivery outcome: MUST stay visible and retain its `delivery_id` (`C08-2`).
    Unknown = 5,
}

impl OutboxDeliveryOutcome {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<OutboxDeliveryOutcome> {
        match code {
            0 => Some(OutboxDeliveryOutcome::Pending),
            1 => Some(OutboxDeliveryOutcome::Claimed),
            2 => Some(OutboxDeliveryOutcome::Accepted),
            3 => Some(OutboxDeliveryOutcome::Retry),
            4 => Some(OutboxDeliveryOutcome::Terminal),
            5 => Some(OutboxDeliveryOutcome::Unknown),
            _ => None,
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            OutboxDeliveryOutcome::Accepted | OutboxDeliveryOutcome::Terminal
        )
    }
}

/// Specification attached to a state-transition command to emit an [`OutboxIntentRecord`]
/// atomically inside the SAME control transaction (`C05-7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxIntentSpec {
    pub intent_id: Id,
    pub delivery_id: Id,
    pub kind: OutboxIntentKind,
    pub target_id: Id,
    pub payload_digest: [u8; 32],
    pub payload: Vec<u8>,
}

impl OutboxIntentSpec {
    pub fn validate(&self) -> Result<(), CommandError> {
        if self.payload.len() > MAX_INTENT_PAYLOAD_BYTES {
            return Err(CommandError::Oversized {
                kind: "outbox_intent_payload",
                len: self.payload.len(),
                limit: MAX_INTENT_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CommandError> {
        self.validate()?;
        out.extend_from_slice(self.intent_id.as_bytes());
        out.extend_from_slice(self.delivery_id.as_bytes());
        out.push(self.kind.code());
        out.extend_from_slice(self.target_id.as_bytes());
        out.extend_from_slice(&self.payload_digest);
        push_bytes(out, &self.payload);
        Ok(())
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<OutboxIntentSpec, CommandError> {
        let intent_id = read_id(src, pos)?;
        let delivery_id = read_id(src, pos)?;
        let kind = OutboxIntentKind::from_code(read_u8(src, pos)?)
            .ok_or(CommandError::InvalidField("outbox_intent_kind"))?;
        let target_id = read_id(src, pos)?;
        let payload_digest = read_fixed_32(src, pos)?;
        let payload = read_bytes(src, pos, MAX_INTENT_PAYLOAD_BYTES, "outbox_intent_payload")?;
        Ok(OutboxIntentSpec {
            intent_id,
            delivery_id,
            kind,
            target_id,
            payload_digest,
            payload,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxIntentRecord {
    pub org: Id,
    pub project: Id,
    pub intent_id: Id,
    pub kind: OutboxIntentKind,
    pub target_id: Id,
    pub delivery_id: Id,
    pub claim_epoch: u64,
    pub claimed_by: Option<Id>,
    pub lease_until_ns: i64,
    pub attempts: u16,
    pub outcome: OutboxDeliveryOutcome,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
    pub payload_digest: [u8; 32],
    pub payload: Vec<u8>,
    pub version: u64,
}

impl OutboxIntentRecord {
    pub fn key_bytes(org: Id, intent_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(33);
        k.push(KEY_OUTBOX_INTENT);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(intent_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(192 + self.payload.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.intent_id.as_bytes());
        out.push(self.kind.code());
        out.extend_from_slice(self.target_id.as_bytes());
        out.extend_from_slice(self.delivery_id.as_bytes());
        out.extend_from_slice(&self.claim_epoch.to_le_bytes());
        match self.claimed_by {
            None => out.push(0),
            Some(c) => {
                out.push(1);
                out.extend_from_slice(c.as_bytes());
            }
        }
        out.extend_from_slice(&self.lease_until_ns.to_le_bytes());
        out.extend_from_slice(&self.attempts.to_le_bytes());
        out.push(self.outcome.code());
        out.extend_from_slice(&self.created_at_ns.to_le_bytes());
        out.extend_from_slice(&self.updated_at_ns.to_le_bytes());
        out.extend_from_slice(&self.payload_digest);
        push_bytes(&mut out, &self.payload);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<OutboxIntentRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let intent_id = read_id(src, &mut pos)?;
        let kind = OutboxIntentKind::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("outbox_intent_kind"))?;
        let target_id = read_id(src, &mut pos)?;
        let delivery_id = read_id(src, &mut pos)?;
        let claim_epoch = read_u64(src, &mut pos)?;
        let claimed_by = if read_bool(src, &mut pos)? {
            Some(read_id(src, &mut pos)?)
        } else {
            None
        };
        let lease_until_ns = read_i64(src, &mut pos)?;
        let attempts = read_u16(src, &mut pos)?;
        let outcome = OutboxDeliveryOutcome::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("outbox_delivery_outcome"))?;
        let created_at_ns = read_i64(src, &mut pos)?;
        let updated_at_ns = read_i64(src, &mut pos)?;
        let payload_digest = read_fixed_32(src, &mut pos)?;
        let payload = read_bytes(
            src,
            &mut pos,
            MAX_INTENT_PAYLOAD_BYTES,
            "outbox_intent_payload",
        )?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(OutboxIntentRecord {
            org,
            project,
            intent_id,
            kind,
            target_id,
            delivery_id,
            claim_epoch,
            claimed_by,
            lease_until_ns,
            attempts,
            outcome,
            created_at_ns,
            updated_at_ns,
            payload_digest,
            payload,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 10–14. Releases, Deploys, GitLab Links, Event Webhooks, Notification Destinations
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseRecord {
    pub org: Id,
    pub project: Id,
    pub release_id: Id,
    pub version_label: String,
    pub commit_sha: String,
    pub parent_releases: Vec<Id>,
    pub created_at_ns: i64,
    pub version: u64,
}

impl ReleaseRecord {
    pub fn key_bytes(org: Id, project: Id, release_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_RELEASE);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(release_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            96 + self.version_label.len() + self.commit_sha.len() + self.parent_releases.len() * 16,
        );
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.release_id.as_bytes());
        push_str(&mut out, &self.version_label);
        push_str(&mut out, &self.commit_sha);
        out.extend_from_slice(&(self.parent_releases.len() as u16).to_le_bytes());
        for p in &self.parent_releases {
            out.extend_from_slice(p.as_bytes());
        }
        out.extend_from_slice(&self.created_at_ns.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ReleaseRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let release_id = read_id(src, &mut pos)?;
        let version_label = read_str(src, &mut pos, MAX_WORKFLOW_NAME_BYTES, "release_version")?;
        let commit_sha = read_str(src, &mut pos, MAX_WORKFLOW_SHORT_BYTES, "commit_sha")?;
        let n = read_u16(src, &mut pos)? as usize;
        if n > MAX_PARENT_RELEASES {
            return Err(CommandError::Oversized {
                kind: "parent_releases",
                len: n,
                limit: MAX_PARENT_RELEASES,
            });
        }
        let mut parent_releases = Vec::with_capacity(n);
        for _ in 0..n {
            parent_releases.push(read_id(src, &mut pos)?);
        }
        let created_at_ns = read_i64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ReleaseRecord {
            org,
            project,
            release_id,
            version_label,
            commit_sha,
            parent_releases,
            created_at_ns,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployRecord {
    pub org: Id,
    pub project: Id,
    pub deploy_id: Id,
    pub release_id: Id,
    pub environment: String,
    pub deployed_at_ns: i64,
    pub actor: Id,
    pub version: u64,
}

impl DeployRecord {
    pub fn key_bytes(org: Id, project: Id, deploy_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_DEPLOY);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(deploy_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112 + self.environment.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.deploy_id.as_bytes());
        out.extend_from_slice(self.release_id.as_bytes());
        push_str(&mut out, &self.environment);
        out.extend_from_slice(&self.deployed_at_ns.to_le_bytes());
        out.extend_from_slice(self.actor.as_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<DeployRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let deploy_id = read_id(src, &mut pos)?;
        let release_id = read_id(src, &mut pos)?;
        let environment = read_str(src, &mut pos, MAX_WORKFLOW_SHORT_BYTES, "environment")?;
        let deployed_at_ns = read_i64(src, &mut pos)?;
        let actor = read_id(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(DeployRecord {
            org,
            project,
            deploy_id,
            release_id,
            environment,
            deployed_at_ns,
            actor,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitLabLinkRecord {
    pub org: Id,
    pub project: Id,
    pub link_id: Id,
    pub entity_id: Id,
    pub project_path: String,
    pub external_iid: u64,
    pub external_url: String,
    pub created_at_ns: i64,
    pub version: u64,
}

impl GitLabLinkRecord {
    pub fn key_bytes(org: Id, project: Id, link_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_GITLAB_LINK);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(link_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112 + self.project_path.len() + self.external_url.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.link_id.as_bytes());
        out.extend_from_slice(self.entity_id.as_bytes());
        push_str(&mut out, &self.project_path);
        out.extend_from_slice(&self.external_iid.to_le_bytes());
        push_str(&mut out, &self.external_url);
        out.extend_from_slice(&self.created_at_ns.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<GitLabLinkRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let link_id = read_id(src, &mut pos)?;
        let entity_id = read_id(src, &mut pos)?;
        let project_path = read_str(
            src,
            &mut pos,
            MAX_WORKFLOW_TITLE_BYTES,
            "gitlab_project_path",
        )?;
        let external_iid = read_u64(src, &mut pos)?;
        let external_url = read_str(src, &mut pos, MAX_WORKFLOW_URL_BYTES, "gitlab_url")?;
        let created_at_ns = read_i64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(GitLabLinkRecord {
            org,
            project,
            link_id,
            entity_id,
            project_path,
            external_iid,
            external_url,
            created_at_ns,
            version,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventWebhookRecord {
    pub org: Id,
    pub project: Id,
    pub webhook_id: Id,
    pub name: String,
    pub url: String,
    pub secret_key_id: String,
    pub events_mask: u32,
    pub enabled: bool,
    pub version: u64,
}

impl EventWebhookRecord {
    pub fn key_bytes(org: Id, project: Id, webhook_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_EVENT_WEBHOOK);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(webhook_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(80 + self.name.len() + self.url.len() + self.secret_key_id.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.webhook_id.as_bytes());
        push_str(&mut out, &self.name);
        push_str(&mut out, &self.url);
        push_str(&mut out, &self.secret_key_id);
        out.extend_from_slice(&self.events_mask.to_le_bytes());
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<EventWebhookRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let webhook_id = read_id(src, &mut pos)?;
        let name = read_str(src, &mut pos, MAX_WORKFLOW_NAME_BYTES, "webhook_name")?;
        let url = read_str(src, &mut pos, MAX_WORKFLOW_URL_BYTES, "webhook_url")?;
        let secret_key_id = read_str(
            src,
            &mut pos,
            MAX_WORKFLOW_SHORT_BYTES,
            "webhook_secret_key_id",
        )?;
        let events_mask = read_u32(src, &mut pos)?;
        let enabled = read_bool(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(EventWebhookRecord {
            org,
            project,
            webhook_id,
            name,
            url,
            secret_key_id,
            events_mask,
            enabled,
            version,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum NotificationChannelKind {
    Webhook = 1,
    Smtp = 2,
    Telegram = 3,
}

impl NotificationChannelKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<NotificationChannelKind> {
        match code {
            1 => Some(NotificationChannelKind::Webhook),
            2 => Some(NotificationChannelKind::Smtp),
            3 => Some(NotificationChannelKind::Telegram),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationDestinationRecord {
    pub org: Id,
    pub dest_id: Id,
    pub name: String,
    pub kind: NotificationChannelKind,
    pub endpoint: String,
    pub secret_ref: String,
    pub recipient_tz: String,
    pub enabled: bool,
    pub version: u64,
}

impl NotificationDestinationRecord {
    pub fn key_bytes(org: Id, dest_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(33);
        k.push(KEY_NOTIFICATION_DEST);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(dest_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            64 + self.name.len()
                + self.endpoint.len()
                + self.secret_ref.len()
                + self.recipient_tz.len(),
        );
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.dest_id.as_bytes());
        push_str(&mut out, &self.name);
        out.push(self.kind.code());
        push_str(&mut out, &self.endpoint);
        push_str(&mut out, &self.secret_ref);
        push_str(&mut out, &self.recipient_tz);
        out.push(u8::from(self.enabled));
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<NotificationDestinationRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let dest_id = read_id(src, &mut pos)?;
        let name = read_str(src, &mut pos, MAX_WORKFLOW_NAME_BYTES, "dest_name")?;
        let kind = NotificationChannelKind::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("notification_channel_kind"))?;
        let endpoint = read_str(src, &mut pos, MAX_WORKFLOW_URL_BYTES, "dest_endpoint")?;
        let secret_ref = read_str(src, &mut pos, MAX_WORKFLOW_NAME_BYTES, "dest_secret_ref")?;
        let recipient_tz = read_str(src, &mut pos, MAX_WORKFLOW_SHORT_BYTES, "recipient_tz")?;
        let enabled = read_bool(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(NotificationDestinationRecord {
            org,
            dest_id,
            name,
            kind,
            endpoint,
            secret_ref,
            recipient_tz,
            enabled,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 15. Artifact Refs (`C07-2`, `P-artifacts-4`)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ArtifactRefState {
    /// Committed only after all fragments verify (`C07-2`, `P-artifacts-4`).
    Committed = 1,
    /// Terminal cancel fence written WITHOUT quota refund (`P-artifacts-4`).
    Cancelled = 2,
    /// Permanent no-use fence after GC / entity deletion proof (`P-artifacts-4`).
    GcProven = 3,
}

impl ArtifactRefState {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<ArtifactRefState> {
        match code {
            1 => Some(ArtifactRefState::Committed),
            2 => Some(ArtifactRefState::Cancelled),
            3 => Some(ArtifactRefState::GcProven),
            _ => None,
        }
    }

    pub const fn is_no_use_fence(self) -> bool {
        matches!(
            self,
            ArtifactRefState::Cancelled | ArtifactRefState::GcProven
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactRefRecord {
    pub org: Id,
    pub project: Id,
    pub artifact_id: Id,
    pub owner_slot: u16,
    pub reservation_id: Id,
    pub fragment_count: u32,
    pub total_bytes: u64,
    pub content_sha256: [u8; 32],
    pub fragments_verified: bool,
    /// Always `false` on cancellation (`P-artifacts-4`: cancel writes terminal fence without refund).
    pub quota_refunded: bool,
    pub state: ArtifactRefState,
    pub created_at_ns: i64,
    pub version: u64,
}

impl ArtifactRefRecord {
    pub fn key_bytes(org: Id, project: Id, artifact_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_ARTIFACT_REF);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(artifact_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(130);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.artifact_id.as_bytes());
        out.extend_from_slice(&self.owner_slot.to_le_bytes());
        out.extend_from_slice(self.reservation_id.as_bytes());
        out.extend_from_slice(&self.fragment_count.to_le_bytes());
        out.extend_from_slice(&self.total_bytes.to_le_bytes());
        out.extend_from_slice(&self.content_sha256);
        out.push(u8::from(self.fragments_verified));
        out.push(u8::from(self.quota_refunded));
        out.push(self.state.code());
        out.extend_from_slice(&self.created_at_ns.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ArtifactRefRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let artifact_id = read_id(src, &mut pos)?;
        let owner_slot = read_u16(src, &mut pos)?;
        if owner_slot >= ROUTE_SLOTS {
            return Err(CommandError::InvalidField("artifact_owner_slot"));
        }
        let reservation_id = read_id(src, &mut pos)?;
        let fragment_count = read_u32(src, &mut pos)?;
        let total_bytes = read_u64(src, &mut pos)?;
        let content_sha256 = read_fixed_32(src, &mut pos)?;
        let fragments_verified = read_bool(src, &mut pos)?;
        let quota_refunded = read_bool(src, &mut pos)?;
        let state = ArtifactRefState::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("artifact_ref_state"))?;
        let created_at_ns = read_i64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        if state == ArtifactRefState::Committed
            && (fragment_count == 0
                || total_bytes == 0
                || !fragments_verified
                || u64::from(fragment_count).saturating_mul(MAX_ARTIFACT_FRAGMENT_BYTES)
                    < total_bytes)
        {
            return Err(CommandError::InvalidField("artifact_ref_bounds"));
        }
        Ok(ArtifactRefRecord {
            org,
            project,
            artifact_id,
            owner_slot,
            reservation_id,
            fragment_count,
            total_bytes,
            content_sha256,
            fragments_verified,
            quota_refunded,
            state,
            created_at_ns,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 16. Replay Indexes (`P-replay-4`: append-only digest-sealed <= 1024 checkpoints per root)
// ------------------------------------------------------------------------------------------------

/// Genesis digest for a replay root's append-only checkpoint chain (`P-replay-4`).
pub fn replay_index_genesis_digest(org: Id, project: Id, replay_id: Id) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sp-replay-index-genesis-v1");
    h.update(org.as_bytes());
    h.update(project.as_bytes());
    h.update(replay_id.as_bytes());
    h.finalize().into()
}

/// Computes the next chained SHA-256 digest sealing a replay checkpoint (`P-replay-4`).
pub fn replay_checkpoint_sealed_digest(
    prev_digest: &[u8; 32],
    seq: u32,
    timestamp_ns: i64,
    chunk_id: Id,
    chunk_digest: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sp-replay-checkpoint-v1");
    h.update(prev_digest);
    h.update(seq.to_le_bytes());
    h.update(timestamp_ns.to_le_bytes());
    h.update(chunk_id.as_bytes());
    h.update(chunk_digest);
    h.finalize().into()
}

/// Per-root header for a replay checkpoint index (`P-replay-4`). Stored per-record alongside
/// individual [`ReplayCheckpointRecord`] rows so every append is O(1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayIndexHeader {
    pub org: Id,
    pub project: Id,
    pub replay_id: Id,
    pub checkpoint_count: u32,
    pub sealed_digest: [u8; 32],
    pub retention_deadline_ns: i64,
    pub version: u64,
}

impl ReplayIndexHeader {
    pub fn key_bytes(org: Id, project: Id, replay_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_REPLAY_INDEX_HDR);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(replay_id.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(100);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.replay_id.as_bytes());
        out.extend_from_slice(&self.checkpoint_count.to_le_bytes());
        out.extend_from_slice(&self.sealed_digest);
        out.extend_from_slice(&self.retention_deadline_ns.to_le_bytes());
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<ReplayIndexHeader, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let replay_id = read_id(src, &mut pos)?;
        let checkpoint_count = read_u32(src, &mut pos)?;
        if checkpoint_count as usize > MAX_REPLAY_CHECKPOINTS {
            return Err(CommandError::Oversized {
                kind: "replay_checkpoints",
                len: checkpoint_count as usize,
                limit: MAX_REPLAY_CHECKPOINTS,
            });
        }
        let sealed_digest = read_fixed_32(src, &mut pos)?;
        let retention_deadline_ns = read_i64(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ReplayIndexHeader {
            org,
            project,
            replay_id,
            checkpoint_count,
            sealed_digest,
            retention_deadline_ns,
            version,
        })
    }
}

/// Single append-only digest-sealed checkpoint row inside a replay index (`P-replay-4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayCheckpointRecord {
    pub org: Id,
    pub project: Id,
    pub replay_id: Id,
    pub seq: u32,
    pub timestamp_ns: i64,
    pub chunk_id: Id,
    pub chunk_digest: [u8; 32],
    pub prev_sealed_digest: [u8; 32],
    pub sealed_digest: [u8; 32],
}

impl ReplayCheckpointRecord {
    pub fn key_bytes(org: Id, project: Id, replay_id: Id, seq: u32) -> Vec<u8> {
        let mut k = Vec::with_capacity(53);
        k.push(KEY_REPLAY_CHECKPOINT);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(replay_id.as_bytes());
        k.extend_from_slice(&seq.to_be_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(172);
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(self.replay_id.as_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.timestamp_ns.to_le_bytes());
        out.extend_from_slice(self.chunk_id.as_bytes());
        out.extend_from_slice(&self.chunk_digest);
        out.extend_from_slice(&self.prev_sealed_digest);
        out.extend_from_slice(&self.sealed_digest);
        out
    }

    pub fn decode(src: &[u8]) -> Result<ReplayCheckpointRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let replay_id = read_id(src, &mut pos)?;
        let seq = read_u32(src, &mut pos)?;
        if seq as usize >= MAX_REPLAY_CHECKPOINTS {
            return Err(CommandError::Oversized {
                kind: "replay_checkpoint_seq",
                len: seq as usize,
                limit: MAX_REPLAY_CHECKPOINTS,
            });
        }
        let timestamp_ns = read_i64(src, &mut pos)?;
        let chunk_id = read_id(src, &mut pos)?;
        let chunk_digest = read_fixed_32(src, &mut pos)?;
        let prev_sealed_digest = read_fixed_32(src, &mut pos)?;
        let sealed_digest = read_fixed_32(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(ReplayCheckpointRecord {
            org,
            project,
            replay_id,
            seq,
            timestamp_ns,
            chunk_id,
            chunk_digest,
            prev_sealed_digest,
            sealed_digest,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 17. Lifecycle Evidence Journal (`C05-7`, `D12-9`)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum LifecycleEvidenceKind {
    Event = 1,
    /// Explicit durable gap record written BEFORE expiring unprocessed evidence (`D12-9`).
    ExplicitGap = 2,
}

impl LifecycleEvidenceKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<LifecycleEvidenceKind> {
        match code {
            1 => Some(LifecycleEvidenceKind::Event),
            2 => Some(LifecycleEvidenceKind::ExplicitGap),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleEvidenceRecord {
    pub org: Id,
    pub project: Id,
    pub seq: u64,
    pub kind: LifecycleEvidenceKind,
    pub created_at_ns: i64,
    pub expires_at_ns: i64,
    pub processed: bool,
    pub source_cursor_index: u64,
    pub summary_digest: [u8; 32],
    pub reason: String,
    pub version: u64,
}

impl LifecycleEvidenceRecord {
    pub fn key_bytes(org: Id, project: Id, seq: u64) -> Vec<u8> {
        let mut k = Vec::with_capacity(41);
        k.push(KEY_LIFECYCLE_EVIDENCE);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(&seq.to_be_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112 + self.reason.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.push(self.kind.code());
        out.extend_from_slice(&self.created_at_ns.to_le_bytes());
        out.extend_from_slice(&self.expires_at_ns.to_le_bytes());
        out.push(u8::from(self.processed));
        out.extend_from_slice(&self.source_cursor_index.to_le_bytes());
        out.extend_from_slice(&self.summary_digest);
        push_str(&mut out, &self.reason);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<LifecycleEvidenceRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let seq = read_u64(src, &mut pos)?;
        let kind = LifecycleEvidenceKind::from_code(read_u8(src, &mut pos)?)
            .ok_or(CommandError::InvalidField("lifecycle_evidence_kind"))?;
        let created_at_ns = read_i64(src, &mut pos)?;
        let expires_at_ns = read_i64(src, &mut pos)?;
        let processed = read_bool(src, &mut pos)?;
        let source_cursor_index = read_u64(src, &mut pos)?;
        let summary_digest = read_fixed_32(src, &mut pos)?;
        let reason = read_str(
            src,
            &mut pos,
            MAX_WORKFLOW_REASON_BYTES,
            "lifecycle_evidence_reason",
        )?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(LifecycleEvidenceRecord {
            org,
            project,
            seq,
            kind,
            created_at_ns,
            expires_at_ns,
            processed,
            source_cursor_index,
            summary_digest,
            reason,
            version,
        })
    }
}

/// Durable per-project lifecycle journal state holding worker checkpoint and admission backpressure
/// flag when an expiry gap cannot commit (`C05-7`, `D12-9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleBackpressureRecord {
    pub org: Id,
    pub project: Id,
    pub admission_backpressure: bool,
    pub held_oldest_unprocessed_seq: u64,
    pub worker_checkpoint_seq: u64,
    pub last_gap_seq: u64,
    pub next_seq: u64,
    /// Monotonic high-water mark of `now_ns` observed by `ExpireLifecycleEvidence` so an
    /// out-of-order earlier timestamp can NEVER bypass held expiry backpressure (`D12-9`).
    pub last_expire_now_ns: i64,
    pub reason: String,
    pub version: u64,
}

impl LifecycleBackpressureRecord {
    pub fn key_bytes(org: Id, project: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(33);
        k.push(KEY_LIFECYCLE_BACKPRESSURE);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(88 + self.reason.len());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.push(u8::from(self.admission_backpressure));
        out.extend_from_slice(&self.held_oldest_unprocessed_seq.to_le_bytes());
        out.extend_from_slice(&self.worker_checkpoint_seq.to_le_bytes());
        out.extend_from_slice(&self.last_gap_seq.to_le_bytes());
        out.extend_from_slice(&self.next_seq.to_le_bytes());
        out.extend_from_slice(&self.last_expire_now_ns.to_le_bytes());
        push_str(&mut out, &self.reason);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<LifecycleBackpressureRecord, CommandError> {
        let mut pos = 0usize;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let admission_backpressure = read_bool(src, &mut pos)?;
        let held_oldest_unprocessed_seq = read_u64(src, &mut pos)?;
        let worker_checkpoint_seq = read_u64(src, &mut pos)?;
        let last_gap_seq = read_u64(src, &mut pos)?;
        let next_seq = read_u64(src, &mut pos)?;
        let last_expire_now_ns = read_i64(src, &mut pos)?;
        let reason = read_str(
            src,
            &mut pos,
            MAX_WORKFLOW_REASON_BYTES,
            "lifecycle_backpressure_reason",
        )?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(LifecycleBackpressureRecord {
            org,
            project,
            admission_backpressure,
            held_oldest_unprocessed_seq,
            worker_checkpoint_seq,
            last_gap_seq,
            next_seq,
            last_expire_now_ns,
            reason,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// 18. Entity Deletions (`O110-20` PR-12 multi-voter entity-mode deletion tracking)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntityVoterAck {
    pub voter: u64,
    pub incarnation: u64,
    pub generation: u64,
    pub cut_index: u64,
    pub proof_digest: [u8; 32],
    pub acked_at_ns: i64,
}

impl EntityVoterAck {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.voter.to_le_bytes());
        out.extend_from_slice(&self.incarnation.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.cut_index.to_le_bytes());
        out.extend_from_slice(&self.proof_digest);
        out.extend_from_slice(&self.acked_at_ns.to_le_bytes());
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<EntityVoterAck, CommandError> {
        let voter = read_u64(src, pos)?;
        let incarnation = read_u64(src, pos)?;
        if voter == 0 || incarnation == 0 {
            return Err(CommandError::InvalidField("entity_voter_ack_id"));
        }
        let generation = read_u64(src, pos)?;
        let cut_index = read_u64(src, pos)?;
        let proof_digest = read_fixed_32(src, pos)?;
        let acked_at_ns = read_i64(src, pos)?;
        Ok(EntityVoterAck {
            voter,
            incarnation,
            generation,
            cut_index,
            proof_digest,
            acked_at_ns,
        })
    }
}

/// PR-12 multi-voter entity-mode deletion tracking record for replay, profile, and artifact roots
/// (`O110-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityDeletionRecord {
    pub op_id: Id,
    pub org: Id,
    pub project: Id,
    pub kind: EntityKind,
    pub entity_id: Id,
    pub coverage_epoch: u64,
    pub required_voters: BTreeSet<VoterDiskId>,
    pub acked_voters: BTreeMap<VoterDiskId, EntityVoterAck>,
    pub legal_hold_checked: bool,
    pub complete: bool,
    pub receipt_digest: [u8; 32],
    pub version: u64,
}

impl EntityDeletionRecord {
    pub fn key_bytes(org: Id, project: Id, op_id: Id) -> Vec<u8> {
        let mut k = Vec::with_capacity(49);
        k.push(KEY_ENTITY_DELETION);
        k.extend_from_slice(org.as_bytes());
        k.extend_from_slice(project.as_bytes());
        k.extend_from_slice(op_id.as_bytes());
        k
    }

    /// Computes canonical SHA-256 completion receipt digest over the covered entity and voter acks.
    pub fn compute_receipt_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"sp-entity-deletion-receipt-v1");
        h.update(self.op_id.as_bytes());
        h.update(self.org.as_bytes());
        h.update(self.project.as_bytes());
        h.update([encode_entity_kind(self.kind)]);
        h.update(self.entity_id.as_bytes());
        h.update(self.coverage_epoch.to_le_bytes());
        h.update((self.acked_voters.len() as u32).to_le_bytes());
        for (disk, ack) in &self.acked_voters {
            h.update(disk.voter.to_le_bytes());
            h.update(disk.incarnation.to_le_bytes());
            h.update(ack.generation.to_le_bytes());
            h.update(ack.cut_index.to_le_bytes());
            h.update(ack.proof_digest);
        }
        h.finalize().into()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            128 + self.required_voters.len() * 16 + self.acked_voters.len() * 88,
        );
        out.extend_from_slice(self.op_id.as_bytes());
        out.extend_from_slice(self.org.as_bytes());
        out.extend_from_slice(self.project.as_bytes());
        out.push(encode_entity_kind(self.kind));
        out.extend_from_slice(self.entity_id.as_bytes());
        out.extend_from_slice(&self.coverage_epoch.to_le_bytes());
        out.extend_from_slice(&(self.required_voters.len() as u16).to_le_bytes());
        for d in &self.required_voters {
            d.encode(&mut out);
        }
        out.extend_from_slice(&(self.acked_voters.len() as u16).to_le_bytes());
        for (d, ack) in &self.acked_voters {
            d.encode(&mut out);
            ack.encode(&mut out);
        }
        out.push(u8::from(self.legal_hold_checked));
        out.push(u8::from(self.complete));
        out.extend_from_slice(&self.receipt_digest);
        out.extend_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn decode(src: &[u8]) -> Result<EntityDeletionRecord, CommandError> {
        let mut pos = 0usize;
        let op_id = read_id(src, &mut pos)?;
        let org = read_id(src, &mut pos)?;
        let project = read_id(src, &mut pos)?;
        let kind = decode_entity_kind(read_u8(src, &mut pos)?)?;
        let entity_id = read_id(src, &mut pos)?;
        let coverage_epoch = read_u64(src, &mut pos)?;
        let req_n = read_u16(src, &mut pos)? as usize;
        if req_n == 0 || req_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("entity_required_voters"));
        }
        let mut required_voters = BTreeSet::new();
        for _ in 0..req_n {
            required_voters.insert(VoterDiskId::decode(src, &mut pos)?);
        }
        let ack_n = read_u16(src, &mut pos)? as usize;
        if ack_n > MAX_COVERAGE_DISKS {
            return Err(CommandError::InvalidField("entity_acked_voters"));
        }
        let mut acked_voters = BTreeMap::new();
        for _ in 0..ack_n {
            let d = VoterDiskId::decode(src, &mut pos)?;
            let ack = EntityVoterAck::decode(src, &mut pos)?;
            acked_voters.insert(d, ack);
        }
        let legal_hold_checked = read_bool(src, &mut pos)?;
        let complete = read_bool(src, &mut pos)?;
        let receipt_digest = read_fixed_32(src, &mut pos)?;
        let version = read_u64(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(EntityDeletionRecord {
            op_id,
            org,
            project,
            kind,
            entity_id,
            coverage_epoch,
            required_voters,
            acked_voters,
            legal_hold_checked,
            complete,
            receipt_digest,
            version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// WorkflowLedger (`TableKind::Workflow = 22`)
// ------------------------------------------------------------------------------------------------

/// Per-record control ledger table for all Phase 5 workflow, outbox, artifact, replay-index,
/// lifecycle-evidence, and entity-deletion records (`O84-2`, `O85-2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkflowLedger {
    issue_groups: BTreeMap<(Id, Id, Id), IssueGroupRecord>,
    issue_gaps: BTreeMap<(Id, Id, Id, u64), IssueGapRecord>,
    issue_cmds: BTreeMap<(Id, Id, Id, Id), IssueCmdRecord>,
    incidents: BTreeMap<(Id, Id, Id), IncidentRecord>,
    incident_late_cmds: BTreeMap<(Id, Id, Id, u64), IncidentLateCmdRecord>,
    job_defs: BTreeMap<(Id, Id, Id), JobDefRecord>,
    job_runs: BTreeMap<(Id, Id, Id, Id), JobRunRecord>,
    job_attempts: BTreeMap<(Id, Id, Id, Id, Id), JobAttemptRecord>,
    outbox_intents: BTreeMap<(Id, Id), OutboxIntentRecord>,
    releases: BTreeMap<(Id, Id, Id), ReleaseRecord>,
    deploys: BTreeMap<(Id, Id, Id), DeployRecord>,
    gitlab_links: BTreeMap<(Id, Id, Id), GitLabLinkRecord>,
    event_webhooks: BTreeMap<(Id, Id, Id), EventWebhookRecord>,
    notification_destinations: BTreeMap<(Id, Id), NotificationDestinationRecord>,
    artifact_refs: BTreeMap<(Id, Id, Id), ArtifactRefRecord>,
    replay_headers: BTreeMap<(Id, Id, Id), ReplayIndexHeader>,
    replay_checkpoints: BTreeMap<(Id, Id, Id, u32), ReplayCheckpointRecord>,
    lifecycle_evidence: BTreeMap<(Id, Id, u64), LifecycleEvidenceRecord>,
    lifecycle_backpressure: BTreeMap<(Id, Id), LifecycleBackpressureRecord>,
    entity_deletions: BTreeMap<(Id, Id, Id), EntityDeletionRecord>,
    /// O(1) per-project incident stub count (`<= 4096`, `O37-1`).
    project_incident_counts: BTreeMap<(Id, Id), usize>,
    bytes_written: u64,
    touched_keys: usize,
    records_decoded: u64,
}

impl WorkflowLedger {
    // --- Read accessors ---

    pub fn issue_group(&self, org: Id, project: Id, group_id: Id) -> Option<&IssueGroupRecord> {
        self.issue_groups.get(&(org, project, group_id))
    }

    pub fn issue_group_version(&self, org: Id, project: Id, group_id: Id) -> u64 {
        self.issue_groups
            .get(&(org, project, group_id))
            .map_or(0, |r| r.version)
    }

    pub fn issue_groups(&self) -> &BTreeMap<(Id, Id, Id), IssueGroupRecord> {
        &self.issue_groups
    }

    pub fn issue_gap(
        &self,
        org: Id,
        project: Id,
        group_id: Id,
        gap_seq: u64,
    ) -> Option<&IssueGapRecord> {
        self.issue_gaps.get(&(org, project, group_id, gap_seq))
    }

    pub fn issue_gaps(&self) -> &BTreeMap<(Id, Id, Id, u64), IssueGapRecord> {
        &self.issue_gaps
    }

    pub fn issue_cmd(
        &self,
        org: Id,
        project: Id,
        group_id: Id,
        cmd_id: Id,
    ) -> Option<&IssueCmdRecord> {
        self.issue_cmds.get(&(org, project, group_id, cmd_id))
    }

    pub fn issue_cmds(&self) -> &BTreeMap<(Id, Id, Id, Id), IssueCmdRecord> {
        &self.issue_cmds
    }

    pub fn incident(&self, org: Id, project: Id, incident_id: Id) -> Option<&IncidentRecord> {
        self.incidents.get(&(org, project, incident_id))
    }

    pub fn incident_version(&self, org: Id, project: Id, incident_id: Id) -> u64 {
        self.incidents
            .get(&(org, project, incident_id))
            .map_or(0, |r| r.version)
    }

    pub fn incidents(&self) -> &BTreeMap<(Id, Id, Id), IncidentRecord> {
        &self.incidents
    }

    pub fn project_incident_count(&self, org: Id, project: Id) -> usize {
        self.project_incident_counts
            .get(&(org, project))
            .copied()
            .unwrap_or(0)
    }

    pub fn incident_late_cmd(
        &self,
        org: Id,
        project: Id,
        incident_id: Id,
        seq: u64,
    ) -> Option<&IncidentLateCmdRecord> {
        self.incident_late_cmds
            .get(&(org, project, incident_id, seq))
    }

    pub fn incident_late_cmds(&self) -> &BTreeMap<(Id, Id, Id, u64), IncidentLateCmdRecord> {
        &self.incident_late_cmds
    }

    pub fn job_def(&self, org: Id, project: Id, job_id: Id) -> Option<&JobDefRecord> {
        self.job_defs.get(&(org, project, job_id))
    }

    pub fn job_def_version(&self, org: Id, project: Id, job_id: Id) -> u64 {
        self.job_defs
            .get(&(org, project, job_id))
            .map_or(0, |r| r.version)
    }

    pub fn job_defs(&self) -> &BTreeMap<(Id, Id, Id), JobDefRecord> {
        &self.job_defs
    }

    pub fn job_run(&self, org: Id, project: Id, job_id: Id, run_id: Id) -> Option<&JobRunRecord> {
        self.job_runs.get(&(org, project, job_id, run_id))
    }

    pub fn job_run_version(&self, org: Id, project: Id, job_id: Id, run_id: Id) -> u64 {
        self.job_runs
            .get(&(org, project, job_id, run_id))
            .map_or(0, |r| r.version)
    }

    pub fn job_runs(&self) -> &BTreeMap<(Id, Id, Id, Id), JobRunRecord> {
        &self.job_runs
    }

    pub fn job_attempt(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        run_id: Id,
        attempt_id: Id,
    ) -> Option<&JobAttemptRecord> {
        self.job_attempts
            .get(&(org, project, job_id, run_id, attempt_id))
    }

    pub fn job_attempt_version(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        run_id: Id,
        attempt_id: Id,
    ) -> u64 {
        self.job_attempts
            .get(&(org, project, job_id, run_id, attempt_id))
            .map_or(0, |r| r.version)
    }

    pub fn job_attempts(&self) -> &BTreeMap<(Id, Id, Id, Id, Id), JobAttemptRecord> {
        &self.job_attempts
    }

    /// Proposal-time and apply-time immutability guard for terminal job attempts (`P-ingest-2`).
    /// Once an attempt has reached `Succeeded | Failed | Cancelled | TimedOut`, later ingestion
    /// or commands CANNOT rewrite it.
    pub fn check_job_attempt_mutable(
        &self,
        org: Id,
        project: Id,
        job_id: Id,
        run_id: Id,
        attempt_id: Id,
    ) -> Result<(), Cause> {
        if let Some(existing) = self.job_attempt(org, project, job_id, run_id, attempt_id)
            && existing.state.is_terminal()
        {
            return Err(Cause::Conflict);
        }
        Ok(())
    }

    pub fn outbox_intent(&self, org: Id, intent_id: Id) -> Option<&OutboxIntentRecord> {
        self.outbox_intents.get(&(org, intent_id))
    }

    pub fn outbox_intent_version(&self, org: Id, intent_id: Id) -> u64 {
        self.outbox_intents
            .get(&(org, intent_id))
            .map_or(0, |r| r.version)
    }

    pub fn outbox_intents(&self) -> &BTreeMap<(Id, Id), OutboxIntentRecord> {
        &self.outbox_intents
    }

    pub fn release(&self, org: Id, project: Id, release_id: Id) -> Option<&ReleaseRecord> {
        self.releases.get(&(org, project, release_id))
    }

    pub fn release_version(&self, org: Id, project: Id, release_id: Id) -> u64 {
        self.releases
            .get(&(org, project, release_id))
            .map_or(0, |r| r.version)
    }

    pub fn releases(&self) -> &BTreeMap<(Id, Id, Id), ReleaseRecord> {
        &self.releases
    }

    pub fn deploy(&self, org: Id, project: Id, deploy_id: Id) -> Option<&DeployRecord> {
        self.deploys.get(&(org, project, deploy_id))
    }

    pub fn deploy_version(&self, org: Id, project: Id, deploy_id: Id) -> u64 {
        self.deploys
            .get(&(org, project, deploy_id))
            .map_or(0, |r| r.version)
    }

    pub fn deploys(&self) -> &BTreeMap<(Id, Id, Id), DeployRecord> {
        &self.deploys
    }

    pub fn gitlab_link(&self, org: Id, project: Id, link_id: Id) -> Option<&GitLabLinkRecord> {
        self.gitlab_links.get(&(org, project, link_id))
    }

    pub fn gitlab_link_version(&self, org: Id, project: Id, link_id: Id) -> u64 {
        self.gitlab_links
            .get(&(org, project, link_id))
            .map_or(0, |r| r.version)
    }

    pub fn gitlab_links(&self) -> &BTreeMap<(Id, Id, Id), GitLabLinkRecord> {
        &self.gitlab_links
    }

    pub fn event_webhook(
        &self,
        org: Id,
        project: Id,
        webhook_id: Id,
    ) -> Option<&EventWebhookRecord> {
        self.event_webhooks.get(&(org, project, webhook_id))
    }

    pub fn event_webhook_version(&self, org: Id, project: Id, webhook_id: Id) -> u64 {
        self.event_webhooks
            .get(&(org, project, webhook_id))
            .map_or(0, |r| r.version)
    }

    pub fn event_webhooks(&self) -> &BTreeMap<(Id, Id, Id), EventWebhookRecord> {
        &self.event_webhooks
    }

    pub fn notification_destination(
        &self,
        org: Id,
        dest_id: Id,
    ) -> Option<&NotificationDestinationRecord> {
        self.notification_destinations.get(&(org, dest_id))
    }

    pub fn notification_destination_version(&self, org: Id, dest_id: Id) -> u64 {
        self.notification_destinations
            .get(&(org, dest_id))
            .map_or(0, |r| r.version)
    }

    pub fn notification_destinations(&self) -> &BTreeMap<(Id, Id), NotificationDestinationRecord> {
        &self.notification_destinations
    }

    pub fn artifact_ref(
        &self,
        org: Id,
        project: Id,
        artifact_id: Id,
    ) -> Option<&ArtifactRefRecord> {
        self.artifact_refs.get(&(org, project, artifact_id))
    }

    pub fn artifact_ref_version(&self, org: Id, project: Id, artifact_id: Id) -> u64 {
        self.artifact_refs
            .get(&(org, project, artifact_id))
            .map_or(0, |r| r.version)
    }

    pub fn artifact_refs(&self) -> &BTreeMap<(Id, Id, Id), ArtifactRefRecord> {
        &self.artifact_refs
    }

    pub fn replay_index_header(
        &self,
        org: Id,
        project: Id,
        replay_id: Id,
    ) -> Option<&ReplayIndexHeader> {
        self.replay_headers.get(&(org, project, replay_id))
    }

    pub fn replay_index_version(&self, org: Id, project: Id, replay_id: Id) -> u64 {
        self.replay_headers
            .get(&(org, project, replay_id))
            .map_or(0, |r| r.version)
    }

    pub fn replay_headers(&self) -> &BTreeMap<(Id, Id, Id), ReplayIndexHeader> {
        &self.replay_headers
    }

    pub fn replay_checkpoint(
        &self,
        org: Id,
        project: Id,
        replay_id: Id,
        seq: u32,
    ) -> Option<&ReplayCheckpointRecord> {
        self.replay_checkpoints.get(&(org, project, replay_id, seq))
    }

    pub fn replay_checkpoints(&self) -> &BTreeMap<(Id, Id, Id, u32), ReplayCheckpointRecord> {
        &self.replay_checkpoints
    }

    /// Verifies the full append-only digest-sealed checkpoint chain for `(org, project, replay_id)`
    /// (`P-replay-4`). Any tampered, missing, or rolled-back entry returns `Err(Cause::Corrupt)`.
    pub fn verify_replay_index(
        &self,
        org: Id,
        project: Id,
        replay_id: Id,
    ) -> Result<(&ReplayIndexHeader, Vec<&ReplayCheckpointRecord>), Cause> {
        let Some(hdr) = self.replay_headers.get(&(org, project, replay_id)) else {
            return Err(Cause::NotFound);
        };
        if hdr.checkpoint_count as usize > MAX_REPLAY_CHECKPOINTS {
            return Err(Cause::Corrupt);
        }
        let mut running = replay_index_genesis_digest(org, project, replay_id);
        let mut out = Vec::with_capacity(hdr.checkpoint_count as usize);
        for seq in 0..hdr.checkpoint_count {
            let Some(cp) = self.replay_checkpoints.get(&(org, project, replay_id, seq)) else {
                return Err(Cause::Corrupt);
            };
            if cp.prev_sealed_digest != running {
                return Err(Cause::Corrupt);
            }
            let expected = replay_checkpoint_sealed_digest(
                &running,
                seq,
                cp.timestamp_ns,
                cp.chunk_id,
                &cp.chunk_digest,
            );
            if cp.sealed_digest != expected {
                return Err(Cause::Corrupt);
            }
            running = expected;
            out.push(cp);
        }
        // Check for any trailing checkpoint beyond `checkpoint_count` (rollback detection).
        if self
            .replay_checkpoints
            .contains_key(&(org, project, replay_id, hdr.checkpoint_count))
        {
            return Err(Cause::Corrupt);
        }
        if running != hdr.sealed_digest {
            return Err(Cause::Corrupt);
        }
        Ok((hdr, out))
    }

    pub fn lifecycle_evidence_entry(
        &self,
        org: Id,
        project: Id,
        seq: u64,
    ) -> Option<&LifecycleEvidenceRecord> {
        self.lifecycle_evidence.get(&(org, project, seq))
    }

    pub fn lifecycle_evidence_version(&self, org: Id, project: Id, seq: u64) -> u64 {
        self.lifecycle_evidence
            .get(&(org, project, seq))
            .map_or(0, |r| r.version)
    }

    pub fn lifecycle_evidence(&self) -> &BTreeMap<(Id, Id, u64), LifecycleEvidenceRecord> {
        &self.lifecycle_evidence
    }

    pub fn lifecycle_backpressure(
        &self,
        org: Id,
        project: Id,
    ) -> Option<&LifecycleBackpressureRecord> {
        self.lifecycle_backpressure.get(&(org, project))
    }

    pub fn lifecycle_admission_backpressured(&self, org: Id, project: Id) -> bool {
        self.lifecycle_backpressure
            .get(&(org, project))
            .is_some_and(|r| r.admission_backpressure)
    }

    pub fn entity_deletion(
        &self,
        org: Id,
        project: Id,
        op_id: Id,
    ) -> Option<&EntityDeletionRecord> {
        self.entity_deletions.get(&(org, project, op_id))
    }

    pub fn entity_deletion_version(&self, org: Id, project: Id, op_id: Id) -> u64 {
        self.entity_deletions
            .get(&(org, project, op_id))
            .map_or(0, |r| r.version)
    }

    pub fn entity_deletions(&self) -> &BTreeMap<(Id, Id, Id), EntityDeletionRecord> {
        &self.entity_deletions
    }

    pub fn records_decoded(&self) -> u64 {
        self.records_decoded
    }

    pub(crate) fn reset_txn_counters(&mut self) {
        self.touched_keys = 0;
    }

    // --- Internal per-record mutators ---

    fn account_put(&mut self, k: &[u8], v: &[u8]) {
        self.bytes_written = self
            .bytes_written
            .saturating_add((k.len() + v.len()) as u64);
        self.touched_keys += 1;
    }

    fn account_delete(&mut self, k: &[u8]) {
        self.bytes_written = self.bytes_written.saturating_add(k.len() as u64);
        self.touched_keys += 1;
    }

    pub(crate) fn put_issue_group(&mut self, rec: IssueGroupRecord) -> (Vec<u8>, Vec<u8>) {
        let k = IssueGroupRecord::key_bytes(rec.org, rec.project, rec.group_id);
        let v = rec.encode();
        self.issue_groups
            .insert((rec.org, rec.project, rec.group_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_issue_gap(&mut self, rec: IssueGapRecord) -> (Vec<u8>, Vec<u8>) {
        let k = IssueGapRecord::key_bytes(rec.org, rec.project, rec.group_id, rec.gap_seq);
        let v = rec.encode();
        self.issue_gaps
            .insert((rec.org, rec.project, rec.group_id, rec.gap_seq), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_issue_cmd(&mut self, rec: IssueCmdRecord) -> (Vec<u8>, Vec<u8>) {
        let k = IssueCmdRecord::key_bytes(rec.org, rec.project, rec.group_id, rec.cmd_id);
        let v = rec.encode();
        self.issue_cmds
            .insert((rec.org, rec.project, rec.group_id, rec.cmd_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_incident(&mut self, rec: IncidentRecord) -> (Vec<u8>, Vec<u8>) {
        let k = IncidentRecord::key_bytes(rec.org, rec.project, rec.incident_id);
        let v = rec.encode();
        let key = (rec.org, rec.project, rec.incident_id);
        if !self.incidents.contains_key(&key) {
            *self
                .project_incident_counts
                .entry((rec.org, rec.project))
                .or_insert(0) += 1;
        }
        self.incidents.insert(key, rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_incident_late_cmd(
        &mut self,
        rec: IncidentLateCmdRecord,
    ) -> (Vec<u8>, Vec<u8>) {
        let k = IncidentLateCmdRecord::key_bytes(rec.org, rec.project, rec.incident_id, rec.seq);
        let v = rec.encode();
        self.incident_late_cmds
            .insert((rec.org, rec.project, rec.incident_id, rec.seq), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_job_def(&mut self, rec: JobDefRecord) -> (Vec<u8>, Vec<u8>) {
        let k = JobDefRecord::key_bytes(rec.org, rec.project, rec.job_id);
        let v = rec.encode();
        self.job_defs
            .insert((rec.org, rec.project, rec.job_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_job_run(&mut self, rec: JobRunRecord) -> (Vec<u8>, Vec<u8>) {
        let k = JobRunRecord::key_bytes(rec.org, rec.project, rec.job_id, rec.run_id);
        let v = rec.encode();
        self.job_runs
            .insert((rec.org, rec.project, rec.job_id, rec.run_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_job_attempt(&mut self, rec: JobAttemptRecord) -> (Vec<u8>, Vec<u8>) {
        let k = JobAttemptRecord::key_bytes(
            rec.org,
            rec.project,
            rec.job_id,
            rec.run_id,
            rec.attempt_id,
        );
        let v = rec.encode();
        self.job_attempts.insert(
            (rec.org, rec.project, rec.job_id, rec.run_id, rec.attempt_id),
            rec,
        );
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_outbox_intent(&mut self, rec: OutboxIntentRecord) -> (Vec<u8>, Vec<u8>) {
        let k = OutboxIntentRecord::key_bytes(rec.org, rec.intent_id);
        let v = rec.encode();
        self.outbox_intents.insert((rec.org, rec.intent_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_release(&mut self, rec: ReleaseRecord) -> (Vec<u8>, Vec<u8>) {
        let k = ReleaseRecord::key_bytes(rec.org, rec.project, rec.release_id);
        let v = rec.encode();
        self.releases
            .insert((rec.org, rec.project, rec.release_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_deploy(&mut self, rec: DeployRecord) -> (Vec<u8>, Vec<u8>) {
        let k = DeployRecord::key_bytes(rec.org, rec.project, rec.deploy_id);
        let v = rec.encode();
        self.deploys
            .insert((rec.org, rec.project, rec.deploy_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_gitlab_link(&mut self, rec: GitLabLinkRecord) -> (Vec<u8>, Vec<u8>) {
        let k = GitLabLinkRecord::key_bytes(rec.org, rec.project, rec.link_id);
        let v = rec.encode();
        self.gitlab_links
            .insert((rec.org, rec.project, rec.link_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn delete_gitlab_link(
        &mut self,
        org: Id,
        project: Id,
        link_id: Id,
    ) -> Option<Vec<u8>> {
        self.gitlab_links.remove(&(org, project, link_id))?;
        let k = GitLabLinkRecord::key_bytes(org, project, link_id);
        self.account_delete(&k);
        Some(k)
    }

    pub(crate) fn put_event_webhook(&mut self, rec: EventWebhookRecord) -> (Vec<u8>, Vec<u8>) {
        let k = EventWebhookRecord::key_bytes(rec.org, rec.project, rec.webhook_id);
        let v = rec.encode();
        self.event_webhooks
            .insert((rec.org, rec.project, rec.webhook_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn delete_event_webhook(
        &mut self,
        org: Id,
        project: Id,
        webhook_id: Id,
    ) -> Option<Vec<u8>> {
        self.event_webhooks.remove(&(org, project, webhook_id))?;
        let k = EventWebhookRecord::key_bytes(org, project, webhook_id);
        self.account_delete(&k);
        Some(k)
    }

    pub(crate) fn put_notification_dest(
        &mut self,
        rec: NotificationDestinationRecord,
    ) -> (Vec<u8>, Vec<u8>) {
        let k = NotificationDestinationRecord::key_bytes(rec.org, rec.dest_id);
        let v = rec.encode();
        self.notification_destinations
            .insert((rec.org, rec.dest_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn delete_notification_dest(&mut self, org: Id, dest_id: Id) -> Option<Vec<u8>> {
        self.notification_destinations.remove(&(org, dest_id))?;
        let k = NotificationDestinationRecord::key_bytes(org, dest_id);
        self.account_delete(&k);
        Some(k)
    }

    pub(crate) fn put_artifact_ref(&mut self, rec: ArtifactRefRecord) -> (Vec<u8>, Vec<u8>) {
        let k = ArtifactRefRecord::key_bytes(rec.org, rec.project, rec.artifact_id);
        let v = rec.encode();
        self.artifact_refs
            .insert((rec.org, rec.project, rec.artifact_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_replay_header(&mut self, rec: ReplayIndexHeader) -> (Vec<u8>, Vec<u8>) {
        let k = ReplayIndexHeader::key_bytes(rec.org, rec.project, rec.replay_id);
        let v = rec.encode();
        self.replay_headers
            .insert((rec.org, rec.project, rec.replay_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_replay_checkpoint(
        &mut self,
        rec: ReplayCheckpointRecord,
    ) -> (Vec<u8>, Vec<u8>) {
        let k = ReplayCheckpointRecord::key_bytes(rec.org, rec.project, rec.replay_id, rec.seq);
        let v = rec.encode();
        self.replay_checkpoints
            .insert((rec.org, rec.project, rec.replay_id, rec.seq), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    /// Immediately forgets a single replay root's header and all checkpoints (`P-replay-4`).
    pub(crate) fn forget_replay_root(
        &mut self,
        org: Id,
        project: Id,
        replay_id: Id,
    ) -> Vec<Vec<u8>> {
        let mut deleted = Vec::new();
        if let Some(hdr) = self.replay_headers.remove(&(org, project, replay_id)) {
            let hk = ReplayIndexHeader::key_bytes(org, project, replay_id);
            self.account_delete(&hk);
            deleted.push(hk);
            for seq in 0..hdr.checkpoint_count {
                if self
                    .replay_checkpoints
                    .remove(&(org, project, replay_id, seq))
                    .is_some()
                {
                    let ck = ReplayCheckpointRecord::key_bytes(org, project, replay_id, seq);
                    self.account_delete(&ck);
                    deleted.push(ck);
                }
            }
        }
        // Also remove any orphaned checkpoint keys for this root.
        let orphan_seqs: Vec<u32> = self
            .replay_checkpoints
            .range((org, project, replay_id, 0)..=(org, project, replay_id, u32::MAX))
            .map(|(&(_, _, _, s), _)| s)
            .collect();
        for seq in orphan_seqs {
            self.replay_checkpoints
                .remove(&(org, project, replay_id, seq));
            let ck = ReplayCheckpointRecord::key_bytes(org, project, replay_id, seq);
            self.account_delete(&ck);
            deleted.push(ck);
        }
        deleted
    }

    /// Immediately forgets every replay index belonging to `(org, project)` on project retirement
    /// (`P-replay-4`).
    pub(crate) fn forget_project_replay_indexes(&mut self, org: Id, project: Id) -> Vec<Vec<u8>> {
        let roots: Vec<Id> = self
            .replay_headers
            .keys()
            .filter(|&&(o, p, _)| o == org && p == project)
            .map(|&(_, _, r)| r)
            .collect();
        let mut deleted = Vec::new();
        for r in roots {
            deleted.extend(self.forget_replay_root(org, project, r));
        }
        deleted
    }

    /// Immediately forgets every replay index belonging to `org` on org retirement (`P-replay-4`).
    pub(crate) fn forget_org_replay_indexes(&mut self, org: Id) -> Vec<Vec<u8>> {
        let roots: Vec<(Id, Id)> = self
            .replay_headers
            .keys()
            .filter(|&&(o, _, _)| o == org)
            .map(|&(_, p, r)| (p, r))
            .collect();
        let mut deleted = Vec::new();
        for (p, r) in roots {
            deleted.extend(self.forget_replay_root(org, p, r));
        }
        deleted
    }

    pub(crate) fn put_lifecycle_evidence(
        &mut self,
        rec: LifecycleEvidenceRecord,
    ) -> (Vec<u8>, Vec<u8>) {
        let k = LifecycleEvidenceRecord::key_bytes(rec.org, rec.project, rec.seq);
        let v = rec.encode();
        self.lifecycle_evidence
            .insert((rec.org, rec.project, rec.seq), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn delete_lifecycle_evidence(
        &mut self,
        org: Id,
        project: Id,
        seq: u64,
    ) -> Option<Vec<u8>> {
        self.lifecycle_evidence.remove(&(org, project, seq))?;
        let k = LifecycleEvidenceRecord::key_bytes(org, project, seq);
        self.account_delete(&k);
        Some(k)
    }

    pub(crate) fn put_lifecycle_backpressure(
        &mut self,
        rec: LifecycleBackpressureRecord,
    ) -> (Vec<u8>, Vec<u8>) {
        let k = LifecycleBackpressureRecord::key_bytes(rec.org, rec.project);
        let v = rec.encode();
        self.lifecycle_backpressure
            .insert((rec.org, rec.project), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    pub(crate) fn put_entity_deletion(&mut self, rec: EntityDeletionRecord) -> (Vec<u8>, Vec<u8>) {
        let k = EntityDeletionRecord::key_bytes(rec.org, rec.project, rec.op_id);
        let v = rec.encode();
        self.entity_deletions
            .insert((rec.org, rec.project, rec.op_id), rec);
        self.account_put(&k, &v);
        (k, v)
    }

    /// Removes all records belonging to erased orgs/projects during control scrub (`O41-1`).
    pub(crate) fn scrub_scopes(
        &mut self,
        erased_orgs: &BTreeSet<Id>,
        erased_projects: &BTreeSet<(Id, Id)>,
    ) -> usize {
        let mut removed = 0usize;
        let keep_proj =
            |o: Id, p: Id| !erased_orgs.contains(&o) && !erased_projects.contains(&(o, p));

        macro_rules! retain_proj {
            ($map:expr, |$k:pat_param| $pred:expr) => {{
                let before = $map.len();
                $map.retain(|$k, _| $pred);
                removed += before - $map.len();
            }};
        }

        retain_proj!(self.issue_groups, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.issue_gaps, |&(o, p, _, _)| keep_proj(o, p));
        retain_proj!(self.issue_cmds, |&(o, p, _, _)| keep_proj(o, p));
        retain_proj!(self.incidents, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.incident_late_cmds, |&(o, p, _, _)| keep_proj(o, p));
        retain_proj!(self.job_defs, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.job_runs, |&(o, p, _, _)| keep_proj(o, p));
        retain_proj!(self.job_attempts, |&(o, p, _, _, _)| keep_proj(o, p));
        {
            let before = self.outbox_intents.len();
            self.outbox_intents
                .retain(|_, r| keep_proj(r.org, r.project));
            removed += before - self.outbox_intents.len();
        }
        retain_proj!(self.releases, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.deploys, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.gitlab_links, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.event_webhooks, |&(o, p, _)| keep_proj(o, p));
        {
            let before = self.notification_destinations.len();
            self.notification_destinations
                .retain(|&(o, _), _| !erased_orgs.contains(&o));
            removed += before - self.notification_destinations.len();
        }
        retain_proj!(self.artifact_refs, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.replay_headers, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.replay_checkpoints, |&(o, p, _, _)| keep_proj(o, p));
        retain_proj!(self.lifecycle_evidence, |&(o, p, _)| keep_proj(o, p));
        retain_proj!(self.lifecycle_backpressure, |&(o, p)| keep_proj(o, p));
        retain_proj!(self.entity_deletions, |&(o, p, _)| keep_proj(o, p));
        self.project_incident_counts
            .retain(|&(o, p), _| keep_proj(o, p));
        removed
    }

    /// Returns all live rows in canonical sorted key order for snapshots and persistence.
    pub fn iter_rows(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut rows = Vec::with_capacity(self.record_count());
        for rec in self.issue_groups.values() {
            rows.push((
                IssueGroupRecord::key_bytes(rec.org, rec.project, rec.group_id),
                rec.encode(),
            ));
        }
        for rec in self.issue_gaps.values() {
            rows.push((
                IssueGapRecord::key_bytes(rec.org, rec.project, rec.group_id, rec.gap_seq),
                rec.encode(),
            ));
        }
        for rec in self.issue_cmds.values() {
            rows.push((
                IssueCmdRecord::key_bytes(rec.org, rec.project, rec.group_id, rec.cmd_id),
                rec.encode(),
            ));
        }
        for rec in self.incidents.values() {
            rows.push((
                IncidentRecord::key_bytes(rec.org, rec.project, rec.incident_id),
                rec.encode(),
            ));
        }
        for rec in self.incident_late_cmds.values() {
            rows.push((
                IncidentLateCmdRecord::key_bytes(rec.org, rec.project, rec.incident_id, rec.seq),
                rec.encode(),
            ));
        }
        for rec in self.job_defs.values() {
            rows.push((
                JobDefRecord::key_bytes(rec.org, rec.project, rec.job_id),
                rec.encode(),
            ));
        }
        for rec in self.job_runs.values() {
            rows.push((
                JobRunRecord::key_bytes(rec.org, rec.project, rec.job_id, rec.run_id),
                rec.encode(),
            ));
        }
        for rec in self.job_attempts.values() {
            rows.push((
                JobAttemptRecord::key_bytes(
                    rec.org,
                    rec.project,
                    rec.job_id,
                    rec.run_id,
                    rec.attempt_id,
                ),
                rec.encode(),
            ));
        }
        for rec in self.outbox_intents.values() {
            rows.push((
                OutboxIntentRecord::key_bytes(rec.org, rec.intent_id),
                rec.encode(),
            ));
        }
        for rec in self.releases.values() {
            rows.push((
                ReleaseRecord::key_bytes(rec.org, rec.project, rec.release_id),
                rec.encode(),
            ));
        }
        for rec in self.deploys.values() {
            rows.push((
                DeployRecord::key_bytes(rec.org, rec.project, rec.deploy_id),
                rec.encode(),
            ));
        }
        for rec in self.gitlab_links.values() {
            rows.push((
                GitLabLinkRecord::key_bytes(rec.org, rec.project, rec.link_id),
                rec.encode(),
            ));
        }
        for rec in self.event_webhooks.values() {
            rows.push((
                EventWebhookRecord::key_bytes(rec.org, rec.project, rec.webhook_id),
                rec.encode(),
            ));
        }
        for rec in self.notification_destinations.values() {
            rows.push((
                NotificationDestinationRecord::key_bytes(rec.org, rec.dest_id),
                rec.encode(),
            ));
        }
        for rec in self.artifact_refs.values() {
            rows.push((
                ArtifactRefRecord::key_bytes(rec.org, rec.project, rec.artifact_id),
                rec.encode(),
            ));
        }
        for rec in self.replay_headers.values() {
            rows.push((
                ReplayIndexHeader::key_bytes(rec.org, rec.project, rec.replay_id),
                rec.encode(),
            ));
        }
        for rec in self.replay_checkpoints.values() {
            rows.push((
                ReplayCheckpointRecord::key_bytes(rec.org, rec.project, rec.replay_id, rec.seq),
                rec.encode(),
            ));
        }
        for rec in self.lifecycle_evidence.values() {
            rows.push((
                LifecycleEvidenceRecord::key_bytes(rec.org, rec.project, rec.seq),
                rec.encode(),
            ));
        }
        for rec in self.lifecycle_backpressure.values() {
            rows.push((
                LifecycleBackpressureRecord::key_bytes(rec.org, rec.project),
                rec.encode(),
            ));
        }
        for rec in self.entity_deletions.values() {
            rows.push((
                EntityDeletionRecord::key_bytes(rec.org, rec.project, rec.op_id),
                rec.encode(),
            ));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    /// Decodes and inserts a single persisted row, incrementing [`Self::records_decoded`].
    pub fn load_row(&mut self, k: &[u8], v: &[u8]) -> Result<(), CommandError> {
        if v.len() > Self::MAX_VALUE_BYTES {
            return Err(CommandError::Oversized {
                kind: "workflow_value",
                len: v.len(),
                limit: Self::MAX_VALUE_BYTES,
            });
        }
        let Some(&tag) = k.first() else {
            return Err(CommandError::InvalidField("empty workflow key"));
        };
        match tag {
            KEY_ISSUE_GROUP => {
                let rec = IssueGroupRecord::decode(v)?;
                if k != IssueGroupRecord::key_bytes(rec.org, rec.project, rec.group_id).as_slice() {
                    return Err(CommandError::InvalidField("issue_group key mismatch"));
                }
                self.issue_groups
                    .insert((rec.org, rec.project, rec.group_id), rec);
            }
            KEY_ISSUE_GAP => {
                let rec = IssueGapRecord::decode(v)?;
                if k != IssueGapRecord::key_bytes(rec.org, rec.project, rec.group_id, rec.gap_seq)
                    .as_slice()
                {
                    return Err(CommandError::InvalidField("issue_gap key mismatch"));
                }
                self.issue_gaps
                    .insert((rec.org, rec.project, rec.group_id, rec.gap_seq), rec);
            }
            KEY_ISSUE_CMD => {
                let rec = IssueCmdRecord::decode(v)?;
                if k != IssueCmdRecord::key_bytes(rec.org, rec.project, rec.group_id, rec.cmd_id)
                    .as_slice()
                {
                    return Err(CommandError::InvalidField("issue_cmd key mismatch"));
                }
                self.issue_cmds
                    .insert((rec.org, rec.project, rec.group_id, rec.cmd_id), rec);
            }
            KEY_INCIDENT => {
                let rec = IncidentRecord::decode(v)?;
                if k != IncidentRecord::key_bytes(rec.org, rec.project, rec.incident_id).as_slice()
                {
                    return Err(CommandError::InvalidField("incident key mismatch"));
                }
                let key = (rec.org, rec.project, rec.incident_id);
                if !self.incidents.contains_key(&key) {
                    *self
                        .project_incident_counts
                        .entry((rec.org, rec.project))
                        .or_insert(0) += 1;
                }
                self.incidents.insert(key, rec);
            }
            KEY_INCIDENT_LATE_CMD => {
                let rec = IncidentLateCmdRecord::decode(v)?;
                if k != IncidentLateCmdRecord::key_bytes(
                    rec.org,
                    rec.project,
                    rec.incident_id,
                    rec.seq,
                )
                .as_slice()
                {
                    return Err(CommandError::InvalidField("incident_late_cmd key mismatch"));
                }
                self.incident_late_cmds
                    .insert((rec.org, rec.project, rec.incident_id, rec.seq), rec);
            }
            KEY_JOB_DEF => {
                let rec = JobDefRecord::decode(v)?;
                if k != JobDefRecord::key_bytes(rec.org, rec.project, rec.job_id).as_slice() {
                    return Err(CommandError::InvalidField("job_def key mismatch"));
                }
                self.job_defs
                    .insert((rec.org, rec.project, rec.job_id), rec);
            }
            KEY_JOB_RUN => {
                let rec = JobRunRecord::decode(v)?;
                if k != JobRunRecord::key_bytes(rec.org, rec.project, rec.job_id, rec.run_id)
                    .as_slice()
                {
                    return Err(CommandError::InvalidField("job_run key mismatch"));
                }
                self.job_runs
                    .insert((rec.org, rec.project, rec.job_id, rec.run_id), rec);
            }
            KEY_JOB_ATTEMPT => {
                let rec = JobAttemptRecord::decode(v)?;
                if k != JobAttemptRecord::key_bytes(
                    rec.org,
                    rec.project,
                    rec.job_id,
                    rec.run_id,
                    rec.attempt_id,
                )
                .as_slice()
                {
                    return Err(CommandError::InvalidField("job_attempt key mismatch"));
                }
                self.job_attempts.insert(
                    (rec.org, rec.project, rec.job_id, rec.run_id, rec.attempt_id),
                    rec,
                );
            }
            KEY_OUTBOX_INTENT => {
                let rec = OutboxIntentRecord::decode(v)?;
                if k != OutboxIntentRecord::key_bytes(rec.org, rec.intent_id).as_slice() {
                    return Err(CommandError::InvalidField("outbox_intent key mismatch"));
                }
                self.outbox_intents.insert((rec.org, rec.intent_id), rec);
            }
            KEY_RELEASE => {
                let rec = ReleaseRecord::decode(v)?;
                if k != ReleaseRecord::key_bytes(rec.org, rec.project, rec.release_id).as_slice() {
                    return Err(CommandError::InvalidField("release key mismatch"));
                }
                self.releases
                    .insert((rec.org, rec.project, rec.release_id), rec);
            }
            KEY_DEPLOY => {
                let rec = DeployRecord::decode(v)?;
                if k != DeployRecord::key_bytes(rec.org, rec.project, rec.deploy_id).as_slice() {
                    return Err(CommandError::InvalidField("deploy key mismatch"));
                }
                self.deploys
                    .insert((rec.org, rec.project, rec.deploy_id), rec);
            }
            KEY_GITLAB_LINK => {
                let rec = GitLabLinkRecord::decode(v)?;
                if k != GitLabLinkRecord::key_bytes(rec.org, rec.project, rec.link_id).as_slice() {
                    return Err(CommandError::InvalidField("gitlab_link key mismatch"));
                }
                self.gitlab_links
                    .insert((rec.org, rec.project, rec.link_id), rec);
            }
            KEY_EVENT_WEBHOOK => {
                let rec = EventWebhookRecord::decode(v)?;
                if k != EventWebhookRecord::key_bytes(rec.org, rec.project, rec.webhook_id)
                    .as_slice()
                {
                    return Err(CommandError::InvalidField("event_webhook key mismatch"));
                }
                self.event_webhooks
                    .insert((rec.org, rec.project, rec.webhook_id), rec);
            }
            KEY_NOTIFICATION_DEST => {
                let rec = NotificationDestinationRecord::decode(v)?;
                if k != NotificationDestinationRecord::key_bytes(rec.org, rec.dest_id).as_slice() {
                    return Err(CommandError::InvalidField("notification_dest key mismatch"));
                }
                self.notification_destinations
                    .insert((rec.org, rec.dest_id), rec);
            }
            KEY_ARTIFACT_REF => {
                let rec = ArtifactRefRecord::decode(v)?;
                if k != ArtifactRefRecord::key_bytes(rec.org, rec.project, rec.artifact_id)
                    .as_slice()
                {
                    return Err(CommandError::InvalidField("artifact_ref key mismatch"));
                }
                self.artifact_refs
                    .insert((rec.org, rec.project, rec.artifact_id), rec);
            }
            KEY_REPLAY_INDEX_HDR => {
                let rec = ReplayIndexHeader::decode(v)?;
                if k != ReplayIndexHeader::key_bytes(rec.org, rec.project, rec.replay_id).as_slice()
                {
                    return Err(CommandError::InvalidField("replay_index_hdr key mismatch"));
                }
                self.replay_headers
                    .insert((rec.org, rec.project, rec.replay_id), rec);
            }
            KEY_REPLAY_CHECKPOINT => {
                let rec = ReplayCheckpointRecord::decode(v)?;
                if k != ReplayCheckpointRecord::key_bytes(
                    rec.org,
                    rec.project,
                    rec.replay_id,
                    rec.seq,
                )
                .as_slice()
                {
                    return Err(CommandError::InvalidField("replay_checkpoint key mismatch"));
                }
                self.replay_checkpoints
                    .insert((rec.org, rec.project, rec.replay_id, rec.seq), rec);
            }
            KEY_LIFECYCLE_EVIDENCE => {
                let rec = LifecycleEvidenceRecord::decode(v)?;
                if k != LifecycleEvidenceRecord::key_bytes(rec.org, rec.project, rec.seq).as_slice()
                {
                    return Err(CommandError::InvalidField(
                        "lifecycle_evidence key mismatch",
                    ));
                }
                self.lifecycle_evidence
                    .insert((rec.org, rec.project, rec.seq), rec);
            }
            KEY_LIFECYCLE_BACKPRESSURE => {
                let rec = LifecycleBackpressureRecord::decode(v)?;
                if k != LifecycleBackpressureRecord::key_bytes(rec.org, rec.project).as_slice() {
                    return Err(CommandError::InvalidField(
                        "lifecycle_backpressure key mismatch",
                    ));
                }
                self.lifecycle_backpressure
                    .insert((rec.org, rec.project), rec);
            }
            KEY_ENTITY_DELETION => {
                let rec = EntityDeletionRecord::decode(v)?;
                if k != EntityDeletionRecord::key_bytes(rec.org, rec.project, rec.op_id).as_slice()
                {
                    return Err(CommandError::InvalidField("entity_deletion key mismatch"));
                }
                self.entity_deletions
                    .insert((rec.org, rec.project, rec.op_id), rec);
            }
            _ => return Err(CommandError::InvalidField("unknown workflow key tag")),
        }
        self.records_decoded = self.records_decoded.saturating_add(1);
        Ok(())
    }
}

impl LedgerTable for WorkflowLedger {
    const NAME: &'static str = "workflow_ledger";
    const MAX_KEY_BYTES: usize = 96;
    const MAX_VALUE_BYTES: usize = 8192;

    fn record_count(&self) -> usize {
        self.issue_groups.len()
            + self.issue_gaps.len()
            + self.issue_cmds.len()
            + self.incidents.len()
            + self.incident_late_cmds.len()
            + self.job_defs.len()
            + self.job_runs.len()
            + self.job_attempts.len()
            + self.outbox_intents.len()
            + self.releases.len()
            + self.deploys.len()
            + self.gitlab_links.len()
            + self.event_webhooks.len()
            + self.notification_destinations.len()
            + self.artifact_refs.len()
            + self.replay_headers.len()
            + self.replay_checkpoints.len()
            + self.lifecycle_evidence.len()
            + self.lifecycle_backpressure.len()
            + self.entity_deletions.len()
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn touched_keys(&self) -> usize {
        self.touched_keys
    }

    fn table_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(Self::NAME.as_bytes());
        let rows = self.iter_rows();
        h.update((rows.len() as u64).to_le_bytes());
        for (k, v) in rows {
            h.update((k.len() as u16).to_le_bytes());
            h.update(&k);
            h.update((v.len() as u32).to_le_bytes());
            h.update(&v);
        }
        h.finalize().into()
    }
}
