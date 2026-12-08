//! Closed control commands, read-record preconditions, wire codecs, and replicated entry envelopes
//! (`plan2` Task 2.17).
//!
//! Enforces:
//! * `C05-6`: closed command set, expected-version preconditions, command-ID identity, typed refusal
//!   of unknown commands and stale versions.
//! * `C05-20` (PR-9): layout-intent commands (`AddNode`, `RemoveNode`, `ReplaceNode`, `SetLayout`)
//!   with closed scopes, entity preconditions, and strict refusal of node-local filesystem paths.
//! * `O102-1`: instance-scope and login commands carry preconditions only on the records they read
//!   (refusing `Precondition::Global`).
//! * D86: strict record value size bounds checked before encoding and before apply.

use core::fmt;
use std::collections::BTreeSet;

use sp_auth::{Permission, SourceName};
use sp_model::{
    Cause, Cursor, Fault, Id, InvalidReason, ROUTE_SLOTS, RouteSlot, SIGNALS, Signal, Stage, sha256,
};
use sp_storage::entry::EntityKind;
use sp_storage::erase_voter::VoterErasureAck;
use sp_storage::reservation::{CancelEvidence, CancelEvidenceOutcome};

use crate::audit::{AuditAction, MAX_AUDIT_REASON_BYTES};
use crate::erase::{
    ControlErasureMode, ErasureReceipt, LegalHoldRecord, MAX_COVERAGE_DISKS, VoterDiskId,
};
use crate::fence::{MAX_SAGA_SLOTS, SagaKind};
use crate::layout::{GroupKind, Incarnation, NodeId, NodeRecord};
use crate::registry::{
    Ed25519SigningMeta, LogTemplateSpec, MAX_ALLOWED_ORIGINS, MAX_ELEVATION_LIFETIME_NS,
    MAX_ELEVATION_ORGS, MAX_KEY_ID_BYTES, MAX_NAME_BYTES, MAX_ORIGIN_BYTES,
    MAX_PASSWORD_HASH_BYTES, MAX_RECOVERY_CODES, MAX_TEAM_MEMBERS, MAX_TEAM_PROJECTS,
    MAX_TEMPLATES, MAX_TOKEN_PROJECTS, MAX_TOTP_ENVELOPE_BYTES, RestrictedRawPolicySpec,
    RetentionKind, SourceClassPolicy, SourceKind, decode_id_set, decode_permissions, encode_id_set,
    encode_permissions, validate_https_origin, validate_retention_override,
    validate_typed_policy_spec,
};
use crate::reserve::{CancelPhase, CanonicalSeriesId, MAX_RESERVATION_SERIES_IDS, QuotaTarget};
use crate::rules_ledger::{
    ConditionStatus, MAX_CONDITION_STATE_PAYLOAD_BYTES, MAX_RULE_ANNOTATIONS, MAX_RULE_EXPR_BYTES,
    MAX_RULE_LABELS, MAX_RULE_NAME_BYTES, MAX_RULE_OUTBOX_INTENTS, MAX_RULE_PROFILE_BYTES,
    MAX_SAVED_VIEW_EXPR_BYTES, MAX_SAVED_VIEW_NAME_BYTES, RuleDefinition, RuleKind,
    RuleOutboxIntent, SavedViewRecord, decode_kv_pairs, encode_kv_pairs,
};
use crate::workflow_ledger::{
    EntityVoterAck, IncidentStatus, IssueActionKind, IssueStatus, JobAttemptState,
    JobOverlapPolicy, JobRunState, MAX_ARTIFACT_FRAGMENT_BYTES, MAX_PARENT_RELEASES,
    MAX_REPLAY_CHECKPOINTS, MAX_WORKFLOW_NAME_BYTES, MAX_WORKFLOW_REASON_BYTES,
    MAX_WORKFLOW_SHORT_BYTES, MAX_WORKFLOW_TITLE_BYTES, MAX_WORKFLOW_URL_BYTES,
    NotificationChannelKind, OutboxDeliveryOutcome, OutboxIntentSpec,
};

/// Magic prefix of an encoded [`Command`] (`"SPCC"`).
pub const CONTROL_COMMAND_MAGIC: [u8; 4] = *b"SPCC";

/// Magic prefix of an encoded [`ControlEntry`] (`"SPCE"`).
pub const CONTROL_ENTRY_MAGIC: [u8; 4] = *b"SPCE";

/// Wire format version for control commands and entries.
pub const CONTROL_WIRE_VERSION: u16 = 1;

/// Maximum encoded size of a single replicated [`ControlEntry`] (16 KiB, well below `MAX_ENTRY`).
pub const MAX_CONTROL_ENTRY_BYTES: usize = 16 * 1024;

/// Maximum byte length of a `BookLedger` record value (D86).
pub const MAX_BOOK_VALUE_BYTES: usize = 1024;

/// Maximum byte length of an `InstanceLedger` record key (D86).
pub const MAX_INSTANCE_KEY_BYTES: usize = 128;

/// Maximum byte length of an `InstanceLedger` record value (D86).
pub const MAX_INSTANCE_VALUE_BYTES: usize = 512;

/// Maximum number of records named in a single [`Precondition::Records`] list.
pub const MAX_PRECONDITION_RECORDS: usize = 32;

/// Maximum number of affected record keys returned in [`CommandResult::affected`].
pub const MAX_AFFECTED_KEYS: usize = 8;

/// Maximum UTF-8 byte length of a node failure domain or storage identity string.
pub const MAX_NODE_LABEL_BYTES: usize = 128;

/// Typed errors produced while validating, encoding, or decoding control commands and entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandError {
    BadMagic,
    UnknownVersion(u16),
    UnknownCommand(u16),
    UnknownPrecondition(u8),
    UnknownScope(u8),
    UnknownRecordKey(u8),
    Truncated,
    TrailingBytes,
    Oversized {
        kind: &'static str,
        len: usize,
        limit: usize,
    },
    InvalidField(&'static str),
    ScopeMismatch,
    LocalPathForbidden(&'static str),
    GlobalPreconditionForbidden,
}

impl CommandError {
    /// Classifies this validation/decode error into a typed [`Cause`] (`C05-6`).
    pub fn to_cause(&self) -> Cause {
        match self {
            CommandError::Oversized { .. } => Cause::TooLarge,
            CommandError::ScopeMismatch => Cause::Forbidden,
            _ => Cause::Invalid(InvalidReason::Batch),
        }
    }

    /// Classifies this validation/decode error into a non-retryable [`Fault`] at
    /// [`Stage::NotCommitted`] (`C05-6`).
    pub fn to_fault(&self) -> Fault {
        Fault::at(Stage::NotCommitted, self.to_cause())
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "invalid control command magic"),
            Self::UnknownVersion(v) => write!(f, "unknown control wire version {v}"),
            Self::UnknownCommand(tag) => write!(f, "unknown control command tag 0x{tag:04x}"),
            Self::UnknownPrecondition(tag) => write!(f, "unknown precondition tag {tag}"),
            Self::UnknownScope(tag) => write!(f, "unknown command scope tag {tag}"),
            Self::UnknownRecordKey(tag) => write!(f, "unknown record key tag {tag}"),
            Self::Truncated => write!(f, "truncated control command encoding"),
            Self::TrailingBytes => write!(f, "trailing bytes after control command"),
            Self::Oversized { kind, len, limit } => {
                write!(f, "control {kind} length {len} exceeds limit {limit}")
            }
            Self::InvalidField(why) => write!(f, "invalid control command field: {why}"),
            Self::ScopeMismatch => write!(f, "command scope does not authorize target body"),
            Self::LocalPathForbidden(field) => {
                write!(
                    f,
                    "node-local filesystem path forbidden in replicated layout field `{field}` (C05-20)"
                )
            }
            Self::GlobalPreconditionForbidden => {
                write!(
                    f,
                    "instance-scope and login commands must precondition only on read records, never Global (O102-1)"
                )
            }
        }
    }
}

impl std::error::Error for CommandError {}

/// Typed per-record key across control ledger tables, used for read-record preconditions and
/// affected-key reporting.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKey {
    Book {
        org: Id,
        book_id: Id,
    },
    InstanceRecord {
        key: String,
    },
    LoginSession {
        principal: Id,
        session_id: Id,
    },
    Node {
        node_id: NodeId,
    },
    GroupLayout {
        group: GroupKind,
    },
    OrgAuthority {
        org: Id,
    },
    ProjectAuthority {
        org: Id,
        project: Id,
    },
    Admission {
        reservation_id: Id,
    },
    Settlement {
        window_id: u64,
        scope: Id,
    },
    Quota {
        target: QuotaTarget,
    },
    SourcePolicy {
        org: Id,
        project: Id,
        source: Id,
    },
    Saga {
        operation_id: Id,
    },
    Audit {
        seq: u64,
    },
    GroupEffectHwm {
        group: Id,
    },
    Plan {
        org: Id,
        plan_id: Id,
    },
    Evaluation {
        org: Id,
        rule_id: Id,
        eval_at_ns: i64,
    },
    ErasureOp {
        op_id: Id,
        coverage_epoch: u64,
    },
    LegalHold {
        hold_id: Id,
    },
    Bootstrap,
    RegistryOrg {
        org: Id,
    },
    RegistryProject {
        org: Id,
        project: Id,
    },
    RegistryTeam {
        org: Id,
        team: Id,
    },
    RegistryUser {
        user: Id,
    },
    RegistryMembership {
        org: Id,
        user: Id,
    },
    RegistryRoleGrant {
        org: Id,
        project: Id,
        principal: Id,
    },
    RegistryTotp {
        principal: Id,
    },
    RegistryApiToken {
        org: Id,
        token_id: Id,
    },
    RegistryElevation {
        elevation_id: Id,
    },
    RegistrySource {
        org: Id,
        project: Id,
        source: Id,
    },
    RegistryTypedPolicy {
        org: Id,
        project: Id,
        source: Id,
    },
    RegistryRestrictedReader {
        org: Id,
        project: Id,
        source: Id,
        principal: Id,
    },
    RegistryRetention {
        org: Id,
        project: Option<Id>,
        kind: RetentionKind,
    },
    RuleDef {
        org: Id,
        project: Id,
        rule_id: Id,
    },
    RuleEvalFence {
        org: Id,
        project: Id,
        rule_id: Id,
        rule_version: u64,
        eval_at_ns: i64,
    },
    ConditionState {
        org: Id,
        project: Id,
        rule_id: Id,
    },
    SavedView {
        org: Id,
        project: Id,
        view_id: Id,
    },
    IssueGroup {
        org: Id,
        project: Id,
        group_id: Id,
    },
    IssueGap {
        org: Id,
        project: Id,
        group_id: Id,
        gap_seq: u64,
    },
    IssueCmd {
        org: Id,
        project: Id,
        group_id: Id,
        cmd_id: Id,
    },
    Incident {
        org: Id,
        project: Id,
        incident_id: Id,
    },
    IncidentLateCmd {
        org: Id,
        project: Id,
        incident_id: Id,
        seq: u64,
    },
    JobDef {
        org: Id,
        project: Id,
        job_id: Id,
    },
    JobRun {
        org: Id,
        project: Id,
        job_id: Id,
        run_id: Id,
    },
    JobAttempt {
        org: Id,
        project: Id,
        job_id: Id,
        run_id: Id,
        attempt_id: Id,
    },
    OutboxIntent {
        org: Id,
        intent_id: Id,
    },
    Release {
        org: Id,
        project: Id,
        release_id: Id,
    },
    Deploy {
        org: Id,
        project: Id,
        deploy_id: Id,
    },
    GitLabLink {
        org: Id,
        project: Id,
        link_id: Id,
    },
    EventWebhook {
        org: Id,
        project: Id,
        webhook_id: Id,
    },
    NotificationDest {
        org: Id,
        dest_id: Id,
    },
    ArtifactRef {
        org: Id,
        project: Id,
        artifact_id: Id,
    },
    ReplayIndex {
        org: Id,
        project: Id,
        replay_id: Id,
    },
    LifecycleEvidence {
        org: Id,
        project: Id,
        seq: u64,
    },
    EntityDeletion {
        org: Id,
        project: Id,
        op_id: Id,
    },
}

impl RecordKey {
    pub fn validate(&self) -> Result<(), CommandError> {
        if let RecordKey::InstanceRecord { key } = self {
            if key.is_empty() {
                return Err(CommandError::InvalidField("empty instance_key"));
            }
            if key.len() > MAX_INSTANCE_KEY_BYTES {
                return Err(CommandError::Oversized {
                    kind: "instance_key",
                    len: key.len(),
                    limit: MAX_INSTANCE_KEY_BYTES,
                });
            }
        }
        Ok(())
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CommandError> {
        match self {
            RecordKey::Book { org, book_id } => {
                out.push(1);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(book_id.as_bytes());
            }
            RecordKey::InstanceRecord { key } => {
                if key.is_empty() || key.len() > MAX_INSTANCE_KEY_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "instance_key",
                        len: key.len(),
                        limit: MAX_INSTANCE_KEY_BYTES,
                    });
                }
                out.push(2);
                push_str(out, key);
            }
            RecordKey::LoginSession {
                principal,
                session_id,
            } => {
                out.push(3);
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(session_id.as_bytes());
            }
            RecordKey::Node { node_id } => {
                out.push(4);
                out.extend_from_slice(&node_id.to_le_bytes());
            }
            RecordKey::GroupLayout { group } => {
                out.push(5);
                encode_group_kind(out, *group);
            }
            RecordKey::OrgAuthority { org } => {
                out.push(6);
                out.extend_from_slice(org.as_bytes());
            }
            RecordKey::ProjectAuthority { org, project } => {
                out.push(7);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
            }
            RecordKey::Admission { reservation_id } => {
                out.push(8);
                out.extend_from_slice(reservation_id.as_bytes());
            }
            RecordKey::Settlement { window_id, scope } => {
                out.push(9);
                out.extend_from_slice(&window_id.to_le_bytes());
                out.extend_from_slice(scope.as_bytes());
            }
            RecordKey::Quota { target } => {
                out.push(10);
                target.encode(out);
            }
            RecordKey::SourcePolicy {
                org,
                project,
                source,
            } => {
                out.push(11);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
            }
            RecordKey::Saga { operation_id } => {
                out.push(12);
                out.extend_from_slice(operation_id.as_bytes());
            }
            RecordKey::Audit { seq } => {
                out.push(13);
                out.extend_from_slice(&seq.to_le_bytes());
            }
            RecordKey::GroupEffectHwm { group } => {
                out.push(14);
                out.extend_from_slice(group.as_bytes());
            }
            RecordKey::Plan { org, plan_id } => {
                out.push(15);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(plan_id.as_bytes());
            }
            RecordKey::Evaluation {
                org,
                rule_id,
                eval_at_ns,
            } => {
                out.push(16);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(rule_id.as_bytes());
                out.extend_from_slice(&eval_at_ns.to_le_bytes());
            }
            RecordKey::ErasureOp {
                op_id,
                coverage_epoch,
            } => {
                out.push(17);
                out.extend_from_slice(op_id.as_bytes());
                out.extend_from_slice(&coverage_epoch.to_le_bytes());
            }
            RecordKey::LegalHold { hold_id } => {
                out.push(18);
                out.extend_from_slice(hold_id.as_bytes());
            }
            RecordKey::Bootstrap => {
                out.push(19);
            }
            RecordKey::RegistryOrg { org } => {
                out.push(20);
                out.extend_from_slice(org.as_bytes());
            }
            RecordKey::RegistryProject { org, project } => {
                out.push(21);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
            }
            RecordKey::RegistryTeam { org, team } => {
                out.push(22);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(team.as_bytes());
            }
            RecordKey::RegistryUser { user } => {
                out.push(23);
                out.extend_from_slice(user.as_bytes());
            }
            RecordKey::RegistryMembership { org, user } => {
                out.push(24);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(user.as_bytes());
            }
            RecordKey::RegistryRoleGrant {
                org,
                project,
                principal,
            } => {
                out.push(25);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(principal.as_bytes());
            }
            RecordKey::RegistryTotp { principal } => {
                out.push(26);
                out.extend_from_slice(principal.as_bytes());
            }
            RecordKey::RegistryApiToken { org, token_id } => {
                out.push(27);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(token_id.as_bytes());
            }
            RecordKey::RegistryElevation { elevation_id } => {
                out.push(28);
                out.extend_from_slice(elevation_id.as_bytes());
            }
            RecordKey::RegistrySource {
                org,
                project,
                source,
            } => {
                out.push(29);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
            }
            RecordKey::RegistryTypedPolicy {
                org,
                project,
                source,
            } => {
                out.push(30);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
            }
            RecordKey::RegistryRestrictedReader {
                org,
                project,
                source,
                principal,
            } => {
                out.push(31);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
                out.extend_from_slice(principal.as_bytes());
            }
            RecordKey::RegistryRetention { org, project, kind } => {
                out.push(32);
                out.extend_from_slice(org.as_bytes());
                match project {
                    None => out.push(0),
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.as_bytes());
                    }
                }
                kind.encode(out);
            }
            RecordKey::RuleDef {
                org,
                project,
                rule_id,
            } => {
                out.push(33);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(rule_id.as_bytes());
            }
            RecordKey::RuleEvalFence {
                org,
                project,
                rule_id,
                rule_version,
                eval_at_ns,
            } => {
                out.push(34);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(rule_id.as_bytes());
                out.extend_from_slice(&rule_version.to_le_bytes());
                out.extend_from_slice(&eval_at_ns.to_le_bytes());
            }
            RecordKey::ConditionState {
                org,
                project,
                rule_id,
            } => {
                out.push(35);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(rule_id.as_bytes());
            }
            RecordKey::SavedView {
                org,
                project,
                view_id,
            } => {
                out.push(36);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(view_id.as_bytes());
            }
            RecordKey::IssueGroup {
                org,
                project,
                group_id,
            } => {
                out.push(37);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(group_id.as_bytes());
            }
            RecordKey::IssueGap {
                org,
                project,
                group_id,
                gap_seq,
            } => {
                out.push(38);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(group_id.as_bytes());
                out.extend_from_slice(&gap_seq.to_le_bytes());
            }
            RecordKey::IssueCmd {
                org,
                project,
                group_id,
                cmd_id,
            } => {
                out.push(39);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(group_id.as_bytes());
                out.extend_from_slice(cmd_id.as_bytes());
            }
            RecordKey::Incident {
                org,
                project,
                incident_id,
            } => {
                out.push(40);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(incident_id.as_bytes());
            }
            RecordKey::IncidentLateCmd {
                org,
                project,
                incident_id,
                seq,
            } => {
                out.push(41);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(incident_id.as_bytes());
                out.extend_from_slice(&seq.to_le_bytes());
            }
            RecordKey::JobDef {
                org,
                project,
                job_id,
            } => {
                out.push(42);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(job_id.as_bytes());
            }
            RecordKey::JobRun {
                org,
                project,
                job_id,
                run_id,
            } => {
                out.push(43);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(job_id.as_bytes());
                out.extend_from_slice(run_id.as_bytes());
            }
            RecordKey::JobAttempt {
                org,
                project,
                job_id,
                run_id,
                attempt_id,
            } => {
                out.push(44);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(job_id.as_bytes());
                out.extend_from_slice(run_id.as_bytes());
                out.extend_from_slice(attempt_id.as_bytes());
            }
            RecordKey::OutboxIntent { org, intent_id } => {
                out.push(45);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(intent_id.as_bytes());
            }
            RecordKey::Release {
                org,
                project,
                release_id,
            } => {
                out.push(46);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(release_id.as_bytes());
            }
            RecordKey::Deploy {
                org,
                project,
                deploy_id,
            } => {
                out.push(47);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(deploy_id.as_bytes());
            }
            RecordKey::GitLabLink {
                org,
                project,
                link_id,
            } => {
                out.push(48);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(link_id.as_bytes());
            }
            RecordKey::EventWebhook {
                org,
                project,
                webhook_id,
            } => {
                out.push(49);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(webhook_id.as_bytes());
            }
            RecordKey::NotificationDest { org, dest_id } => {
                out.push(50);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(dest_id.as_bytes());
            }
            RecordKey::ArtifactRef {
                org,
                project,
                artifact_id,
            } => {
                out.push(51);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(artifact_id.as_bytes());
            }
            RecordKey::ReplayIndex {
                org,
                project,
                replay_id,
            } => {
                out.push(52);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(replay_id.as_bytes());
            }
            RecordKey::LifecycleEvidence { org, project, seq } => {
                out.push(53);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(&seq.to_le_bytes());
            }
            RecordKey::EntityDeletion {
                org,
                project,
                op_id,
            } => {
                out.push(54);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(op_id.as_bytes());
            }
        }
        Ok(())
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<RecordKey, CommandError> {
        let tag = read_u8(src, pos)?;
        match tag {
            1 => Ok(RecordKey::Book {
                org: read_id(src, pos)?,
                book_id: read_id(src, pos)?,
            }),
            2 => {
                let key = read_str(src, pos, MAX_INSTANCE_KEY_BYTES, "instance_key")?;
                if key.is_empty() {
                    return Err(CommandError::InvalidField("empty instance_key"));
                }
                Ok(RecordKey::InstanceRecord { key })
            }
            3 => Ok(RecordKey::LoginSession {
                principal: read_id(src, pos)?,
                session_id: read_id(src, pos)?,
            }),
            4 => Ok(RecordKey::Node {
                node_id: read_u64(src, pos)?,
            }),
            5 => Ok(RecordKey::GroupLayout {
                group: decode_group_kind(src, pos)?,
            }),
            6 => Ok(RecordKey::OrgAuthority {
                org: read_id(src, pos)?,
            }),
            7 => Ok(RecordKey::ProjectAuthority {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
            }),
            8 => Ok(RecordKey::Admission {
                reservation_id: read_id(src, pos)?,
            }),
            9 => Ok(RecordKey::Settlement {
                window_id: read_u64(src, pos)?,
                scope: read_id(src, pos)?,
            }),
            10 => Ok(RecordKey::Quota {
                target: QuotaTarget::decode(src, pos)?,
            }),
            11 => Ok(RecordKey::SourcePolicy {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source: read_id(src, pos)?,
            }),
            12 => Ok(RecordKey::Saga {
                operation_id: read_id(src, pos)?,
            }),
            13 => Ok(RecordKey::Audit {
                seq: read_u64(src, pos)?,
            }),
            14 => Ok(RecordKey::GroupEffectHwm {
                group: read_id(src, pos)?,
            }),
            15 => Ok(RecordKey::Plan {
                org: read_id(src, pos)?,
                plan_id: read_id(src, pos)?,
            }),
            16 => Ok(RecordKey::Evaluation {
                org: read_id(src, pos)?,
                rule_id: read_id(src, pos)?,
                eval_at_ns: read_i64(src, pos)?,
            }),
            17 => Ok(RecordKey::ErasureOp {
                op_id: read_id(src, pos)?,
                coverage_epoch: read_u64(src, pos)?,
            }),
            18 => Ok(RecordKey::LegalHold {
                hold_id: read_id(src, pos)?,
            }),
            19 => Ok(RecordKey::Bootstrap),
            20 => Ok(RecordKey::RegistryOrg {
                org: read_id(src, pos)?,
            }),
            21 => Ok(RecordKey::RegistryProject {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
            }),
            22 => Ok(RecordKey::RegistryTeam {
                org: read_id(src, pos)?,
                team: read_id(src, pos)?,
            }),
            23 => Ok(RecordKey::RegistryUser {
                user: read_id(src, pos)?,
            }),
            24 => Ok(RecordKey::RegistryMembership {
                org: read_id(src, pos)?,
                user: read_id(src, pos)?,
            }),
            25 => Ok(RecordKey::RegistryRoleGrant {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                principal: read_id(src, pos)?,
            }),
            26 => Ok(RecordKey::RegistryTotp {
                principal: read_id(src, pos)?,
            }),
            27 => Ok(RecordKey::RegistryApiToken {
                org: read_id(src, pos)?,
                token_id: read_id(src, pos)?,
            }),
            28 => Ok(RecordKey::RegistryElevation {
                elevation_id: read_id(src, pos)?,
            }),
            29 => Ok(RecordKey::RegistrySource {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source: read_id(src, pos)?,
            }),
            30 => Ok(RecordKey::RegistryTypedPolicy {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source: read_id(src, pos)?,
            }),
            31 => Ok(RecordKey::RegistryRestrictedReader {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source: read_id(src, pos)?,
                principal: read_id(src, pos)?,
            }),
            32 => {
                let org = read_id(src, pos)?;
                let project = if read_bool(src, pos)? {
                    Some(read_id(src, pos)?)
                } else {
                    None
                };
                let kind = RetentionKind::decode(src, pos)?;
                Ok(RecordKey::RegistryRetention { org, project, kind })
            }
            33 => Ok(RecordKey::RuleDef {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                rule_id: read_id(src, pos)?,
            }),
            34 => Ok(RecordKey::RuleEvalFence {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                rule_id: read_id(src, pos)?,
                rule_version: read_u64(src, pos)?,
                eval_at_ns: read_i64(src, pos)?,
            }),
            35 => Ok(RecordKey::ConditionState {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                rule_id: read_id(src, pos)?,
            }),
            36 => Ok(RecordKey::SavedView {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                view_id: read_id(src, pos)?,
            }),
            37 => Ok(RecordKey::IssueGroup {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                group_id: read_id(src, pos)?,
            }),
            38 => Ok(RecordKey::IssueGap {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                group_id: read_id(src, pos)?,
                gap_seq: read_u64(src, pos)?,
            }),
            39 => Ok(RecordKey::IssueCmd {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                group_id: read_id(src, pos)?,
                cmd_id: read_id(src, pos)?,
            }),
            40 => Ok(RecordKey::Incident {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                incident_id: read_id(src, pos)?,
            }),
            41 => Ok(RecordKey::IncidentLateCmd {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                incident_id: read_id(src, pos)?,
                seq: read_u64(src, pos)?,
            }),
            42 => Ok(RecordKey::JobDef {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                job_id: read_id(src, pos)?,
            }),
            43 => Ok(RecordKey::JobRun {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                job_id: read_id(src, pos)?,
                run_id: read_id(src, pos)?,
            }),
            44 => Ok(RecordKey::JobAttempt {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                job_id: read_id(src, pos)?,
                run_id: read_id(src, pos)?,
                attempt_id: read_id(src, pos)?,
            }),
            45 => Ok(RecordKey::OutboxIntent {
                org: read_id(src, pos)?,
                intent_id: read_id(src, pos)?,
            }),
            46 => Ok(RecordKey::Release {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                release_id: read_id(src, pos)?,
            }),
            47 => Ok(RecordKey::Deploy {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                deploy_id: read_id(src, pos)?,
            }),
            48 => Ok(RecordKey::GitLabLink {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                link_id: read_id(src, pos)?,
            }),
            49 => Ok(RecordKey::EventWebhook {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                webhook_id: read_id(src, pos)?,
            }),
            50 => Ok(RecordKey::NotificationDest {
                org: read_id(src, pos)?,
                dest_id: read_id(src, pos)?,
            }),
            51 => Ok(RecordKey::ArtifactRef {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                artifact_id: read_id(src, pos)?,
            }),
            52 => Ok(RecordKey::ReplayIndex {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                replay_id: read_id(src, pos)?,
            }),
            53 => Ok(RecordKey::LifecycleEvidence {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                seq: read_u64(src, pos)?,
            }),
            54 => Ok(RecordKey::EntityDeletion {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                op_id: read_id(src, pos)?,
            }),
            other => Err(CommandError::UnknownRecordKey(other)),
        }
    }
}

/// Optimistic concurrency precondition checked inside deterministic control apply (`plan2` Task 2.17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Precondition {
    /// No version precondition.
    None,
    /// Expects a single record key to be at exact version `v` (`0` = absent).
    Version(RecordKey, u64),
    /// Expects every named read record key to be at its exact expected version (`O102-1`, `C05-18`).
    Records(Vec<(RecordKey, u64)>),
    /// Expects the global control revision to equal `revision` (e.g. scope deletion `O82-1`).
    Global(u64),
}

impl Precondition {
    pub fn validate(&self) -> Result<(), CommandError> {
        match self {
            Precondition::None | Precondition::Global(_) => Ok(()),
            Precondition::Version(k, _) => k.validate(),
            Precondition::Records(items) => {
                if items.len() > MAX_PRECONDITION_RECORDS {
                    return Err(CommandError::Oversized {
                        kind: "precondition_records",
                        len: items.len(),
                        limit: MAX_PRECONDITION_RECORDS,
                    });
                }
                for (k, _) in items {
                    k.validate()?;
                }
                Ok(())
            }
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CommandError> {
        match self {
            Precondition::None => out.push(0),
            Precondition::Version(k, v) => {
                out.push(1);
                k.encode(out)?;
                out.extend_from_slice(&v.to_le_bytes());
            }
            Precondition::Records(items) => {
                if items.len() > MAX_PRECONDITION_RECORDS {
                    return Err(CommandError::Oversized {
                        kind: "precondition_records",
                        len: items.len(),
                        limit: MAX_PRECONDITION_RECORDS,
                    });
                }
                out.push(2);
                out.extend_from_slice(&(items.len() as u16).to_le_bytes());
                for (k, v) in items {
                    k.encode(out)?;
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            Precondition::Global(rev) => {
                out.push(3);
                out.extend_from_slice(&rev.to_le_bytes());
            }
        }
        Ok(())
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<Precondition, CommandError> {
        let tag = read_u8(src, pos)?;
        match tag {
            0 => Ok(Precondition::None),
            1 => {
                let k = RecordKey::decode(src, pos)?;
                let v = read_u64(src, pos)?;
                Ok(Precondition::Version(k, v))
            }
            2 => {
                let count = read_u16(src, pos)? as usize;
                if count > MAX_PRECONDITION_RECORDS {
                    return Err(CommandError::Oversized {
                        kind: "precondition_records",
                        len: count,
                        limit: MAX_PRECONDITION_RECORDS,
                    });
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let k = RecordKey::decode(src, pos)?;
                    let v = read_u64(src, pos)?;
                    items.push((k, v));
                }
                Ok(Precondition::Records(items))
            }
            3 => Ok(Precondition::Global(read_u64(src, pos)?)),
            other => Err(CommandError::UnknownPrecondition(other)),
        }
    }
}

/// Closed authority scope under which a control [`Command`] executes (`C05-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommandScope {
    InstanceAdmin,
    OrgScoped {
        org: Id,
    },
    LoginScoped {
        principal: Id,
    },
    ClusterLayout,
    /// Authenticated voter principal bound to its own Raft/voter ID (prevents ack forgery, `O43-2`).
    VoterSelf {
        voter: u64,
    },
}

impl CommandScope {
    fn encode(self, out: &mut Vec<u8>) {
        match self {
            CommandScope::InstanceAdmin => out.push(1),
            CommandScope::OrgScoped { org } => {
                out.push(2);
                out.extend_from_slice(org.as_bytes());
            }
            CommandScope::LoginScoped { principal } => {
                out.push(3);
                out.extend_from_slice(principal.as_bytes());
            }
            CommandScope::ClusterLayout => out.push(4),
            CommandScope::VoterSelf { voter } => {
                out.push(5);
                out.extend_from_slice(&voter.to_le_bytes());
            }
        }
    }

    fn decode(src: &[u8], pos: &mut usize) -> Result<CommandScope, CommandError> {
        match read_u8(src, pos)? {
            1 => Ok(CommandScope::InstanceAdmin),
            2 => Ok(CommandScope::OrgScoped {
                org: read_id(src, pos)?,
            }),
            3 => Ok(CommandScope::LoginScoped {
                principal: read_id(src, pos)?,
            }),
            4 => Ok(CommandScope::ClusterLayout),
            5 => {
                let voter = read_u64(src, pos)?;
                if voter == 0 {
                    return Err(CommandError::InvalidField("voter_scope"));
                }
                Ok(CommandScope::VoterSelf { voter })
            }
            other => Err(CommandError::UnknownScope(other)),
        }
    }
}

/// Closed set of deterministic control command bodies (`plan2` Task 2.17, `C05-6`, `C05-20`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    // PR-9 layout-intent commands (C05-20)
    AddNode(NodeRecord),
    RemoveNode {
        node_id: NodeId,
    },
    ReplaceNode {
        node_id: NodeId,
        new_incarnation: Incarnation,
        storage_identity: String,
        failure_domain: String,
    },
    SetLayout {
        group: GroupKind,
        voters: Vec<NodeId>,
    },

    // PR-5 authority view commands (D4-8)
    AdvancePolicyEpoch {
        org: Id,
        new_epoch: u64,
    },
    SetClosingOrg {
        org: Id,
        closing: bool,
    },
    SetClosingProject {
        org: Id,
        project: Id,
        closing: bool,
    },
    RecordAuthorityBarrier {
        org: Id,
        project: Option<Id>,
        barrier_epoch: u64,
        tombstone: bool,
    },

    // Generic per-record book fixture (O84-1, I-ctl-1)
    PutBookRecord {
        org: Id,
        book_id: Id,
        value: Vec<u8>,
    },
    DeleteBookRecord {
        org: Id,
        book_id: Id,
    },

    // Instance-scope and login commands (O102-1)
    PutInstanceRecord {
        key: String,
        value: Vec<u8>,
    },
    RecordLogin {
        principal: Id,
        session_id: Id,
        expires_at_ns: i64,
        state_tag: u8,
    },

    // Named per-record ledger table commands (AdmissionLedger, SettlementLedger; Task 2.18 extends)
    PutAdmissionRecord {
        reservation_id: Id,
        org: Id,
        project: Id,
        slot: u16,
        policy_epoch: u64,
        bytes: u64,
        series: u32,
        state: u8,
    },
    PutSettlementWindow {
        window_id: u64,
        scope: Id,
        admitted_bytes: u64,
        settled_bytes: u64,
        record_count: u64,
    },

    // Task 2.18 commands: reservations, quotas, policy, barrier saga, scope deletion, audit, cost
    ReserveAdmission {
        reservation_id: Id,
        org: Id,
        project: Id,
        source: Id,
        batch_id: Id,
        batch_hash: [u8; 32],
        slot: u16,
        policy_epoch: u64,
        admitted_bytes: u64,
        new_canonical_series_ids: Vec<CanonicalSeriesId>,
        new_fields_count: u32,
    },
    FinalizeAdmission {
        group: Id,
        slot: u16,
        index: u64,
        reservation_id: Id,
        batch_id: Id,
        org: Id,
    },
    /// PR-9 `CancelReservation` (`C05-21`, `C12-14`): closed scope, command-ID idempotent, per-object precondition.
    CancelReservation {
        reservation_id: Id,
        org: Id,
        phase: CancelPhase,
    },
    /// PR-9 `SetQuota` (`C05-21`, `C12-3`, `C12-16`): audited, per-object precondition on quota object.
    SetQuota {
        target: QuotaTarget,
        byte_cap: u64,
        series_cap: u64,
        field_cap: u64,
        principal: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    /// Policy epoch advance + cap tightening + optional fenced source-policy saga (`C12-3`, `C12-12`, `C12-16`, `P-ingest-12`, `O82-1`).
    PolicyChange {
        org: Id,
        project: Id,
        source: Id,
        policy_revision: u64,
        policy_hash: [u8; 32],
        tier: u8,
        byte_cap: u64,
        series_cap: u64,
        field_cap: u64,
        operation_id: Option<Id>,
        target_slots: Vec<u16>,
    },
    /// Starts a durable barrier saga (`C12-1`, `C12-12`, `D6-14`).
    BeginFence {
        operation_id: Id,
        kind: SagaKind,
        org: Id,
        project: Option<Id>,
        source: Option<Id>,
        target_slots: Vec<u16>,
    },
    /// PR-9 `RecordBarrier` (`C05-21`, `C12-1`): records exact slot barrier cursor, per-object precondition.
    RecordBarrier {
        operation_id: Id,
        org: Id,
        slot: u16,
        barrier_index: u64,
    },
    /// Completes a barrier saga iff every target slot recorded its barrier (`C12-1`, `C12-9`).
    CompleteFence {
        operation_id: Id,
        org: Id,
    },
    /// Scope deletion (`O82-1`, `C12-1`): STRICTLY requires `Precondition::Global(_)`.
    DeleteScope {
        operation_id: Id,
        org: Id,
        project: Option<Id>,
        target_slots: Vec<u16>,
    },
    /// Append-only per-record audit delta (`O49-1`).
    Audit {
        audit_id: Id,
        principal: Id,
        org: Id,
        action: AuditAction,
        target_id: Id,
        policy_epoch: u64,
        outcome_code: u8,
        request_id: Id,
        reason: String,
    },
    /// Per-window settlement accumulation (`O46-1`, `I-ctl-3`): cost grows per window, not per command.
    SettleWindow {
        window_id: u64,
        scope: Id,
        add_admitted_bytes: u64,
        add_settled_bytes: u64,
        add_record_count: u64,
    },
    /// Per-record plan commit (`I-ctl-3`, `O85-1`).
    PutPlanRecord {
        org: Id,
        plan_id: Id,
        payload_hash: [u8; 32],
        cost_units: u64,
    },
    /// Per-record rule evaluation commit (`I-ctl-3`, `O85-1`).
    PutEvaluationRecord {
        org: Id,
        rule_id: Id,
        eval_at_ns: i64,
        state_tag: u8,
        value_bits: u64,
    },

    // Task 2.21 commands: coordinated erasure across voters (`O110-8`..`O110-22`, `O44-1`, `O43-1`,
    // `O43-2`, `O41-1`, `O74-1`, `O74-2`).
    BeginErasureOp {
        op_id: Id,
        coverage_epoch: u64,
        group: Id,
        mode: ControlErasureMode,
        deny_fence_index: u64,
        deny_epoch: u64,
        initial_voters: Vec<VoterDiskId>,
    },
    /// Evidence-only voter acknowledgement bound to `CommandScope::VoterSelf` (`O43-1`, `O43-2`).
    RecordVoterErasureAck {
        ack: VoterErasureAck,
    },
    /// Evidence-only voter acknowledgement withdrawal bound to `CommandScope::VoterSelf` (`O35-1`, `O43-2`).
    WithdrawVoterErasureAck {
        voter: u64,
        incarnation: u64,
        op_id: Id,
        coverage_epoch: u64,
    },
    /// Records disk replacement of a voter while keeping its retired disk in `coverage_set` (`O43-1`, `O74-1`).
    RegisterDiskReplacement {
        op_id: Id,
        coverage_epoch: u64,
        voter: u64,
        old_incarnation: u64,
        new_incarnation: u64,
    },
    /// Confirms a retired offline disk is destroyed/wiped (`proven_gone`, `O74-1`).
    ConfirmRetiredDiskGone {
        op_id: Id,
        coverage_epoch: u64,
        voter: u64,
        incarnation: u64,
    },
    /// Places a Phase 2 fail-closed legal-hold admission-gate record (`O110-22`).
    PlaceLegalHold {
        hold: LegalHoldRecord,
    },
    /// Releases a legal-hold admission-gate record (`O110-22`).
    ReleaseLegalHold {
        hold_id: Id,
        org: Id,
    },
    /// Persists an issued, re-validated erasure receipt (`O74-1`, `O74-2`).
    RecordErasureReceipt {
        receipt: ErasureReceipt,
    },

    // Task 3.4 commands: bootstrap, accounts/org/project/team/user/grants, sessions/TOTP/tokens/
    // elevation, source onboarding & typed policies, restricted-source readers, retention overrides.
    /// One-time bootstrap admin creation (fails with `Conflict` if already bootstrapped).
    BootstrapInstance {
        bootstrap_token_hash: [u8; 32],
        admin_user_id: Id,
        admin_email: String,
        password_hash: Vec<u8>,
        audit_id: Id,
        request_id: Id,
    },
    UpsertOrg {
        org: Id,
        name: String,
        enabled: bool,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    UpsertProject {
        org: Id,
        project: Id,
        name: String,
        enabled: bool,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    UpsertUser {
        user: Id,
        email: String,
        password_hash: Vec<u8>,
        instance_admin: bool,
        enabled: bool,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    UpsertTeam {
        org: Id,
        team: Id,
        name: String,
        members: BTreeSet<Id>,
        projects: BTreeSet<Id>,
        permissions: BTreeSet<Permission>,
        enabled: bool,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    RevokeTeam {
        org: Id,
        team: Id,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    UpsertMembership {
        org: Id,
        user: Id,
        org_admin: bool,
        active: bool,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    RevokeMembership {
        org: Id,
        user: Id,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    UpsertRoleGrant {
        org: Id,
        project: Id,
        principal: Id,
        permissions: BTreeSet<Permission>,
        enabled: bool,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    RevokeRoleGrant {
        org: Id,
        project: Id,
        principal: Id,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    CreateSession {
        principal: Id,
        session_id: Id,
        session_token_hash: [u8; 32],
        csrf_token_hash: [u8; 32],
        expires_at_ns: i64,
    },
    RotateSession {
        principal: Id,
        old_session_id: Id,
        new_session_id: Id,
        new_session_token_hash: [u8; 32],
        new_csrf_token_hash: [u8; 32],
        new_expires_at_ns: i64,
    },
    RevokeSession {
        principal: Id,
        session_id: Id,
    },
    SetTotp {
        principal: Id,
        encrypted_secret_envelope: Vec<u8>,
        key_id: String,
        enabled: bool,
        recovery_code_hashes: Vec<[u8; 32]>,
    },
    ConsumeTotpStep {
        principal: Id,
        step: u64,
    },
    ConsumeRecoveryCode {
        principal: Id,
        code_hash: [u8; 32],
    },
    IssueApiToken {
        org: Id,
        token_id: Id,
        principal: Id,
        token_hash: [u8; 32],
        projects: BTreeSet<Id>,
        permissions: BTreeSet<Permission>,
        expires_at_ns: i64,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    RevokeApiToken {
        org: Id,
        token_id: Id,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    GrantElevation {
        elevation_id: Id,
        principal: Id,
        session_id: Id,
        orgs: BTreeSet<Id>,
        ttl_ns: i64,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    RevokeElevation {
        elevation_id: Id,
        principal: Id,
    },
    OnboardSource {
        org: Id,
        project: Id,
        source: Id,
        name: String,
        kind: SourceKind,
        class: SourceClassPolicy,
        allowed_origins: Vec<String>,
        credential_hash: [u8; 32],
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    PublishTypedSourcePolicy {
        org: Id,
        project: Id,
        source: Id,
        policy_revision: u64,
        class: SourceClassPolicy,
        allowed_signals: Vec<Signal>,
        templates: Vec<LogTemplateSpec>,
        restricted_raw: Option<RestrictedRawPolicySpec>,
        source_policy_days: u16,
        signing: Ed25519SigningMeta,
        byte_cap: u64,
        series_cap: u64,
        field_cap: u64,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    RotateSourceCredential {
        org: Id,
        project: Id,
        source: Id,
        new_credential_hash: [u8; 32],
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    RevokeSource {
        org: Id,
        project: Id,
        source: Id,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    SetRestrictedSourceReader {
        org: Id,
        project: Id,
        source: Id,
        principal: Id,
        enabled: bool,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    SetRetentionOverride {
        org: Id,
        project: Option<Id>,
        kind: RetentionKind,
        days: u16,
        actor: Id,
        audit_id: Id,
        request_id: Id,
        reason: String,
    },
    PruneExpiredAuthState {
        now_ns: i64,
    },

    // Phase 4 per-record rules & saved-view commands (Task 4.7, C07-6, O108-1)
    UpsertRule {
        org: Id,
        project: Id,
        rule_id: Id,
        kind: RuleKind,
        name: String,
        profile: String,
        expr: String,
        interval_ns: i64,
        for_duration_ns: i64,
        keep_firing_for_ns: i64,
        allow_partial: bool,
        enabled: bool,
        labels: Vec<(String, String)>,
        annotations: Vec<(String, String)>,
    },
    DeleteRule {
        org: Id,
        project: Id,
        rule_id: Id,
    },
    CommitRuleEval {
        org: Id,
        project: Id,
        rule_id: Id,
        rule_version: u64,
        eval_at_ns: i64,
        leader_epoch: u64,
        payload_digest: [u8; 32],
        status: ConditionStatus,
        since_ns: i64,
        active_series_count: u32,
        condition_payload: Vec<u8>,
        outbox_intents: Vec<RuleOutboxIntent>,
    },
    UpsertSavedView {
        org: Id,
        project: Id,
        view_id: Id,
        name: String,
        profile: String,
        query_expr: String,
        owner: Id,
        shared: bool,
    },
    DeleteSavedView {
        org: Id,
        project: Id,
        view_id: Id,
    },

    // Phase 5 per-record workflow commands (Tasks 5.1-5.6, O84-2, O85-2, O37-1, P-ingest-2,
    // C05-7, C08-2, C07-2, P-artifacts-4, P-replay-4, D12-9, O110-20)
    UpsertIssueGroup {
        org: Id,
        project: Id,
        group_id: Id,
        fingerprint: [u8; 32],
        grouping_version: u32,
        status: IssueStatus,
        owner: Option<Id>,
        title: String,
        seen_at_ns: i64,
        add_occurrences: u64,
        resolved_in_release: Option<Id>,
    },
    RecordIssueGap {
        org: Id,
        project: Id,
        group_id: Id,
        gap_seq: u64,
        start_ns: i64,
        end_ns: i64,
        reason: String,
    },
    ApplyIssueCmd {
        org: Id,
        project: Id,
        group_id: Id,
        cmd_id: Id,
        actor: Id,
        action: IssueActionKind,
        new_owner: Option<Id>,
        resolved_in_release: Option<Id>,
        payload_digest: [u8; 32],
    },
    UpsertIncident {
        org: Id,
        project: Id,
        incident_id: Id,
        severity: u8,
        title: String,
        source_rule_id: Option<Id>,
        condition_fresh: bool,
        outbox_intent: Option<OutboxIntentSpec>,
    },
    TransitionIncident {
        org: Id,
        project: Id,
        incident_id: Id,
        new_status: IncidentStatus,
        condition_fresh: bool,
        severity: u8,
        bump_impact: bool,
        bump_ack: bool,
        snooze_until_ns: i64,
        maintenance_until_ns: i64,
        outbox_intent: Option<OutboxIntentSpec>,
    },
    RecordIncidentLateCmd {
        org: Id,
        project: Id,
        incident_id: Id,
        cmd_id: Id,
        actor: Id,
        stale_version: u64,
        reason: String,
    },
    UpsertJobDef {
        org: Id,
        project: Id,
        job_id: Id,
        name: String,
        timezone: String,
        schedule_expr: String,
        grace_ns: i64,
        timeout_ns: i64,
        overlap_policy: JobOverlapPolicy,
        enabled: bool,
    },
    UpsertJobRun {
        org: Id,
        project: Id,
        job_id: Id,
        run_id: Id,
        scheduled_at_ns: i64,
        schedule_zone: String,
        schedule_fold: u8,
        state: JobRunState,
    },
    RecordJobAttempt {
        org: Id,
        project: Id,
        job_id: Id,
        run_id: Id,
        attempt_id: Id,
        attempt_no: u32,
        state: JobAttemptState,
        started_at_ns: i64,
        finished_at_ns: i64,
        exit_code: i32,
        summary_digest: [u8; 32],
    },
    ClaimOutboxIntent {
        org: Id,
        intent_id: Id,
        worker_id: Id,
        lease_until_ns: i64,
    },
    CompleteOutboxIntent {
        org: Id,
        intent_id: Id,
        claim_epoch: u64,
        outcome: OutboxDeliveryOutcome,
    },
    UpsertRelease {
        org: Id,
        project: Id,
        release_id: Id,
        version_label: String,
        commit_sha: String,
        parent_releases: Vec<Id>,
    },
    RecordDeploy {
        org: Id,
        project: Id,
        deploy_id: Id,
        release_id: Id,
        environment: String,
        actor: Id,
    },
    UpsertGitLabLink {
        org: Id,
        project: Id,
        link_id: Id,
        entity_id: Id,
        project_path: String,
        external_iid: u64,
        external_url: String,
    },
    DeleteGitLabLink {
        org: Id,
        project: Id,
        link_id: Id,
    },
    UpsertEventWebhook {
        org: Id,
        project: Id,
        webhook_id: Id,
        name: String,
        url: String,
        secret_key_id: String,
        events_mask: u32,
        enabled: bool,
    },
    DeleteEventWebhook {
        org: Id,
        project: Id,
        webhook_id: Id,
    },
    UpsertNotificationDest {
        org: Id,
        dest_id: Id,
        name: String,
        kind: NotificationChannelKind,
        endpoint: String,
        secret_ref: String,
        recipient_tz: String,
        enabled: bool,
    },
    DeleteNotificationDest {
        org: Id,
        dest_id: Id,
    },
    CommitArtifactRef {
        org: Id,
        project: Id,
        artifact_id: Id,
        owner_slot: u16,
        reservation_id: Id,
        fragment_count: u32,
        total_bytes: u64,
        content_sha256: [u8; 32],
        fragments_verified: bool,
    },
    CancelArtifactRef {
        org: Id,
        project: Id,
        artifact_id: Id,
        owner_slot: u16,
        reservation_id: Id,
    },
    AppendReplayCheckpoint {
        org: Id,
        project: Id,
        replay_id: Id,
        seq: u32,
        timestamp_ns: i64,
        chunk_id: Id,
        chunk_digest: [u8; 32],
        retention_deadline_ns: i64,
    },
    AppendLifecycleEvidence {
        org: Id,
        project: Id,
        source_cursor_index: u64,
        summary_digest: [u8; 32],
        reason: String,
        outbox_intent: Option<OutboxIntentSpec>,
    },
    CheckpointLifecycleWorker {
        org: Id,
        project: Id,
        checkpoint_seq: u64,
        outbox_intent: Option<OutboxIntentSpec>,
    },
    ExpireLifecycleEvidence {
        org: Id,
        project: Id,
        now_ns: i64,
        gap_commit_allowed: bool,
        gap_reason: String,
    },
    BeginEntityDeletion {
        op_id: Id,
        org: Id,
        project: Id,
        kind: EntityKind,
        entity_id: Id,
        coverage_epoch: u64,
        required_voters: Vec<VoterDiskId>,
    },
    RecordEntityDeletionAck {
        org: Id,
        project: Id,
        op_id: Id,
        ack: EntityVoterAck,
    },
}

const TAG_ADD_NODE: u16 = 0x0001;
const TAG_REMOVE_NODE: u16 = 0x0002;
const TAG_REPLACE_NODE: u16 = 0x0003;
const TAG_SET_LAYOUT: u16 = 0x0004;
const TAG_ADVANCE_POLICY_EPOCH: u16 = 0x0010;
const TAG_SET_CLOSING_ORG: u16 = 0x0011;
const TAG_SET_CLOSING_PROJECT: u16 = 0x0012;
const TAG_RECORD_AUTHORITY_BARRIER: u16 = 0x0013;
const TAG_PUT_BOOK: u16 = 0x0020;
const TAG_DELETE_BOOK: u16 = 0x0021;
const TAG_PUT_INSTANCE: u16 = 0x0030;
const TAG_RECORD_LOGIN: u16 = 0x0031;
const TAG_PUT_ADMISSION: u16 = 0x0040;
const TAG_PUT_SETTLEMENT: u16 = 0x0041;
const TAG_RESERVE_ADMISSION: u16 = 0x0050;
const TAG_FINALIZE_ADMISSION: u16 = 0x0051;
const TAG_CANCEL_RESERVATION: u16 = 0x0052;
const TAG_SET_QUOTA: u16 = 0x0053;
const TAG_POLICY_CHANGE: u16 = 0x0054;
const TAG_BEGIN_FENCE: u16 = 0x0055;
const TAG_RECORD_BARRIER: u16 = 0x0056;
const TAG_COMPLETE_FENCE: u16 = 0x0057;
const TAG_DELETE_SCOPE: u16 = 0x0058;
const TAG_AUDIT: u16 = 0x0059;
const TAG_SETTLE_WINDOW: u16 = 0x005A;
const TAG_PUT_PLAN: u16 = 0x005B;
const TAG_PUT_EVALUATION: u16 = 0x005C;
const TAG_BEGIN_ERASURE_OP: u16 = 0x0060;
const TAG_RECORD_VOTER_ERASURE_ACK: u16 = 0x0061;
const TAG_WITHDRAW_VOTER_ERASURE_ACK: u16 = 0x0062;
const TAG_REGISTER_DISK_REPLACEMENT: u16 = 0x0063;
const TAG_CONFIRM_RETIRED_DISK_GONE: u16 = 0x0064;
const TAG_PLACE_LEGAL_HOLD: u16 = 0x0065;
const TAG_RELEASE_LEGAL_HOLD: u16 = 0x0066;
const TAG_RECORD_ERASURE_RECEIPT: u16 = 0x0067;
const TAG_BOOTSTRAP_INSTANCE: u16 = 0x0070;
const TAG_UPSERT_ORG: u16 = 0x0071;
const TAG_UPSERT_PROJECT: u16 = 0x0072;
const TAG_UPSERT_USER: u16 = 0x0073;
const TAG_UPSERT_TEAM: u16 = 0x0074;
const TAG_REVOKE_TEAM: u16 = 0x0075;
const TAG_UPSERT_MEMBERSHIP: u16 = 0x0076;
const TAG_REVOKE_MEMBERSHIP: u16 = 0x0077;
const TAG_UPSERT_ROLE_GRANT: u16 = 0x0078;
const TAG_REVOKE_ROLE_GRANT: u16 = 0x0079;
const TAG_CREATE_SESSION: u16 = 0x007A;
const TAG_ROTATE_SESSION: u16 = 0x007B;
const TAG_REVOKE_SESSION: u16 = 0x007C;
const TAG_SET_TOTP: u16 = 0x007D;
const TAG_CONSUME_TOTP_STEP: u16 = 0x007E;
const TAG_CONSUME_RECOVERY_CODE: u16 = 0x007F;
const TAG_ISSUE_API_TOKEN: u16 = 0x0080;
const TAG_REVOKE_API_TOKEN: u16 = 0x0081;
const TAG_GRANT_ELEVATION: u16 = 0x0082;
const TAG_REVOKE_ELEVATION: u16 = 0x0083;
const TAG_ONBOARD_SOURCE: u16 = 0x0084;
const TAG_PUBLISH_TYPED_SOURCE_POLICY: u16 = 0x0085;
const TAG_ROTATE_SOURCE_CREDENTIAL: u16 = 0x0086;
const TAG_REVOKE_SOURCE: u16 = 0x0087;
const TAG_SET_RESTRICTED_SOURCE_READER: u16 = 0x0088;
const TAG_SET_RETENTION_OVERRIDE: u16 = 0x0089;
const TAG_PRUNE_EXPIRED_AUTH_STATE: u16 = 0x008A;
const TAG_UPSERT_RULE: u16 = 0x0090;
const TAG_DELETE_RULE: u16 = 0x0091;
const TAG_COMMIT_RULE_EVAL: u16 = 0x0092;
const TAG_UPSERT_SAVED_VIEW: u16 = 0x0093;
const TAG_DELETE_SAVED_VIEW: u16 = 0x0094;
const TAG_UPSERT_ISSUE_GROUP: u16 = 0x00A0;
const TAG_RECORD_ISSUE_GAP: u16 = 0x00A1;
const TAG_APPLY_ISSUE_CMD: u16 = 0x00A2;
const TAG_UPSERT_INCIDENT: u16 = 0x00A3;
const TAG_TRANSITION_INCIDENT: u16 = 0x00A4;
const TAG_RECORD_INCIDENT_LATE_CMD: u16 = 0x00A5;
const TAG_UPSERT_JOB_DEF: u16 = 0x00A6;
const TAG_UPSERT_JOB_RUN: u16 = 0x00A7;
const TAG_RECORD_JOB_ATTEMPT: u16 = 0x00A8;
const TAG_CLAIM_OUTBOX_INTENT: u16 = 0x00A9;
const TAG_COMPLETE_OUTBOX_INTENT: u16 = 0x00AA;
const TAG_UPSERT_RELEASE: u16 = 0x00AB;
const TAG_RECORD_DEPLOY: u16 = 0x00AC;
const TAG_UPSERT_GITLAB_LINK: u16 = 0x00AD;
const TAG_DELETE_GITLAB_LINK: u16 = 0x00AE;
const TAG_UPSERT_EVENT_WEBHOOK: u16 = 0x00AF;
const TAG_DELETE_EVENT_WEBHOOK: u16 = 0x00B0;
const TAG_UPSERT_NOTIFICATION_DEST: u16 = 0x00B1;
const TAG_DELETE_NOTIFICATION_DEST: u16 = 0x00B2;
const TAG_COMMIT_ARTIFACT_REF: u16 = 0x00B3;
const TAG_CANCEL_ARTIFACT_REF: u16 = 0x00B4;
const TAG_APPEND_REPLAY_CHECKPOINT: u16 = 0x00B5;
const TAG_APPEND_LIFECYCLE_EVIDENCE: u16 = 0x00B6;
const TAG_CHECKPOINT_LIFECYCLE_WORKER: u16 = 0x00B7;
const TAG_EXPIRE_LIFECYCLE_EVIDENCE: u16 = 0x00B8;
const TAG_BEGIN_ENTITY_DELETION: u16 = 0x00B9;
const TAG_RECORD_ENTITY_DELETION_ACK: u16 = 0x00BA;

fn looks_like_local_path(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    s.contains('/')
        || s.contains('\\')
        || s.contains('\0')
        || s.contains("..")
        || lower.contains("meta.redb")
        || lower.contains("gen-")
        || lower.contains("wal-")
        || lower.contains("ctl-")
        || lower.contains("root-")
        || lower.ends_with(".redb")
        || lower.ends_with(".wal")
        || lower == "current"
        || lower == "lock"
        || lower == "uncertain"
        || lower == "domain"
        || lower == "verified"
        || lower == "control_id"
}

fn validate_layout_label(s: &str, field: &'static str) -> Result<(), CommandError> {
    if s.trim().is_empty() {
        return Err(CommandError::InvalidField(field));
    }
    if s.len() > MAX_NODE_LABEL_BYTES {
        return Err(CommandError::Oversized {
            kind: field,
            len: s.len(),
            limit: MAX_NODE_LABEL_BYTES,
        });
    }
    if looks_like_local_path(s) {
        return Err(CommandError::LocalPathForbidden(field));
    }
    Ok(())
}

impl Body {
    /// Returns true for voter erasure acknowledgement/withdrawal commands that record evidence
    /// only and MUST NOT bump global control revision or alter authority preconditions of
    /// unrelated commands (`O43-2`, R-42).
    pub const fn is_evidence_only(&self) -> bool {
        matches!(
            self,
            Body::RecordVoterErasureAck { .. }
                | Body::WithdrawVoterErasureAck { .. }
                | Body::RecordEntityDeletionAck { .. }
        )
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), CommandError> {
        match self {
            Body::AddNode(node) => {
                if node.failure_domain.len() > MAX_NODE_LABEL_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "failure_domain",
                        len: node.failure_domain.len(),
                        limit: MAX_NODE_LABEL_BYTES,
                    });
                }
                if node.storage_identity.len() > MAX_NODE_LABEL_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "storage_identity",
                        len: node.storage_identity.len(),
                        limit: MAX_NODE_LABEL_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_ADD_NODE.to_le_bytes());
                out.extend_from_slice(&node.node_id.to_le_bytes());
                out.extend_from_slice(&node.incarnation.to_le_bytes());
                push_str(out, &node.failure_domain);
                push_str(out, &node.storage_identity);
                out.extend_from_slice(&node.format_version.to_le_bytes());
                out.extend_from_slice(&node.layout_version.to_le_bytes());
                out.push(u8::from(node.drained));
                out.push(u8::from(node.healthy));
            }
            Body::RemoveNode { node_id } => {
                out.extend_from_slice(&TAG_REMOVE_NODE.to_le_bytes());
                out.extend_from_slice(&node_id.to_le_bytes());
            }
            Body::ReplaceNode {
                node_id,
                new_incarnation,
                storage_identity,
                failure_domain,
            } => {
                if storage_identity.len() > MAX_NODE_LABEL_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "storage_identity",
                        len: storage_identity.len(),
                        limit: MAX_NODE_LABEL_BYTES,
                    });
                }
                if failure_domain.len() > MAX_NODE_LABEL_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "failure_domain",
                        len: failure_domain.len(),
                        limit: MAX_NODE_LABEL_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_REPLACE_NODE.to_le_bytes());
                out.extend_from_slice(&node_id.to_le_bytes());
                out.extend_from_slice(&new_incarnation.to_le_bytes());
                push_str(out, storage_identity);
                push_str(out, failure_domain);
            }
            Body::SetLayout { group, voters } => {
                if voters.len() > 16 {
                    return Err(CommandError::Oversized {
                        kind: "layout_voters",
                        len: voters.len(),
                        limit: 16,
                    });
                }
                out.extend_from_slice(&TAG_SET_LAYOUT.to_le_bytes());
                encode_group_kind(out, *group);
                out.extend_from_slice(&(voters.len() as u16).to_le_bytes());
                for v in voters {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            Body::AdvancePolicyEpoch { org, new_epoch } => {
                out.extend_from_slice(&TAG_ADVANCE_POLICY_EPOCH.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(&new_epoch.to_le_bytes());
            }
            Body::SetClosingOrg { org, closing } => {
                out.extend_from_slice(&TAG_SET_CLOSING_ORG.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.push(u8::from(*closing));
            }
            Body::SetClosingProject {
                org,
                project,
                closing,
            } => {
                out.extend_from_slice(&TAG_SET_CLOSING_PROJECT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.push(u8::from(*closing));
            }
            Body::RecordAuthorityBarrier {
                org,
                project,
                barrier_epoch,
                tombstone,
            } => {
                out.extend_from_slice(&TAG_RECORD_AUTHORITY_BARRIER.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                match project {
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&barrier_epoch.to_le_bytes());
                out.push(u8::from(*tombstone));
            }
            Body::PutBookRecord {
                org,
                book_id,
                value,
            } => {
                if value.len() > MAX_BOOK_VALUE_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "book_value",
                        len: value.len(),
                        limit: MAX_BOOK_VALUE_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_PUT_BOOK.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(book_id.as_bytes());
                push_bytes(out, value);
            }
            Body::DeleteBookRecord { org, book_id } => {
                out.extend_from_slice(&TAG_DELETE_BOOK.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(book_id.as_bytes());
            }
            Body::PutInstanceRecord { key, value } => {
                if key.is_empty() || key.len() > MAX_INSTANCE_KEY_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "instance_key",
                        len: key.len(),
                        limit: MAX_INSTANCE_KEY_BYTES,
                    });
                }
                if value.len() > MAX_INSTANCE_VALUE_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "instance_value",
                        len: value.len(),
                        limit: MAX_INSTANCE_VALUE_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_PUT_INSTANCE.to_le_bytes());
                push_str(out, key);
                push_bytes(out, value);
            }
            Body::RecordLogin {
                principal,
                session_id,
                expires_at_ns,
                state_tag,
            } => {
                out.extend_from_slice(&TAG_RECORD_LOGIN.to_le_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(session_id.as_bytes());
                out.extend_from_slice(&expires_at_ns.to_le_bytes());
                out.push(*state_tag);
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
                out.extend_from_slice(&TAG_PUT_ADMISSION.to_le_bytes());
                out.extend_from_slice(reservation_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
                out.extend_from_slice(&policy_epoch.to_le_bytes());
                out.extend_from_slice(&bytes.to_le_bytes());
                out.extend_from_slice(&series.to_le_bytes());
                out.push(*state);
            }
            Body::PutSettlementWindow {
                window_id,
                scope,
                admitted_bytes,
                settled_bytes,
                record_count,
            } => {
                out.extend_from_slice(&TAG_PUT_SETTLEMENT.to_le_bytes());
                out.extend_from_slice(&window_id.to_le_bytes());
                out.extend_from_slice(scope.as_bytes());
                out.extend_from_slice(&admitted_bytes.to_le_bytes());
                out.extend_from_slice(&settled_bytes.to_le_bytes());
                out.extend_from_slice(&record_count.to_le_bytes());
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
                if new_canonical_series_ids.len() > MAX_RESERVATION_SERIES_IDS {
                    return Err(CommandError::Oversized {
                        kind: "reservation_series_ids",
                        len: new_canonical_series_ids.len(),
                        limit: MAX_RESERVATION_SERIES_IDS,
                    });
                }
                out.extend_from_slice(&TAG_RESERVE_ADMISSION.to_le_bytes());
                out.extend_from_slice(reservation_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
                out.extend_from_slice(batch_id.as_bytes());
                out.extend_from_slice(batch_hash);
                out.extend_from_slice(&slot.to_le_bytes());
                out.extend_from_slice(&policy_epoch.to_le_bytes());
                out.extend_from_slice(&admitted_bytes.to_le_bytes());
                out.extend_from_slice(&(new_canonical_series_ids.len() as u16).to_le_bytes());
                for sid in new_canonical_series_ids {
                    out.extend_from_slice(sid);
                }
                out.extend_from_slice(&new_fields_count.to_le_bytes());
            }
            Body::FinalizeAdmission {
                group,
                slot,
                index,
                reservation_id,
                batch_id,
                org,
            } => {
                out.extend_from_slice(&TAG_FINALIZE_ADMISSION.to_le_bytes());
                out.extend_from_slice(group.as_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
                out.extend_from_slice(&index.to_le_bytes());
                out.extend_from_slice(reservation_id.as_bytes());
                out.extend_from_slice(batch_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
            }
            Body::CancelReservation {
                reservation_id,
                org,
                phase,
            } => {
                out.extend_from_slice(&TAG_CANCEL_RESERVATION.to_le_bytes());
                out.extend_from_slice(reservation_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
                match phase {
                    CancelPhase::Begin => out.push(0),
                    CancelPhase::Complete { evidence } => {
                        out.push(1);
                        out.extend_from_slice(evidence.reservation_id.as_bytes());
                        out.extend_from_slice(evidence.group.as_bytes());
                        out.extend_from_slice(&evidence.slot.to_le_bytes());
                        out.extend_from_slice(&evidence.fence_index.to_le_bytes());
                        out.extend_from_slice(&evidence.read_index.to_le_bytes());
                        out.push(u8::from(evidence.linearizable));
                        match evidence.outcome {
                            CancelEvidenceOutcome::FenceWon => out.push(0),
                            CancelEvidenceOutcome::BatchWon {
                                batch_id,
                                batch_index,
                            } => {
                                out.push(1);
                                out.extend_from_slice(batch_id.as_bytes());
                                out.extend_from_slice(&batch_index.to_le_bytes());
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
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_SET_QUOTA.to_le_bytes());
                target.encode(out);
                out.extend_from_slice(&byte_cap.to_le_bytes());
                out.extend_from_slice(&series_cap.to_le_bytes());
                out.extend_from_slice(&field_cap.to_le_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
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
                if target_slots.len() > MAX_SAGA_SLOTS {
                    return Err(CommandError::Oversized {
                        kind: "saga_target_slots",
                        len: target_slots.len(),
                        limit: MAX_SAGA_SLOTS,
                    });
                }
                out.extend_from_slice(&TAG_POLICY_CHANGE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
                out.extend_from_slice(&policy_revision.to_le_bytes());
                out.extend_from_slice(policy_hash);
                out.push(*tier);
                out.extend_from_slice(&byte_cap.to_le_bytes());
                out.extend_from_slice(&series_cap.to_le_bytes());
                out.extend_from_slice(&field_cap.to_le_bytes());
                match operation_id {
                    Some(op) => {
                        out.push(1);
                        out.extend_from_slice(op.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&(target_slots.len() as u16).to_le_bytes());
                for &s in target_slots {
                    out.extend_from_slice(&s.to_le_bytes());
                }
            }
            Body::BeginFence {
                operation_id,
                kind,
                org,
                project,
                source,
                target_slots,
            } => {
                if target_slots.len() > MAX_SAGA_SLOTS {
                    return Err(CommandError::Oversized {
                        kind: "saga_target_slots",
                        len: target_slots.len(),
                        limit: MAX_SAGA_SLOTS,
                    });
                }
                out.extend_from_slice(&TAG_BEGIN_FENCE.to_le_bytes());
                out.extend_from_slice(operation_id.as_bytes());
                out.push(kind.code());
                out.extend_from_slice(org.as_bytes());
                match project {
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.as_bytes());
                    }
                    None => out.push(0),
                }
                match source {
                    Some(s) => {
                        out.push(1);
                        out.extend_from_slice(s.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&(target_slots.len() as u16).to_le_bytes());
                for &s in target_slots {
                    out.extend_from_slice(&s.to_le_bytes());
                }
            }
            Body::RecordBarrier {
                operation_id,
                org,
                slot,
                barrier_index,
            } => {
                out.extend_from_slice(&TAG_RECORD_BARRIER.to_le_bytes());
                out.extend_from_slice(operation_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
                out.extend_from_slice(&barrier_index.to_le_bytes());
            }
            Body::CompleteFence { operation_id, org } => {
                out.extend_from_slice(&TAG_COMPLETE_FENCE.to_le_bytes());
                out.extend_from_slice(operation_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
            }
            Body::DeleteScope {
                operation_id,
                org,
                project,
                target_slots,
            } => {
                if target_slots.len() > MAX_SAGA_SLOTS {
                    return Err(CommandError::Oversized {
                        kind: "saga_target_slots",
                        len: target_slots.len(),
                        limit: MAX_SAGA_SLOTS,
                    });
                }
                out.extend_from_slice(&TAG_DELETE_SCOPE.to_le_bytes());
                out.extend_from_slice(operation_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
                match project {
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&(target_slots.len() as u16).to_le_bytes());
                for &s in target_slots {
                    out.extend_from_slice(&s.to_le_bytes());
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
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_AUDIT.to_le_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(org.as_bytes());
                out.push(action.code());
                out.extend_from_slice(target_id.as_bytes());
                out.extend_from_slice(&policy_epoch.to_le_bytes());
                out.push(*outcome_code);
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::SettleWindow {
                window_id,
                scope,
                add_admitted_bytes,
                add_settled_bytes,
                add_record_count,
            } => {
                out.extend_from_slice(&TAG_SETTLE_WINDOW.to_le_bytes());
                out.extend_from_slice(&window_id.to_le_bytes());
                out.extend_from_slice(scope.as_bytes());
                out.extend_from_slice(&add_admitted_bytes.to_le_bytes());
                out.extend_from_slice(&add_settled_bytes.to_le_bytes());
                out.extend_from_slice(&add_record_count.to_le_bytes());
            }
            Body::PutPlanRecord {
                org,
                plan_id,
                payload_hash,
                cost_units,
            } => {
                out.extend_from_slice(&TAG_PUT_PLAN.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(plan_id.as_bytes());
                out.extend_from_slice(payload_hash);
                out.extend_from_slice(&cost_units.to_le_bytes());
            }
            Body::PutEvaluationRecord {
                org,
                rule_id,
                eval_at_ns,
                state_tag,
                value_bits,
            } => {
                out.extend_from_slice(&TAG_PUT_EVALUATION.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(rule_id.as_bytes());
                out.extend_from_slice(&eval_at_ns.to_le_bytes());
                out.push(*state_tag);
                out.extend_from_slice(&value_bits.to_le_bytes());
            }
            Body::BeginErasureOp {
                op_id,
                coverage_epoch,
                group,
                mode,
                deny_fence_index,
                deny_epoch,
                initial_voters,
            } => {
                if initial_voters.len() > MAX_COVERAGE_DISKS {
                    return Err(CommandError::Oversized {
                        kind: "erasure_initial_voters",
                        len: initial_voters.len(),
                        limit: MAX_COVERAGE_DISKS,
                    });
                }
                out.extend_from_slice(&TAG_BEGIN_ERASURE_OP.to_le_bytes());
                out.extend_from_slice(op_id.as_bytes());
                out.extend_from_slice(&coverage_epoch.to_le_bytes());
                out.extend_from_slice(group.as_bytes());
                mode.encode(out);
                out.extend_from_slice(&deny_fence_index.to_le_bytes());
                out.extend_from_slice(&deny_epoch.to_le_bytes());
                out.extend_from_slice(&(initial_voters.len() as u16).to_le_bytes());
                for d in initial_voters {
                    d.encode(out);
                }
            }
            Body::RecordVoterErasureAck { ack } => {
                out.extend_from_slice(&TAG_RECORD_VOTER_ERASURE_ACK.to_le_bytes());
                out.extend_from_slice(&ack.encode());
            }
            Body::WithdrawVoterErasureAck {
                voter,
                incarnation,
                op_id,
                coverage_epoch,
            } => {
                out.extend_from_slice(&TAG_WITHDRAW_VOTER_ERASURE_ACK.to_le_bytes());
                out.extend_from_slice(&voter.to_le_bytes());
                out.extend_from_slice(&incarnation.to_le_bytes());
                out.extend_from_slice(op_id.as_bytes());
                out.extend_from_slice(&coverage_epoch.to_le_bytes());
            }
            Body::RegisterDiskReplacement {
                op_id,
                coverage_epoch,
                voter,
                old_incarnation,
                new_incarnation,
            } => {
                out.extend_from_slice(&TAG_REGISTER_DISK_REPLACEMENT.to_le_bytes());
                out.extend_from_slice(op_id.as_bytes());
                out.extend_from_slice(&coverage_epoch.to_le_bytes());
                out.extend_from_slice(&voter.to_le_bytes());
                out.extend_from_slice(&old_incarnation.to_le_bytes());
                out.extend_from_slice(&new_incarnation.to_le_bytes());
            }
            Body::ConfirmRetiredDiskGone {
                op_id,
                coverage_epoch,
                voter,
                incarnation,
            } => {
                out.extend_from_slice(&TAG_CONFIRM_RETIRED_DISK_GONE.to_le_bytes());
                out.extend_from_slice(op_id.as_bytes());
                out.extend_from_slice(&coverage_epoch.to_le_bytes());
                out.extend_from_slice(&voter.to_le_bytes());
                out.extend_from_slice(&incarnation.to_le_bytes());
            }
            Body::PlaceLegalHold { hold } => {
                hold.validate()?;
                out.extend_from_slice(&TAG_PLACE_LEGAL_HOLD.to_le_bytes());
                let enc = hold.encode();
                out.extend_from_slice(&(enc.len() as u32).to_le_bytes());
                out.extend_from_slice(&enc);
            }
            Body::ReleaseLegalHold { hold_id, org } => {
                out.extend_from_slice(&TAG_RELEASE_LEGAL_HOLD.to_le_bytes());
                out.extend_from_slice(hold_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
            }
            Body::RecordErasureReceipt { receipt } => {
                out.extend_from_slice(&TAG_RECORD_ERASURE_RECEIPT.to_le_bytes());
                out.extend_from_slice(&receipt.encode());
            }
            Body::BootstrapInstance {
                bootstrap_token_hash,
                admin_user_id,
                admin_email,
                password_hash,
                audit_id,
                request_id,
            } => {
                if admin_email.len() > MAX_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "admin_email",
                        len: admin_email.len(),
                        limit: MAX_NAME_BYTES,
                    });
                }
                if password_hash.len() > MAX_PASSWORD_HASH_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "password_hash",
                        len: password_hash.len(),
                        limit: MAX_PASSWORD_HASH_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_BOOTSTRAP_INSTANCE.to_le_bytes());
                out.extend_from_slice(bootstrap_token_hash);
                out.extend_from_slice(admin_user_id.as_bytes());
                push_str(out, admin_email);
                push_bytes(out, password_hash);
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
            }
            Body::UpsertOrg {
                org,
                name,
                enabled,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if name.len() > MAX_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "org_name",
                        len: name.len(),
                        limit: MAX_NAME_BYTES,
                    });
                }
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_ORG.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                push_str(out, name);
                out.push(u8::from(*enabled));
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::UpsertProject {
                org,
                project,
                name,
                enabled,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if name.len() > MAX_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "project_name",
                        len: name.len(),
                        limit: MAX_NAME_BYTES,
                    });
                }
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_PROJECT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                push_str(out, name);
                out.push(u8::from(*enabled));
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::UpsertUser {
                user,
                email,
                password_hash,
                instance_admin,
                enabled,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if email.len() > MAX_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "user_email",
                        len: email.len(),
                        limit: MAX_NAME_BYTES,
                    });
                }
                if password_hash.len() > MAX_PASSWORD_HASH_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "password_hash",
                        len: password_hash.len(),
                        limit: MAX_PASSWORD_HASH_BYTES,
                    });
                }
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_USER.to_le_bytes());
                out.extend_from_slice(user.as_bytes());
                push_str(out, email);
                push_bytes(out, password_hash);
                out.push(u8::from(*instance_admin));
                out.push(u8::from(*enabled));
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::UpsertTeam {
                org,
                team,
                name,
                members,
                projects,
                permissions,
                enabled,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if name.len() > MAX_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "team_name",
                        len: name.len(),
                        limit: MAX_NAME_BYTES,
                    });
                }
                if members.len() > MAX_TEAM_MEMBERS {
                    return Err(CommandError::Oversized {
                        kind: "team_members",
                        len: members.len(),
                        limit: MAX_TEAM_MEMBERS,
                    });
                }
                if projects.len() > MAX_TEAM_PROJECTS {
                    return Err(CommandError::Oversized {
                        kind: "team_projects",
                        len: projects.len(),
                        limit: MAX_TEAM_PROJECTS,
                    });
                }
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_TEAM.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(team.as_bytes());
                push_str(out, name);
                encode_id_set(out, members);
                encode_id_set(out, projects);
                encode_permissions(out, permissions);
                out.push(u8::from(*enabled));
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::RevokeTeam {
                org,
                team,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_REVOKE_TEAM.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(team.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::UpsertMembership {
                org,
                user,
                org_admin,
                active,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_MEMBERSHIP.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(user.as_bytes());
                out.push(u8::from(*org_admin));
                out.push(u8::from(*active));
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::RevokeMembership {
                org,
                user,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_REVOKE_MEMBERSHIP.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(user.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::UpsertRoleGrant {
                org,
                project,
                principal,
                permissions,
                enabled,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_ROLE_GRANT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(principal.as_bytes());
                encode_permissions(out, permissions);
                out.push(u8::from(*enabled));
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::RevokeRoleGrant {
                org,
                project,
                principal,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_REVOKE_ROLE_GRANT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::CreateSession {
                principal,
                session_id,
                session_token_hash,
                csrf_token_hash,
                expires_at_ns,
            } => {
                out.extend_from_slice(&TAG_CREATE_SESSION.to_le_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(session_id.as_bytes());
                out.extend_from_slice(session_token_hash);
                out.extend_from_slice(csrf_token_hash);
                out.extend_from_slice(&expires_at_ns.to_le_bytes());
            }
            Body::RotateSession {
                principal,
                old_session_id,
                new_session_id,
                new_session_token_hash,
                new_csrf_token_hash,
                new_expires_at_ns,
            } => {
                out.extend_from_slice(&TAG_ROTATE_SESSION.to_le_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(old_session_id.as_bytes());
                out.extend_from_slice(new_session_id.as_bytes());
                out.extend_from_slice(new_session_token_hash);
                out.extend_from_slice(new_csrf_token_hash);
                out.extend_from_slice(&new_expires_at_ns.to_le_bytes());
            }
            Body::RevokeSession {
                principal,
                session_id,
            } => {
                out.extend_from_slice(&TAG_REVOKE_SESSION.to_le_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(session_id.as_bytes());
            }
            Body::SetTotp {
                principal,
                encrypted_secret_envelope,
                key_id,
                enabled,
                recovery_code_hashes,
            } => {
                if encrypted_secret_envelope.len() > MAX_TOTP_ENVELOPE_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "totp_envelope",
                        len: encrypted_secret_envelope.len(),
                        limit: MAX_TOTP_ENVELOPE_BYTES,
                    });
                }
                if key_id.len() > MAX_KEY_ID_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "totp_key_id",
                        len: key_id.len(),
                        limit: MAX_KEY_ID_BYTES,
                    });
                }
                if recovery_code_hashes.len() > MAX_RECOVERY_CODES {
                    return Err(CommandError::Oversized {
                        kind: "recovery_codes",
                        len: recovery_code_hashes.len(),
                        limit: MAX_RECOVERY_CODES,
                    });
                }
                out.extend_from_slice(&TAG_SET_TOTP.to_le_bytes());
                out.extend_from_slice(principal.as_bytes());
                push_bytes(out, encrypted_secret_envelope);
                push_str(out, key_id);
                out.push(u8::from(*enabled));
                out.push(recovery_code_hashes.len() as u8);
                for h in recovery_code_hashes {
                    out.extend_from_slice(h);
                }
            }
            Body::ConsumeTotpStep { principal, step } => {
                out.extend_from_slice(&TAG_CONSUME_TOTP_STEP.to_le_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(&step.to_le_bytes());
            }
            Body::ConsumeRecoveryCode {
                principal,
                code_hash,
            } => {
                out.extend_from_slice(&TAG_CONSUME_RECOVERY_CODE.to_le_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(code_hash);
            }
            Body::IssueApiToken {
                org,
                token_id,
                principal,
                token_hash,
                projects,
                permissions,
                expires_at_ns,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if projects.len() > MAX_TOKEN_PROJECTS {
                    return Err(CommandError::Oversized {
                        kind: "token_projects",
                        len: projects.len(),
                        limit: MAX_TOKEN_PROJECTS,
                    });
                }
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_ISSUE_API_TOKEN.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(token_id.as_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(token_hash);
                encode_id_set(out, projects);
                encode_permissions(out, permissions);
                out.extend_from_slice(&expires_at_ns.to_le_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::RevokeApiToken {
                org,
                token_id,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_REVOKE_API_TOKEN.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(token_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::GrantElevation {
                elevation_id,
                principal,
                session_id,
                orgs,
                ttl_ns,
                audit_id,
                request_id,
                reason,
            } => {
                if orgs.len() > MAX_ELEVATION_ORGS {
                    return Err(CommandError::Oversized {
                        kind: "elevation_orgs",
                        len: orgs.len(),
                        limit: MAX_ELEVATION_ORGS,
                    });
                }
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_GRANT_ELEVATION.to_le_bytes());
                out.extend_from_slice(elevation_id.as_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.extend_from_slice(session_id.as_bytes());
                encode_id_set(out, orgs);
                out.extend_from_slice(&ttl_ns.to_le_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::RevokeElevation {
                elevation_id,
                principal,
            } => {
                out.extend_from_slice(&TAG_REVOKE_ELEVATION.to_le_bytes());
                out.extend_from_slice(elevation_id.as_bytes());
                out.extend_from_slice(principal.as_bytes());
            }
            Body::OnboardSource {
                org,
                project,
                source,
                name,
                kind,
                class,
                allowed_origins,
                credential_hash,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if name.len() > MAX_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "source_name",
                        len: name.len(),
                        limit: MAX_NAME_BYTES,
                    });
                }
                if allowed_origins.len() > MAX_ALLOWED_ORIGINS {
                    return Err(CommandError::Oversized {
                        kind: "allowed_origins",
                        len: allowed_origins.len(),
                        limit: MAX_ALLOWED_ORIGINS,
                    });
                }
                for o in allowed_origins {
                    if o.len() > MAX_ORIGIN_BYTES {
                        return Err(CommandError::Oversized {
                            kind: "origin",
                            len: o.len(),
                            limit: MAX_ORIGIN_BYTES,
                        });
                    }
                }
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_ONBOARD_SOURCE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
                push_str(out, name);
                out.push(kind.code());
                out.push(class.code());
                out.extend_from_slice(&(allowed_origins.len() as u16).to_le_bytes());
                for o in allowed_origins {
                    push_str(out, o);
                }
                out.extend_from_slice(credential_hash);
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::PublishTypedSourcePolicy {
                org,
                project,
                source,
                policy_revision,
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
                audit_id,
                request_id,
                reason,
            } => {
                if allowed_signals.len() > SIGNALS {
                    return Err(CommandError::Oversized {
                        kind: "allowed_signals",
                        len: allowed_signals.len(),
                        limit: SIGNALS,
                    });
                }
                if templates.len() > MAX_TEMPLATES {
                    return Err(CommandError::Oversized {
                        kind: "templates",
                        len: templates.len(),
                        limit: MAX_TEMPLATES,
                    });
                }
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_PUBLISH_TYPED_SOURCE_POLICY.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
                out.extend_from_slice(&policy_revision.to_le_bytes());
                out.push(class.code());
                out.push(allowed_signals.len() as u8);
                for &s in allowed_signals {
                    out.push(s.code());
                }
                out.extend_from_slice(&(templates.len() as u16).to_le_bytes());
                for t in templates {
                    t.encode(out);
                }
                match restricted_raw {
                    None => out.push(0),
                    Some(spec) => {
                        out.push(1);
                        spec.encode(out);
                    }
                }
                out.extend_from_slice(&source_policy_days.to_le_bytes());
                signing.encode(out);
                out.extend_from_slice(&byte_cap.to_le_bytes());
                out.extend_from_slice(&series_cap.to_le_bytes());
                out.extend_from_slice(&field_cap.to_le_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::RotateSourceCredential {
                org,
                project,
                source,
                new_credential_hash,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_ROTATE_SOURCE_CREDENTIAL.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
                out.extend_from_slice(new_credential_hash);
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::RevokeSource {
                org,
                project,
                source,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_REVOKE_SOURCE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::SetRestrictedSourceReader {
                org,
                project,
                source,
                principal,
                enabled,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_SET_RESTRICTED_SOURCE_READER.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(source.as_bytes());
                out.extend_from_slice(principal.as_bytes());
                out.push(u8::from(*enabled));
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::SetRetentionOverride {
                org,
                project,
                kind,
                days,
                actor,
                audit_id,
                request_id,
                reason,
            } => {
                if reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "audit_reason",
                        len: reason.len(),
                        limit: MAX_AUDIT_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_SET_RETENTION_OVERRIDE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                match project {
                    None => out.push(0),
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.as_bytes());
                    }
                }
                kind.encode(out);
                out.extend_from_slice(&days.to_le_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(audit_id.as_bytes());
                out.extend_from_slice(request_id.as_bytes());
                push_str(out, reason);
            }
            Body::PruneExpiredAuthState { now_ns } => {
                out.extend_from_slice(&TAG_PRUNE_EXPIRED_AUTH_STATE.to_le_bytes());
                out.extend_from_slice(&now_ns.to_le_bytes());
            }
            Body::UpsertRule {
                org,
                project,
                rule_id,
                kind,
                name,
                profile,
                expr,
                interval_ns,
                for_duration_ns,
                keep_firing_for_ns,
                allow_partial,
                enabled,
                labels,
                annotations,
            } => {
                RuleDefinition::validate_spec(
                    *kind,
                    name,
                    profile,
                    expr,
                    *interval_ns,
                    *for_duration_ns,
                    *keep_firing_for_ns,
                    *allow_partial,
                    labels,
                    annotations,
                )?;
                out.extend_from_slice(&TAG_UPSERT_RULE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(rule_id.as_bytes());
                out.push(kind.code());
                push_str(out, name);
                push_str(out, profile);
                push_str(out, expr);
                out.extend_from_slice(&interval_ns.to_le_bytes());
                out.extend_from_slice(&for_duration_ns.to_le_bytes());
                out.extend_from_slice(&keep_firing_for_ns.to_le_bytes());
                out.push(u8::from(*allow_partial));
                out.push(u8::from(*enabled));
                encode_kv_pairs(out, labels);
                encode_kv_pairs(out, annotations);
            }
            Body::DeleteRule {
                org,
                project,
                rule_id,
            } => {
                out.extend_from_slice(&TAG_DELETE_RULE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(rule_id.as_bytes());
            }
            Body::CommitRuleEval {
                org,
                project,
                rule_id,
                rule_version,
                eval_at_ns,
                leader_epoch,
                payload_digest,
                status,
                since_ns,
                active_series_count,
                condition_payload,
                outbox_intents,
            } => {
                if condition_payload.len() > MAX_CONDITION_STATE_PAYLOAD_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "condition_state_payload",
                        len: condition_payload.len(),
                        limit: MAX_CONDITION_STATE_PAYLOAD_BYTES,
                    });
                }
                if outbox_intents.len() > MAX_RULE_OUTBOX_INTENTS {
                    return Err(CommandError::Oversized {
                        kind: "rule_outbox_intents",
                        len: outbox_intents.len(),
                        limit: MAX_RULE_OUTBOX_INTENTS,
                    });
                }
                out.extend_from_slice(&TAG_COMMIT_RULE_EVAL.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(rule_id.as_bytes());
                out.extend_from_slice(&rule_version.to_le_bytes());
                out.extend_from_slice(&eval_at_ns.to_le_bytes());
                out.extend_from_slice(&leader_epoch.to_le_bytes());
                out.extend_from_slice(payload_digest);
                out.push(status.code());
                out.extend_from_slice(&since_ns.to_le_bytes());
                out.extend_from_slice(&active_series_count.to_le_bytes());
                push_bytes(out, condition_payload);
                out.extend_from_slice(&(outbox_intents.len() as u16).to_le_bytes());
                for intent in outbox_intents {
                    intent.encode(out)?;
                }
            }
            Body::UpsertSavedView {
                org,
                project,
                view_id,
                name,
                profile,
                query_expr,
                owner,
                shared,
            } => {
                SavedViewRecord::validate_spec(name, profile, query_expr)?;
                out.extend_from_slice(&TAG_UPSERT_SAVED_VIEW.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(view_id.as_bytes());
                push_str(out, name);
                push_str(out, profile);
                push_str(out, query_expr);
                out.extend_from_slice(owner.as_bytes());
                out.push(u8::from(*shared));
            }
            Body::DeleteSavedView {
                org,
                project,
                view_id,
            } => {
                out.extend_from_slice(&TAG_DELETE_SAVED_VIEW.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(view_id.as_bytes());
            }
            Body::UpsertIssueGroup {
                org,
                project,
                group_id,
                fingerprint,
                grouping_version,
                status,
                owner,
                title,
                seen_at_ns,
                add_occurrences,
                resolved_in_release,
            } => {
                if title.len() > MAX_WORKFLOW_TITLE_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "issue_title",
                        len: title.len(),
                        limit: MAX_WORKFLOW_TITLE_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_ISSUE_GROUP.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(group_id.as_bytes());
                out.extend_from_slice(fingerprint);
                out.extend_from_slice(&grouping_version.to_le_bytes());
                out.push(status.code());
                encode_opt_id(out, *owner);
                push_str(out, title);
                out.extend_from_slice(&seen_at_ns.to_le_bytes());
                out.extend_from_slice(&add_occurrences.to_le_bytes());
                encode_opt_id(out, *resolved_in_release);
            }
            Body::RecordIssueGap {
                org,
                project,
                group_id,
                gap_seq,
                start_ns,
                end_ns,
                reason,
            } => {
                if reason.len() > MAX_WORKFLOW_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "issue_gap_reason",
                        len: reason.len(),
                        limit: MAX_WORKFLOW_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_RECORD_ISSUE_GAP.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(group_id.as_bytes());
                out.extend_from_slice(&gap_seq.to_le_bytes());
                out.extend_from_slice(&start_ns.to_le_bytes());
                out.extend_from_slice(&end_ns.to_le_bytes());
                push_str(out, reason);
            }
            Body::ApplyIssueCmd {
                org,
                project,
                group_id,
                cmd_id,
                actor,
                action,
                new_owner,
                resolved_in_release,
                payload_digest,
            } => {
                out.extend_from_slice(&TAG_APPLY_ISSUE_CMD.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(group_id.as_bytes());
                out.extend_from_slice(cmd_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.push(action.code());
                encode_opt_id(out, *new_owner);
                encode_opt_id(out, *resolved_in_release);
                out.extend_from_slice(payload_digest);
            }
            Body::UpsertIncident {
                org,
                project,
                incident_id,
                severity,
                title,
                source_rule_id,
                condition_fresh,
                outbox_intent,
            } => {
                if title.len() > MAX_WORKFLOW_TITLE_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "incident_title",
                        len: title.len(),
                        limit: MAX_WORKFLOW_TITLE_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_INCIDENT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(incident_id.as_bytes());
                out.push(*severity);
                push_str(out, title);
                encode_opt_id(out, *source_rule_id);
                out.push(u8::from(*condition_fresh));
                encode_opt_outbox_intent(out, outbox_intent.as_ref())?;
            }
            Body::TransitionIncident {
                org,
                project,
                incident_id,
                new_status,
                condition_fresh,
                severity,
                bump_impact,
                bump_ack,
                snooze_until_ns,
                maintenance_until_ns,
                outbox_intent,
            } => {
                out.extend_from_slice(&TAG_TRANSITION_INCIDENT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(incident_id.as_bytes());
                out.push(new_status.code());
                out.push(u8::from(*condition_fresh));
                out.push(*severity);
                out.push(u8::from(*bump_impact));
                out.push(u8::from(*bump_ack));
                out.extend_from_slice(&snooze_until_ns.to_le_bytes());
                out.extend_from_slice(&maintenance_until_ns.to_le_bytes());
                encode_opt_outbox_intent(out, outbox_intent.as_ref())?;
            }
            Body::RecordIncidentLateCmd {
                org,
                project,
                incident_id,
                cmd_id,
                actor,
                stale_version,
                reason,
            } => {
                if reason.len() > MAX_WORKFLOW_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "incident_late_cmd_reason",
                        len: reason.len(),
                        limit: MAX_WORKFLOW_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_RECORD_INCIDENT_LATE_CMD.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(incident_id.as_bytes());
                out.extend_from_slice(cmd_id.as_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.extend_from_slice(&stale_version.to_le_bytes());
                push_str(out, reason);
            }
            Body::UpsertJobDef {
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
            } => {
                if name.len() > MAX_WORKFLOW_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "job_name",
                        len: name.len(),
                        limit: MAX_WORKFLOW_NAME_BYTES,
                    });
                }
                if timezone.len() > MAX_WORKFLOW_SHORT_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "job_timezone",
                        len: timezone.len(),
                        limit: MAX_WORKFLOW_SHORT_BYTES,
                    });
                }
                if schedule_expr.len() > MAX_WORKFLOW_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "job_schedule",
                        len: schedule_expr.len(),
                        limit: MAX_WORKFLOW_NAME_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_JOB_DEF.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(job_id.as_bytes());
                push_str(out, name);
                push_str(out, timezone);
                push_str(out, schedule_expr);
                out.extend_from_slice(&grace_ns.to_le_bytes());
                out.extend_from_slice(&timeout_ns.to_le_bytes());
                out.push(overlap_policy.code());
                out.push(u8::from(*enabled));
            }
            Body::UpsertJobRun {
                org,
                project,
                job_id,
                run_id,
                scheduled_at_ns,
                schedule_zone,
                schedule_fold,
                state,
            } => {
                if schedule_zone.len() > MAX_WORKFLOW_SHORT_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "schedule_zone",
                        len: schedule_zone.len(),
                        limit: MAX_WORKFLOW_SHORT_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_JOB_RUN.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(job_id.as_bytes());
                out.extend_from_slice(run_id.as_bytes());
                out.extend_from_slice(&scheduled_at_ns.to_le_bytes());
                push_str(out, schedule_zone);
                out.push(*schedule_fold);
                out.push(state.code());
            }
            Body::RecordJobAttempt {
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
            } => {
                out.extend_from_slice(&TAG_RECORD_JOB_ATTEMPT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(job_id.as_bytes());
                out.extend_from_slice(run_id.as_bytes());
                out.extend_from_slice(attempt_id.as_bytes());
                out.extend_from_slice(&attempt_no.to_le_bytes());
                out.push(state.code());
                out.extend_from_slice(&started_at_ns.to_le_bytes());
                out.extend_from_slice(&finished_at_ns.to_le_bytes());
                out.extend_from_slice(&exit_code.to_le_bytes());
                out.extend_from_slice(summary_digest);
            }
            Body::ClaimOutboxIntent {
                org,
                intent_id,
                worker_id,
                lease_until_ns,
            } => {
                out.extend_from_slice(&TAG_CLAIM_OUTBOX_INTENT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(intent_id.as_bytes());
                out.extend_from_slice(worker_id.as_bytes());
                out.extend_from_slice(&lease_until_ns.to_le_bytes());
            }
            Body::CompleteOutboxIntent {
                org,
                intent_id,
                claim_epoch,
                outcome,
            } => {
                out.extend_from_slice(&TAG_COMPLETE_OUTBOX_INTENT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(intent_id.as_bytes());
                out.extend_from_slice(&claim_epoch.to_le_bytes());
                out.push(outcome.code());
            }
            Body::UpsertRelease {
                org,
                project,
                release_id,
                version_label,
                commit_sha,
                parent_releases,
            } => {
                if version_label.len() > MAX_WORKFLOW_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "release_version",
                        len: version_label.len(),
                        limit: MAX_WORKFLOW_NAME_BYTES,
                    });
                }
                if commit_sha.len() > MAX_WORKFLOW_SHORT_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "commit_sha",
                        len: commit_sha.len(),
                        limit: MAX_WORKFLOW_SHORT_BYTES,
                    });
                }
                if parent_releases.len() > MAX_PARENT_RELEASES {
                    return Err(CommandError::Oversized {
                        kind: "parent_releases",
                        len: parent_releases.len(),
                        limit: MAX_PARENT_RELEASES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_RELEASE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(release_id.as_bytes());
                push_str(out, version_label);
                push_str(out, commit_sha);
                out.extend_from_slice(&(parent_releases.len() as u16).to_le_bytes());
                for p in parent_releases {
                    out.extend_from_slice(p.as_bytes());
                }
            }
            Body::RecordDeploy {
                org,
                project,
                deploy_id,
                release_id,
                environment,
                actor,
            } => {
                if environment.len() > MAX_WORKFLOW_SHORT_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "environment",
                        len: environment.len(),
                        limit: MAX_WORKFLOW_SHORT_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_RECORD_DEPLOY.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(deploy_id.as_bytes());
                out.extend_from_slice(release_id.as_bytes());
                push_str(out, environment);
                out.extend_from_slice(actor.as_bytes());
            }
            Body::UpsertGitLabLink {
                org,
                project,
                link_id,
                entity_id,
                project_path,
                external_iid,
                external_url,
            } => {
                if project_path.len() > MAX_WORKFLOW_TITLE_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "gitlab_project_path",
                        len: project_path.len(),
                        limit: MAX_WORKFLOW_TITLE_BYTES,
                    });
                }
                if external_url.len() > MAX_WORKFLOW_URL_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "gitlab_url",
                        len: external_url.len(),
                        limit: MAX_WORKFLOW_URL_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_GITLAB_LINK.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(link_id.as_bytes());
                out.extend_from_slice(entity_id.as_bytes());
                push_str(out, project_path);
                out.extend_from_slice(&external_iid.to_le_bytes());
                push_str(out, external_url);
            }
            Body::DeleteGitLabLink {
                org,
                project,
                link_id,
            } => {
                out.extend_from_slice(&TAG_DELETE_GITLAB_LINK.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(link_id.as_bytes());
            }
            Body::UpsertEventWebhook {
                org,
                project,
                webhook_id,
                name,
                url,
                secret_key_id,
                events_mask,
                enabled,
            } => {
                if name.len() > MAX_WORKFLOW_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "webhook_name",
                        len: name.len(),
                        limit: MAX_WORKFLOW_NAME_BYTES,
                    });
                }
                if url.len() > MAX_WORKFLOW_URL_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "webhook_url",
                        len: url.len(),
                        limit: MAX_WORKFLOW_URL_BYTES,
                    });
                }
                if secret_key_id.len() > MAX_WORKFLOW_SHORT_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "webhook_secret_key_id",
                        len: secret_key_id.len(),
                        limit: MAX_WORKFLOW_SHORT_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_EVENT_WEBHOOK.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(webhook_id.as_bytes());
                push_str(out, name);
                push_str(out, url);
                push_str(out, secret_key_id);
                out.extend_from_slice(&events_mask.to_le_bytes());
                out.push(u8::from(*enabled));
            }
            Body::DeleteEventWebhook {
                org,
                project,
                webhook_id,
            } => {
                out.extend_from_slice(&TAG_DELETE_EVENT_WEBHOOK.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(webhook_id.as_bytes());
            }
            Body::UpsertNotificationDest {
                org,
                dest_id,
                name,
                kind,
                endpoint,
                secret_ref,
                recipient_tz,
                enabled,
            } => {
                if name.len() > MAX_WORKFLOW_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "dest_name",
                        len: name.len(),
                        limit: MAX_WORKFLOW_NAME_BYTES,
                    });
                }
                if endpoint.len() > MAX_WORKFLOW_URL_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "dest_endpoint",
                        len: endpoint.len(),
                        limit: MAX_WORKFLOW_URL_BYTES,
                    });
                }
                if secret_ref.len() > MAX_WORKFLOW_NAME_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "dest_secret_ref",
                        len: secret_ref.len(),
                        limit: MAX_WORKFLOW_NAME_BYTES,
                    });
                }
                if recipient_tz.len() > MAX_WORKFLOW_SHORT_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "recipient_tz",
                        len: recipient_tz.len(),
                        limit: MAX_WORKFLOW_SHORT_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_UPSERT_NOTIFICATION_DEST.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(dest_id.as_bytes());
                push_str(out, name);
                out.push(kind.code());
                push_str(out, endpoint);
                push_str(out, secret_ref);
                push_str(out, recipient_tz);
                out.push(u8::from(*enabled));
            }
            Body::DeleteNotificationDest { org, dest_id } => {
                out.extend_from_slice(&TAG_DELETE_NOTIFICATION_DEST.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(dest_id.as_bytes());
            }
            Body::CommitArtifactRef {
                org,
                project,
                artifact_id,
                owner_slot,
                reservation_id,
                fragment_count,
                total_bytes,
                content_sha256,
                fragments_verified,
            } => {
                out.extend_from_slice(&TAG_COMMIT_ARTIFACT_REF.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(artifact_id.as_bytes());
                out.extend_from_slice(&owner_slot.to_le_bytes());
                out.extend_from_slice(reservation_id.as_bytes());
                out.extend_from_slice(&fragment_count.to_le_bytes());
                out.extend_from_slice(&total_bytes.to_le_bytes());
                out.extend_from_slice(content_sha256);
                out.push(u8::from(*fragments_verified));
            }
            Body::CancelArtifactRef {
                org,
                project,
                artifact_id,
                owner_slot,
                reservation_id,
            } => {
                out.extend_from_slice(&TAG_CANCEL_ARTIFACT_REF.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(artifact_id.as_bytes());
                out.extend_from_slice(&owner_slot.to_le_bytes());
                out.extend_from_slice(reservation_id.as_bytes());
            }
            Body::AppendReplayCheckpoint {
                org,
                project,
                replay_id,
                seq,
                timestamp_ns,
                chunk_id,
                chunk_digest,
                retention_deadline_ns,
            } => {
                out.extend_from_slice(&TAG_APPEND_REPLAY_CHECKPOINT.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(replay_id.as_bytes());
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&timestamp_ns.to_le_bytes());
                out.extend_from_slice(chunk_id.as_bytes());
                out.extend_from_slice(chunk_digest);
                out.extend_from_slice(&retention_deadline_ns.to_le_bytes());
            }
            Body::AppendLifecycleEvidence {
                org,
                project,
                source_cursor_index,
                summary_digest,
                reason,
                outbox_intent,
            } => {
                if reason.len() > MAX_WORKFLOW_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "lifecycle_evidence_reason",
                        len: reason.len(),
                        limit: MAX_WORKFLOW_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_APPEND_LIFECYCLE_EVIDENCE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(&source_cursor_index.to_le_bytes());
                out.extend_from_slice(summary_digest);
                push_str(out, reason);
                encode_opt_outbox_intent(out, outbox_intent.as_ref())?;
            }
            Body::CheckpointLifecycleWorker {
                org,
                project,
                checkpoint_seq,
                outbox_intent,
            } => {
                out.extend_from_slice(&TAG_CHECKPOINT_LIFECYCLE_WORKER.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(&checkpoint_seq.to_le_bytes());
                encode_opt_outbox_intent(out, outbox_intent.as_ref())?;
            }
            Body::ExpireLifecycleEvidence {
                org,
                project,
                now_ns,
                gap_commit_allowed,
                gap_reason,
            } => {
                if gap_reason.len() > MAX_WORKFLOW_REASON_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "lifecycle_gap_reason",
                        len: gap_reason.len(),
                        limit: MAX_WORKFLOW_REASON_BYTES,
                    });
                }
                out.extend_from_slice(&TAG_EXPIRE_LIFECYCLE_EVIDENCE.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(&now_ns.to_le_bytes());
                out.push(u8::from(*gap_commit_allowed));
                push_str(out, gap_reason);
            }
            Body::BeginEntityDeletion {
                op_id,
                org,
                project,
                kind,
                entity_id,
                coverage_epoch,
                required_voters,
            } => {
                if required_voters.len() > MAX_COVERAGE_DISKS {
                    return Err(CommandError::Oversized {
                        kind: "entity_required_voters",
                        len: required_voters.len(),
                        limit: MAX_COVERAGE_DISKS,
                    });
                }
                out.extend_from_slice(&TAG_BEGIN_ENTITY_DELETION.to_le_bytes());
                out.extend_from_slice(op_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.push(match kind {
                    EntityKind::Replay => 1,
                    EntityKind::Profile => 2,
                    EntityKind::Artifact => 3,
                });
                out.extend_from_slice(entity_id.as_bytes());
                out.extend_from_slice(&coverage_epoch.to_le_bytes());
                out.extend_from_slice(&(required_voters.len() as u16).to_le_bytes());
                for v in required_voters {
                    v.encode(out);
                }
            }
            Body::RecordEntityDeletionAck {
                org,
                project,
                op_id,
                ack,
            } => {
                out.extend_from_slice(&TAG_RECORD_ENTITY_DELETION_ACK.to_le_bytes());
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(op_id.as_bytes());
                ack.encode(out);
            }
        }
        Ok(())
    }

    fn decode(src: &[u8], pos: &mut usize) -> Result<Body, CommandError> {
        let tag = read_u16(src, pos)?;
        match tag {
            TAG_ADD_NODE => {
                let node_id = read_u64(src, pos)?;
                let incarnation = read_u64(src, pos)?;
                let failure_domain = read_str(src, pos, MAX_NODE_LABEL_BYTES, "failure_domain")?;
                let storage_identity =
                    read_str(src, pos, MAX_NODE_LABEL_BYTES, "storage_identity")?;
                let format_version = read_u16(src, pos)?;
                let layout_version = read_u16(src, pos)?;
                let drained = read_bool(src, pos)?;
                let healthy = read_bool(src, pos)?;
                Ok(Body::AddNode(NodeRecord {
                    node_id,
                    incarnation,
                    failure_domain,
                    storage_identity,
                    format_version,
                    layout_version,
                    drained,
                    healthy,
                }))
            }
            TAG_REMOVE_NODE => Ok(Body::RemoveNode {
                node_id: read_u64(src, pos)?,
            }),
            TAG_REPLACE_NODE => Ok(Body::ReplaceNode {
                node_id: read_u64(src, pos)?,
                new_incarnation: read_u64(src, pos)?,
                storage_identity: read_str(src, pos, MAX_NODE_LABEL_BYTES, "storage_identity")?,
                failure_domain: read_str(src, pos, MAX_NODE_LABEL_BYTES, "failure_domain")?,
            }),
            TAG_SET_LAYOUT => {
                let group = decode_group_kind(src, pos)?;
                let count = read_u16(src, pos)? as usize;
                if count > 16 {
                    return Err(CommandError::Oversized {
                        kind: "layout_voters",
                        len: count,
                        limit: 16,
                    });
                }
                let mut voters = Vec::with_capacity(count);
                for _ in 0..count {
                    voters.push(read_u64(src, pos)?);
                }
                Ok(Body::SetLayout { group, voters })
            }
            TAG_ADVANCE_POLICY_EPOCH => Ok(Body::AdvancePolicyEpoch {
                org: read_id(src, pos)?,
                new_epoch: read_u64(src, pos)?,
            }),
            TAG_SET_CLOSING_ORG => Ok(Body::SetClosingOrg {
                org: read_id(src, pos)?,
                closing: read_bool(src, pos)?,
            }),
            TAG_SET_CLOSING_PROJECT => Ok(Body::SetClosingProject {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                closing: read_bool(src, pos)?,
            }),
            TAG_RECORD_AUTHORITY_BARRIER => {
                let org = read_id(src, pos)?;
                let has_project = read_bool(src, pos)?;
                let project = if has_project {
                    Some(read_id(src, pos)?)
                } else {
                    None
                };
                let barrier_epoch = read_u64(src, pos)?;
                let tombstone = read_bool(src, pos)?;
                Ok(Body::RecordAuthorityBarrier {
                    org,
                    project,
                    barrier_epoch,
                    tombstone,
                })
            }
            TAG_PUT_BOOK => Ok(Body::PutBookRecord {
                org: read_id(src, pos)?,
                book_id: read_id(src, pos)?,
                value: read_bytes(src, pos, MAX_BOOK_VALUE_BYTES, "book_value")?,
            }),
            TAG_DELETE_BOOK => Ok(Body::DeleteBookRecord {
                org: read_id(src, pos)?,
                book_id: read_id(src, pos)?,
            }),
            TAG_PUT_INSTANCE => {
                let key = read_str(src, pos, MAX_INSTANCE_KEY_BYTES, "instance_key")?;
                if key.is_empty() {
                    return Err(CommandError::InvalidField("empty instance_key"));
                }
                let value = read_bytes(src, pos, MAX_INSTANCE_VALUE_BYTES, "instance_value")?;
                Ok(Body::PutInstanceRecord { key, value })
            }
            TAG_RECORD_LOGIN => Ok(Body::RecordLogin {
                principal: read_id(src, pos)?,
                session_id: read_id(src, pos)?,
                expires_at_ns: read_i64(src, pos)?,
                state_tag: read_u8(src, pos)?,
            }),
            TAG_PUT_ADMISSION => Ok(Body::PutAdmissionRecord {
                reservation_id: read_id(src, pos)?,
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                slot: read_u16(src, pos)?,
                policy_epoch: read_u64(src, pos)?,
                bytes: read_u64(src, pos)?,
                series: read_u32(src, pos)?,
                state: read_u8(src, pos)?,
            }),
            TAG_PUT_SETTLEMENT => Ok(Body::PutSettlementWindow {
                window_id: read_u64(src, pos)?,
                scope: read_id(src, pos)?,
                admitted_bytes: read_u64(src, pos)?,
                settled_bytes: read_u64(src, pos)?,
                record_count: read_u64(src, pos)?,
            }),
            TAG_RESERVE_ADMISSION => {
                let reservation_id = read_id(src, pos)?;
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let source = read_id(src, pos)?;
                let batch_id = read_id(src, pos)?;
                let batch_hash = read_fixed_32(src, pos)?;
                let slot = read_u16(src, pos)?;
                let policy_epoch = read_u64(src, pos)?;
                let admitted_bytes = read_u64(src, pos)?;
                let n = read_u16(src, pos)? as usize;
                if n > MAX_RESERVATION_SERIES_IDS {
                    return Err(CommandError::Oversized {
                        kind: "reservation_series_ids",
                        len: n,
                        limit: MAX_RESERVATION_SERIES_IDS,
                    });
                }
                if *pos + n * 16 > src.len() {
                    return Err(CommandError::Truncated);
                }
                let mut new_canonical_series_ids = Vec::with_capacity(n);
                for _ in 0..n {
                    let mut sid = [0u8; 16];
                    sid.copy_from_slice(&src[*pos..*pos + 16]);
                    *pos += 16;
                    new_canonical_series_ids.push(sid);
                }
                let new_fields_count = read_u32(src, pos)?;
                Ok(Body::ReserveAdmission {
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
                })
            }
            TAG_FINALIZE_ADMISSION => Ok(Body::FinalizeAdmission {
                group: read_id(src, pos)?,
                slot: read_u16(src, pos)?,
                index: read_u64(src, pos)?,
                reservation_id: read_id(src, pos)?,
                batch_id: read_id(src, pos)?,
                org: read_id(src, pos)?,
            }),
            TAG_CANCEL_RESERVATION => {
                let reservation_id = read_id(src, pos)?;
                let org = read_id(src, pos)?;
                let phase = match read_u8(src, pos)? {
                    0 => CancelPhase::Begin,
                    1 => {
                        let ev_res = read_id(src, pos)?;
                        let group = read_id(src, pos)?;
                        let slot = read_u16(src, pos)?;
                        let fence_index = read_u64(src, pos)?;
                        let read_index = read_u64(src, pos)?;
                        let linearizable = read_bool(src, pos)?;
                        let outcome = match read_u8(src, pos)? {
                            0 => CancelEvidenceOutcome::FenceWon,
                            1 => CancelEvidenceOutcome::BatchWon {
                                batch_id: read_id(src, pos)?,
                                batch_index: read_u64(src, pos)?,
                            },
                            _ => return Err(CommandError::InvalidField("cancel_evidence_outcome")),
                        };
                        CancelPhase::Complete {
                            evidence: CancelEvidence {
                                reservation_id: ev_res,
                                group,
                                slot,
                                fence_index,
                                read_index,
                                outcome,
                                linearizable,
                            },
                        }
                    }
                    _ => return Err(CommandError::InvalidField("cancel_phase")),
                };
                Ok(Body::CancelReservation {
                    reservation_id,
                    org,
                    phase,
                })
            }
            TAG_SET_QUOTA => Ok(Body::SetQuota {
                target: QuotaTarget::decode(src, pos)?,
                byte_cap: read_u64(src, pos)?,
                series_cap: read_u64(src, pos)?,
                field_cap: read_u64(src, pos)?,
                principal: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_POLICY_CHANGE => {
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let source = read_id(src, pos)?;
                let policy_revision = read_u64(src, pos)?;
                let policy_hash = read_fixed_32(src, pos)?;
                let tier = read_u8(src, pos)?;
                let byte_cap = read_u64(src, pos)?;
                let series_cap = read_u64(src, pos)?;
                let field_cap = read_u64(src, pos)?;
                let operation_id = if read_bool(src, pos)? {
                    Some(read_id(src, pos)?)
                } else {
                    None
                };
                let n_slots = read_u16(src, pos)? as usize;
                if n_slots > MAX_SAGA_SLOTS {
                    return Err(CommandError::Oversized {
                        kind: "saga_target_slots",
                        len: n_slots,
                        limit: MAX_SAGA_SLOTS,
                    });
                }
                let mut target_slots = Vec::with_capacity(n_slots);
                for _ in 0..n_slots {
                    target_slots.push(read_u16(src, pos)?);
                }
                Ok(Body::PolicyChange {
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
                })
            }
            TAG_BEGIN_FENCE => {
                let operation_id = read_id(src, pos)?;
                let kind = SagaKind::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("saga_kind"))?;
                let org = read_id(src, pos)?;
                let project = if read_bool(src, pos)? {
                    Some(read_id(src, pos)?)
                } else {
                    None
                };
                let source = if read_bool(src, pos)? {
                    Some(read_id(src, pos)?)
                } else {
                    None
                };
                let n_slots = read_u16(src, pos)? as usize;
                if n_slots > MAX_SAGA_SLOTS {
                    return Err(CommandError::Oversized {
                        kind: "saga_target_slots",
                        len: n_slots,
                        limit: MAX_SAGA_SLOTS,
                    });
                }
                let mut target_slots = Vec::with_capacity(n_slots);
                for _ in 0..n_slots {
                    target_slots.push(read_u16(src, pos)?);
                }
                Ok(Body::BeginFence {
                    operation_id,
                    kind,
                    org,
                    project,
                    source,
                    target_slots,
                })
            }
            TAG_RECORD_BARRIER => Ok(Body::RecordBarrier {
                operation_id: read_id(src, pos)?,
                org: read_id(src, pos)?,
                slot: read_u16(src, pos)?,
                barrier_index: read_u64(src, pos)?,
            }),
            TAG_COMPLETE_FENCE => Ok(Body::CompleteFence {
                operation_id: read_id(src, pos)?,
                org: read_id(src, pos)?,
            }),
            TAG_DELETE_SCOPE => {
                let operation_id = read_id(src, pos)?;
                let org = read_id(src, pos)?;
                let project = if read_bool(src, pos)? {
                    Some(read_id(src, pos)?)
                } else {
                    None
                };
                let n_slots = read_u16(src, pos)? as usize;
                if n_slots > MAX_SAGA_SLOTS {
                    return Err(CommandError::Oversized {
                        kind: "saga_target_slots",
                        len: n_slots,
                        limit: MAX_SAGA_SLOTS,
                    });
                }
                let mut target_slots = Vec::with_capacity(n_slots);
                for _ in 0..n_slots {
                    target_slots.push(read_u16(src, pos)?);
                }
                Ok(Body::DeleteScope {
                    operation_id,
                    org,
                    project,
                    target_slots,
                })
            }
            TAG_AUDIT => Ok(Body::Audit {
                audit_id: read_id(src, pos)?,
                principal: read_id(src, pos)?,
                org: read_id(src, pos)?,
                action: AuditAction::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("audit_action"))?,
                target_id: read_id(src, pos)?,
                policy_epoch: read_u64(src, pos)?,
                outcome_code: read_u8(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_SETTLE_WINDOW => Ok(Body::SettleWindow {
                window_id: read_u64(src, pos)?,
                scope: read_id(src, pos)?,
                add_admitted_bytes: read_u64(src, pos)?,
                add_settled_bytes: read_u64(src, pos)?,
                add_record_count: read_u64(src, pos)?,
            }),
            TAG_PUT_PLAN => Ok(Body::PutPlanRecord {
                org: read_id(src, pos)?,
                plan_id: read_id(src, pos)?,
                payload_hash: read_fixed_32(src, pos)?,
                cost_units: read_u64(src, pos)?,
            }),
            TAG_PUT_EVALUATION => Ok(Body::PutEvaluationRecord {
                org: read_id(src, pos)?,
                rule_id: read_id(src, pos)?,
                eval_at_ns: read_i64(src, pos)?,
                state_tag: read_u8(src, pos)?,
                value_bits: read_u64(src, pos)?,
            }),
            TAG_BEGIN_ERASURE_OP => {
                let op_id = read_id(src, pos)?;
                let coverage_epoch = read_u64(src, pos)?;
                let group = read_id(src, pos)?;
                let mode = ControlErasureMode::decode(src, pos)?;
                let deny_fence_index = read_u64(src, pos)?;
                let deny_epoch = read_u64(src, pos)?;
                let n = read_u16(src, pos)? as usize;
                if n > MAX_COVERAGE_DISKS {
                    return Err(CommandError::Oversized {
                        kind: "erasure_initial_voters",
                        len: n,
                        limit: MAX_COVERAGE_DISKS,
                    });
                }
                let mut initial_voters = Vec::with_capacity(n);
                for _ in 0..n {
                    initial_voters.push(VoterDiskId::decode(src, pos)?);
                }
                Ok(Body::BeginErasureOp {
                    op_id,
                    coverage_epoch,
                    group,
                    mode,
                    deny_fence_index,
                    deny_epoch,
                    initial_voters,
                })
            }
            TAG_RECORD_VOTER_ERASURE_ACK => {
                if *pos + VoterErasureAck::ENCODED_LEN > src.len() {
                    return Err(CommandError::Truncated);
                }
                let ack = VoterErasureAck::decode(&src[*pos..*pos + VoterErasureAck::ENCODED_LEN])
                    .map_err(|_| CommandError::InvalidField("voter_erasure_ack"))?;
                *pos += VoterErasureAck::ENCODED_LEN;
                Ok(Body::RecordVoterErasureAck { ack })
            }
            TAG_WITHDRAW_VOTER_ERASURE_ACK => Ok(Body::WithdrawVoterErasureAck {
                voter: read_u64(src, pos)?,
                incarnation: read_u64(src, pos)?,
                op_id: read_id(src, pos)?,
                coverage_epoch: read_u64(src, pos)?,
            }),
            TAG_REGISTER_DISK_REPLACEMENT => Ok(Body::RegisterDiskReplacement {
                op_id: read_id(src, pos)?,
                coverage_epoch: read_u64(src, pos)?,
                voter: read_u64(src, pos)?,
                old_incarnation: read_u64(src, pos)?,
                new_incarnation: read_u64(src, pos)?,
            }),
            TAG_CONFIRM_RETIRED_DISK_GONE => Ok(Body::ConfirmRetiredDiskGone {
                op_id: read_id(src, pos)?,
                coverage_epoch: read_u64(src, pos)?,
                voter: read_u64(src, pos)?,
                incarnation: read_u64(src, pos)?,
            }),
            TAG_PLACE_LEGAL_HOLD => {
                let len = read_u32(src, pos)? as usize;
                if *pos + len > src.len() {
                    return Err(CommandError::Truncated);
                }
                let hold = LegalHoldRecord::decode(&src[*pos..*pos + len])?;
                *pos += len;
                Ok(Body::PlaceLegalHold { hold })
            }
            TAG_RELEASE_LEGAL_HOLD => Ok(Body::ReleaseLegalHold {
                hold_id: read_id(src, pos)?,
                org: read_id(src, pos)?,
            }),
            TAG_RECORD_ERASURE_RECEIPT => Ok(Body::RecordErasureReceipt {
                receipt: ErasureReceipt::decode(src, pos)?,
            }),
            TAG_BOOTSTRAP_INSTANCE => Ok(Body::BootstrapInstance {
                bootstrap_token_hash: read_fixed_32(src, pos)?,
                admin_user_id: read_id(src, pos)?,
                admin_email: read_str(src, pos, MAX_NAME_BYTES, "admin_email")?,
                password_hash: read_bytes(src, pos, MAX_PASSWORD_HASH_BYTES, "password_hash")?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
            }),
            TAG_UPSERT_ORG => Ok(Body::UpsertOrg {
                org: read_id(src, pos)?,
                name: read_str(src, pos, MAX_NAME_BYTES, "org_name")?,
                enabled: read_bool(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_UPSERT_PROJECT => Ok(Body::UpsertProject {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                name: read_str(src, pos, MAX_NAME_BYTES, "project_name")?,
                enabled: read_bool(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_UPSERT_USER => Ok(Body::UpsertUser {
                user: read_id(src, pos)?,
                email: read_str(src, pos, MAX_NAME_BYTES, "user_email")?,
                password_hash: read_bytes(src, pos, MAX_PASSWORD_HASH_BYTES, "password_hash")?,
                instance_admin: read_bool(src, pos)?,
                enabled: read_bool(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_UPSERT_TEAM => Ok(Body::UpsertTeam {
                org: read_id(src, pos)?,
                team: read_id(src, pos)?,
                name: read_str(src, pos, MAX_NAME_BYTES, "team_name")?,
                members: decode_id_set(src, pos, MAX_TEAM_MEMBERS, "team_members")?,
                projects: decode_id_set(src, pos, MAX_TEAM_PROJECTS, "team_projects")?,
                permissions: decode_permissions(src, pos)?,
                enabled: read_bool(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_REVOKE_TEAM => Ok(Body::RevokeTeam {
                org: read_id(src, pos)?,
                team: read_id(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_UPSERT_MEMBERSHIP => Ok(Body::UpsertMembership {
                org: read_id(src, pos)?,
                user: read_id(src, pos)?,
                org_admin: read_bool(src, pos)?,
                active: read_bool(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_REVOKE_MEMBERSHIP => Ok(Body::RevokeMembership {
                org: read_id(src, pos)?,
                user: read_id(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_UPSERT_ROLE_GRANT => Ok(Body::UpsertRoleGrant {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                principal: read_id(src, pos)?,
                permissions: decode_permissions(src, pos)?,
                enabled: read_bool(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_REVOKE_ROLE_GRANT => Ok(Body::RevokeRoleGrant {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                principal: read_id(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_CREATE_SESSION => Ok(Body::CreateSession {
                principal: read_id(src, pos)?,
                session_id: read_id(src, pos)?,
                session_token_hash: read_fixed_32(src, pos)?,
                csrf_token_hash: read_fixed_32(src, pos)?,
                expires_at_ns: read_i64(src, pos)?,
            }),
            TAG_ROTATE_SESSION => Ok(Body::RotateSession {
                principal: read_id(src, pos)?,
                old_session_id: read_id(src, pos)?,
                new_session_id: read_id(src, pos)?,
                new_session_token_hash: read_fixed_32(src, pos)?,
                new_csrf_token_hash: read_fixed_32(src, pos)?,
                new_expires_at_ns: read_i64(src, pos)?,
            }),
            TAG_REVOKE_SESSION => Ok(Body::RevokeSession {
                principal: read_id(src, pos)?,
                session_id: read_id(src, pos)?,
            }),
            TAG_SET_TOTP => {
                let principal = read_id(src, pos)?;
                let encrypted_secret_envelope =
                    read_bytes(src, pos, MAX_TOTP_ENVELOPE_BYTES, "totp_envelope")?;
                let key_id = read_str(src, pos, MAX_KEY_ID_BYTES, "totp_key_id")?;
                let enabled = read_bool(src, pos)?;
                let n = read_u8(src, pos)? as usize;
                if n > MAX_RECOVERY_CODES {
                    return Err(CommandError::Oversized {
                        kind: "recovery_codes",
                        len: n,
                        limit: MAX_RECOVERY_CODES,
                    });
                }
                let mut recovery_code_hashes = Vec::with_capacity(n);
                for _ in 0..n {
                    recovery_code_hashes.push(read_fixed_32(src, pos)?);
                }
                Ok(Body::SetTotp {
                    principal,
                    encrypted_secret_envelope,
                    key_id,
                    enabled,
                    recovery_code_hashes,
                })
            }
            TAG_CONSUME_TOTP_STEP => Ok(Body::ConsumeTotpStep {
                principal: read_id(src, pos)?,
                step: read_u64(src, pos)?,
            }),
            TAG_CONSUME_RECOVERY_CODE => Ok(Body::ConsumeRecoveryCode {
                principal: read_id(src, pos)?,
                code_hash: read_fixed_32(src, pos)?,
            }),
            TAG_ISSUE_API_TOKEN => Ok(Body::IssueApiToken {
                org: read_id(src, pos)?,
                token_id: read_id(src, pos)?,
                principal: read_id(src, pos)?,
                token_hash: read_fixed_32(src, pos)?,
                projects: decode_id_set(src, pos, MAX_TOKEN_PROJECTS, "token_projects")?,
                permissions: decode_permissions(src, pos)?,
                expires_at_ns: read_i64(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_REVOKE_API_TOKEN => Ok(Body::RevokeApiToken {
                org: read_id(src, pos)?,
                token_id: read_id(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_GRANT_ELEVATION => Ok(Body::GrantElevation {
                elevation_id: read_id(src, pos)?,
                principal: read_id(src, pos)?,
                session_id: read_id(src, pos)?,
                orgs: decode_id_set(src, pos, MAX_ELEVATION_ORGS, "elevation_orgs")?,
                ttl_ns: read_i64(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_REVOKE_ELEVATION => Ok(Body::RevokeElevation {
                elevation_id: read_id(src, pos)?,
                principal: read_id(src, pos)?,
            }),
            TAG_ONBOARD_SOURCE => {
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let source = read_id(src, pos)?;
                let name = read_str(src, pos, MAX_NAME_BYTES, "source_name")?;
                let kind = SourceKind::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("source_kind"))?;
                let class = SourceClassPolicy::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("source_class"))?;
                let n_orig = read_u16(src, pos)? as usize;
                if n_orig > MAX_ALLOWED_ORIGINS {
                    return Err(CommandError::Oversized {
                        kind: "allowed_origins",
                        len: n_orig,
                        limit: MAX_ALLOWED_ORIGINS,
                    });
                }
                let mut allowed_origins = Vec::with_capacity(n_orig);
                for _ in 0..n_orig {
                    allowed_origins.push(read_str(src, pos, MAX_ORIGIN_BYTES, "origin")?);
                }
                let credential_hash = read_fixed_32(src, pos)?;
                let actor = read_id(src, pos)?;
                let audit_id = read_id(src, pos)?;
                let request_id = read_id(src, pos)?;
                let reason = read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?;
                Ok(Body::OnboardSource {
                    org,
                    project,
                    source,
                    name,
                    kind,
                    class,
                    allowed_origins,
                    credential_hash,
                    actor,
                    audit_id,
                    request_id,
                    reason,
                })
            }
            TAG_PUBLISH_TYPED_SOURCE_POLICY => {
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let source = read_id(src, pos)?;
                let policy_revision = read_u64(src, pos)?;
                let class = SourceClassPolicy::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("policy_class"))?;
                let n_sig = read_u8(src, pos)? as usize;
                if n_sig > SIGNALS {
                    return Err(CommandError::InvalidField("allowed_signals_len"));
                }
                let mut allowed_signals = Vec::with_capacity(n_sig);
                for _ in 0..n_sig {
                    allowed_signals.push(
                        Signal::from_code(read_u8(src, pos)?)
                            .ok_or(CommandError::InvalidField("allowed_signal"))?,
                    );
                }
                let n_tpl = read_u16(src, pos)? as usize;
                if n_tpl > MAX_TEMPLATES {
                    return Err(CommandError::Oversized {
                        kind: "templates",
                        len: n_tpl,
                        limit: MAX_TEMPLATES,
                    });
                }
                let mut templates = Vec::with_capacity(n_tpl);
                for _ in 0..n_tpl {
                    templates.push(LogTemplateSpec::decode(src, pos)?);
                }
                let restricted_raw = if read_bool(src, pos)? {
                    Some(RestrictedRawPolicySpec::decode(src, pos)?)
                } else {
                    None
                };
                let source_policy_days = read_u16(src, pos)?;
                let signing = Ed25519SigningMeta::decode(src, pos)?;
                let byte_cap = read_u64(src, pos)?;
                let series_cap = read_u64(src, pos)?;
                let field_cap = read_u64(src, pos)?;
                let actor = read_id(src, pos)?;
                let audit_id = read_id(src, pos)?;
                let request_id = read_id(src, pos)?;
                let reason = read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?;
                Ok(Body::PublishTypedSourcePolicy {
                    org,
                    project,
                    source,
                    policy_revision,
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
                    audit_id,
                    request_id,
                    reason,
                })
            }
            TAG_ROTATE_SOURCE_CREDENTIAL => Ok(Body::RotateSourceCredential {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source: read_id(src, pos)?,
                new_credential_hash: read_fixed_32(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_REVOKE_SOURCE => Ok(Body::RevokeSource {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source: read_id(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_SET_RESTRICTED_SOURCE_READER => Ok(Body::SetRestrictedSourceReader {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source: read_id(src, pos)?,
                principal: read_id(src, pos)?,
                enabled: read_bool(src, pos)?,
                actor: read_id(src, pos)?,
                audit_id: read_id(src, pos)?,
                request_id: read_id(src, pos)?,
                reason: read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?,
            }),
            TAG_SET_RETENTION_OVERRIDE => {
                let org = read_id(src, pos)?;
                let project = if read_bool(src, pos)? {
                    Some(read_id(src, pos)?)
                } else {
                    None
                };
                let kind = RetentionKind::decode(src, pos)?;
                let days = read_u16(src, pos)?;
                let actor = read_id(src, pos)?;
                let audit_id = read_id(src, pos)?;
                let request_id = read_id(src, pos)?;
                let reason = read_str(src, pos, MAX_AUDIT_REASON_BYTES, "audit_reason")?;
                Ok(Body::SetRetentionOverride {
                    org,
                    project,
                    kind,
                    days,
                    actor,
                    audit_id,
                    request_id,
                    reason,
                })
            }
            TAG_PRUNE_EXPIRED_AUTH_STATE => Ok(Body::PruneExpiredAuthState {
                now_ns: read_i64(src, pos)?,
            }),
            TAG_UPSERT_RULE => {
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let rule_id = read_id(src, pos)?;
                let kind = RuleKind::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("rule_kind"))?;
                let name = read_str(src, pos, MAX_RULE_NAME_BYTES, "rule_name")?;
                let profile = read_str(src, pos, MAX_RULE_PROFILE_BYTES, "rule_profile")?;
                let expr = read_str(src, pos, MAX_RULE_EXPR_BYTES, "rule_expr")?;
                let interval_ns = read_i64(src, pos)?;
                let for_duration_ns = read_i64(src, pos)?;
                let keep_firing_for_ns = read_i64(src, pos)?;
                let allow_partial = read_bool(src, pos)?;
                let enabled = read_bool(src, pos)?;
                let labels = decode_kv_pairs(src, pos, MAX_RULE_LABELS, "rule_labels")?;
                let annotations =
                    decode_kv_pairs(src, pos, MAX_RULE_ANNOTATIONS, "rule_annotations")?;
                Ok(Body::UpsertRule {
                    org,
                    project,
                    rule_id,
                    kind,
                    name,
                    profile,
                    expr,
                    interval_ns,
                    for_duration_ns,
                    keep_firing_for_ns,
                    allow_partial,
                    enabled,
                    labels,
                    annotations,
                })
            }
            TAG_DELETE_RULE => Ok(Body::DeleteRule {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                rule_id: read_id(src, pos)?,
            }),
            TAG_COMMIT_RULE_EVAL => {
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let rule_id = read_id(src, pos)?;
                let rule_version = read_u64(src, pos)?;
                let eval_at_ns = read_i64(src, pos)?;
                let leader_epoch = read_u64(src, pos)?;
                let payload_digest = read_fixed_32(src, pos)?;
                let status = ConditionStatus::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("condition_status"))?;
                let since_ns = read_i64(src, pos)?;
                let active_series_count = read_u32(src, pos)?;
                let condition_payload = read_bytes(
                    src,
                    pos,
                    MAX_CONDITION_STATE_PAYLOAD_BYTES,
                    "condition_state_payload",
                )?;
                let n = read_u16(src, pos)? as usize;
                if n > MAX_RULE_OUTBOX_INTENTS {
                    return Err(CommandError::Oversized {
                        kind: "rule_outbox_intents",
                        len: n,
                        limit: MAX_RULE_OUTBOX_INTENTS,
                    });
                }
                let mut outbox_intents = Vec::with_capacity(n);
                for _ in 0..n {
                    outbox_intents.push(RuleOutboxIntent::decode(src, pos)?);
                }
                Ok(Body::CommitRuleEval {
                    org,
                    project,
                    rule_id,
                    rule_version,
                    eval_at_ns,
                    leader_epoch,
                    payload_digest,
                    status,
                    since_ns,
                    active_series_count,
                    condition_payload,
                    outbox_intents,
                })
            }
            TAG_UPSERT_SAVED_VIEW => Ok(Body::UpsertSavedView {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                view_id: read_id(src, pos)?,
                name: read_str(src, pos, MAX_SAVED_VIEW_NAME_BYTES, "saved_view_name")?,
                profile: read_str(src, pos, MAX_RULE_PROFILE_BYTES, "saved_view_profile")?,
                query_expr: read_str(src, pos, MAX_SAVED_VIEW_EXPR_BYTES, "saved_view_expr")?,
                owner: read_id(src, pos)?,
                shared: read_bool(src, pos)?,
            }),
            TAG_DELETE_SAVED_VIEW => Ok(Body::DeleteSavedView {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                view_id: read_id(src, pos)?,
            }),
            TAG_UPSERT_ISSUE_GROUP => Ok(Body::UpsertIssueGroup {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                group_id: read_id(src, pos)?,
                fingerprint: read_fixed_32(src, pos)?,
                grouping_version: read_u32(src, pos)?,
                status: IssueStatus::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("issue_status"))?,
                owner: decode_opt_id(src, pos)?,
                title: read_str(src, pos, MAX_WORKFLOW_TITLE_BYTES, "issue_title")?,
                seen_at_ns: read_i64(src, pos)?,
                add_occurrences: read_u64(src, pos)?,
                resolved_in_release: decode_opt_id(src, pos)?,
            }),
            TAG_RECORD_ISSUE_GAP => Ok(Body::RecordIssueGap {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                group_id: read_id(src, pos)?,
                gap_seq: read_u64(src, pos)?,
                start_ns: read_i64(src, pos)?,
                end_ns: read_i64(src, pos)?,
                reason: read_str(src, pos, MAX_WORKFLOW_REASON_BYTES, "issue_gap_reason")?,
            }),
            TAG_APPLY_ISSUE_CMD => Ok(Body::ApplyIssueCmd {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                group_id: read_id(src, pos)?,
                cmd_id: read_id(src, pos)?,
                actor: read_id(src, pos)?,
                action: IssueActionKind::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("issue_action_kind"))?,
                new_owner: decode_opt_id(src, pos)?,
                resolved_in_release: decode_opt_id(src, pos)?,
                payload_digest: read_fixed_32(src, pos)?,
            }),
            TAG_UPSERT_INCIDENT => Ok(Body::UpsertIncident {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                incident_id: read_id(src, pos)?,
                severity: read_u8(src, pos)?,
                title: read_str(src, pos, MAX_WORKFLOW_TITLE_BYTES, "incident_title")?,
                source_rule_id: decode_opt_id(src, pos)?,
                condition_fresh: read_bool(src, pos)?,
                outbox_intent: decode_opt_outbox_intent(src, pos)?,
            }),
            TAG_TRANSITION_INCIDENT => Ok(Body::TransitionIncident {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                incident_id: read_id(src, pos)?,
                new_status: IncidentStatus::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("incident_status"))?,
                condition_fresh: read_bool(src, pos)?,
                severity: read_u8(src, pos)?,
                bump_impact: read_bool(src, pos)?,
                bump_ack: read_bool(src, pos)?,
                snooze_until_ns: read_i64(src, pos)?,
                maintenance_until_ns: read_i64(src, pos)?,
                outbox_intent: decode_opt_outbox_intent(src, pos)?,
            }),
            TAG_RECORD_INCIDENT_LATE_CMD => Ok(Body::RecordIncidentLateCmd {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                incident_id: read_id(src, pos)?,
                cmd_id: read_id(src, pos)?,
                actor: read_id(src, pos)?,
                stale_version: read_u64(src, pos)?,
                reason: read_str(
                    src,
                    pos,
                    MAX_WORKFLOW_REASON_BYTES,
                    "incident_late_cmd_reason",
                )?,
            }),
            TAG_UPSERT_JOB_DEF => Ok(Body::UpsertJobDef {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                job_id: read_id(src, pos)?,
                name: read_str(src, pos, MAX_WORKFLOW_NAME_BYTES, "job_name")?,
                timezone: read_str(src, pos, MAX_WORKFLOW_SHORT_BYTES, "job_timezone")?,
                schedule_expr: read_str(src, pos, MAX_WORKFLOW_NAME_BYTES, "job_schedule")?,
                grace_ns: read_i64(src, pos)?,
                timeout_ns: read_i64(src, pos)?,
                overlap_policy: JobOverlapPolicy::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("job_overlap_policy"))?,
                enabled: read_bool(src, pos)?,
            }),
            TAG_UPSERT_JOB_RUN => Ok(Body::UpsertJobRun {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                job_id: read_id(src, pos)?,
                run_id: read_id(src, pos)?,
                scheduled_at_ns: read_i64(src, pos)?,
                schedule_zone: read_str(src, pos, MAX_WORKFLOW_SHORT_BYTES, "schedule_zone")?,
                schedule_fold: read_u8(src, pos)?,
                state: JobRunState::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("job_run_state"))?,
            }),
            TAG_RECORD_JOB_ATTEMPT => Ok(Body::RecordJobAttempt {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                job_id: read_id(src, pos)?,
                run_id: read_id(src, pos)?,
                attempt_id: read_id(src, pos)?,
                attempt_no: read_u32(src, pos)?,
                state: JobAttemptState::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("job_attempt_state"))?,
                started_at_ns: read_i64(src, pos)?,
                finished_at_ns: read_i64(src, pos)?,
                exit_code: read_i32_le(src, pos)?,
                summary_digest: read_fixed_32(src, pos)?,
            }),
            TAG_CLAIM_OUTBOX_INTENT => Ok(Body::ClaimOutboxIntent {
                org: read_id(src, pos)?,
                intent_id: read_id(src, pos)?,
                worker_id: read_id(src, pos)?,
                lease_until_ns: read_i64(src, pos)?,
            }),
            TAG_COMPLETE_OUTBOX_INTENT => Ok(Body::CompleteOutboxIntent {
                org: read_id(src, pos)?,
                intent_id: read_id(src, pos)?,
                claim_epoch: read_u64(src, pos)?,
                outcome: OutboxDeliveryOutcome::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("outbox_delivery_outcome"))?,
            }),
            TAG_UPSERT_RELEASE => {
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let release_id = read_id(src, pos)?;
                let version_label = read_str(src, pos, MAX_WORKFLOW_NAME_BYTES, "release_version")?;
                let commit_sha = read_str(src, pos, MAX_WORKFLOW_SHORT_BYTES, "commit_sha")?;
                let n = read_u16(src, pos)? as usize;
                if n > MAX_PARENT_RELEASES {
                    return Err(CommandError::Oversized {
                        kind: "parent_releases",
                        len: n,
                        limit: MAX_PARENT_RELEASES,
                    });
                }
                let mut parent_releases = Vec::with_capacity(n);
                for _ in 0..n {
                    parent_releases.push(read_id(src, pos)?);
                }
                Ok(Body::UpsertRelease {
                    org,
                    project,
                    release_id,
                    version_label,
                    commit_sha,
                    parent_releases,
                })
            }
            TAG_RECORD_DEPLOY => Ok(Body::RecordDeploy {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                deploy_id: read_id(src, pos)?,
                release_id: read_id(src, pos)?,
                environment: read_str(src, pos, MAX_WORKFLOW_SHORT_BYTES, "environment")?,
                actor: read_id(src, pos)?,
            }),
            TAG_UPSERT_GITLAB_LINK => Ok(Body::UpsertGitLabLink {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                link_id: read_id(src, pos)?,
                entity_id: read_id(src, pos)?,
                project_path: read_str(src, pos, MAX_WORKFLOW_TITLE_BYTES, "gitlab_project_path")?,
                external_iid: read_u64(src, pos)?,
                external_url: read_str(src, pos, MAX_WORKFLOW_URL_BYTES, "gitlab_url")?,
            }),
            TAG_DELETE_GITLAB_LINK => Ok(Body::DeleteGitLabLink {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                link_id: read_id(src, pos)?,
            }),
            TAG_UPSERT_EVENT_WEBHOOK => Ok(Body::UpsertEventWebhook {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                webhook_id: read_id(src, pos)?,
                name: read_str(src, pos, MAX_WORKFLOW_NAME_BYTES, "webhook_name")?,
                url: read_str(src, pos, MAX_WORKFLOW_URL_BYTES, "webhook_url")?,
                secret_key_id: read_str(
                    src,
                    pos,
                    MAX_WORKFLOW_SHORT_BYTES,
                    "webhook_secret_key_id",
                )?,
                events_mask: read_u32(src, pos)?,
                enabled: read_bool(src, pos)?,
            }),
            TAG_DELETE_EVENT_WEBHOOK => Ok(Body::DeleteEventWebhook {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                webhook_id: read_id(src, pos)?,
            }),
            TAG_UPSERT_NOTIFICATION_DEST => Ok(Body::UpsertNotificationDest {
                org: read_id(src, pos)?,
                dest_id: read_id(src, pos)?,
                name: read_str(src, pos, MAX_WORKFLOW_NAME_BYTES, "dest_name")?,
                kind: NotificationChannelKind::from_code(read_u8(src, pos)?)
                    .ok_or(CommandError::InvalidField("notification_channel_kind"))?,
                endpoint: read_str(src, pos, MAX_WORKFLOW_URL_BYTES, "dest_endpoint")?,
                secret_ref: read_str(src, pos, MAX_WORKFLOW_NAME_BYTES, "dest_secret_ref")?,
                recipient_tz: read_str(src, pos, MAX_WORKFLOW_SHORT_BYTES, "recipient_tz")?,
                enabled: read_bool(src, pos)?,
            }),
            TAG_DELETE_NOTIFICATION_DEST => Ok(Body::DeleteNotificationDest {
                org: read_id(src, pos)?,
                dest_id: read_id(src, pos)?,
            }),
            TAG_COMMIT_ARTIFACT_REF => Ok(Body::CommitArtifactRef {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                artifact_id: read_id(src, pos)?,
                owner_slot: read_u16(src, pos)?,
                reservation_id: read_id(src, pos)?,
                fragment_count: read_u32(src, pos)?,
                total_bytes: read_u64(src, pos)?,
                content_sha256: read_fixed_32(src, pos)?,
                fragments_verified: read_bool(src, pos)?,
            }),
            TAG_CANCEL_ARTIFACT_REF => Ok(Body::CancelArtifactRef {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                artifact_id: read_id(src, pos)?,
                owner_slot: read_u16(src, pos)?,
                reservation_id: read_id(src, pos)?,
            }),
            TAG_APPEND_REPLAY_CHECKPOINT => Ok(Body::AppendReplayCheckpoint {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                replay_id: read_id(src, pos)?,
                seq: read_u32(src, pos)?,
                timestamp_ns: read_i64(src, pos)?,
                chunk_id: read_id(src, pos)?,
                chunk_digest: read_fixed_32(src, pos)?,
                retention_deadline_ns: read_i64(src, pos)?,
            }),
            TAG_APPEND_LIFECYCLE_EVIDENCE => Ok(Body::AppendLifecycleEvidence {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                source_cursor_index: read_u64(src, pos)?,
                summary_digest: read_fixed_32(src, pos)?,
                reason: read_str(
                    src,
                    pos,
                    MAX_WORKFLOW_REASON_BYTES,
                    "lifecycle_evidence_reason",
                )?,
                outbox_intent: decode_opt_outbox_intent(src, pos)?,
            }),
            TAG_CHECKPOINT_LIFECYCLE_WORKER => Ok(Body::CheckpointLifecycleWorker {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                checkpoint_seq: read_u64(src, pos)?,
                outbox_intent: decode_opt_outbox_intent(src, pos)?,
            }),
            TAG_EXPIRE_LIFECYCLE_EVIDENCE => Ok(Body::ExpireLifecycleEvidence {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                now_ns: read_i64(src, pos)?,
                gap_commit_allowed: read_bool(src, pos)?,
                gap_reason: read_str(src, pos, MAX_WORKFLOW_REASON_BYTES, "lifecycle_gap_reason")?,
            }),
            TAG_BEGIN_ENTITY_DELETION => {
                let op_id = read_id(src, pos)?;
                let org = read_id(src, pos)?;
                let project = read_id(src, pos)?;
                let kind = match read_u8(src, pos)? {
                    1 => EntityKind::Replay,
                    2 => EntityKind::Profile,
                    3 => EntityKind::Artifact,
                    _ => return Err(CommandError::InvalidField("entity_kind")),
                };
                let entity_id = read_id(src, pos)?;
                let coverage_epoch = read_u64(src, pos)?;
                let n = read_u16(src, pos)? as usize;
                if n > MAX_COVERAGE_DISKS {
                    return Err(CommandError::Oversized {
                        kind: "entity_required_voters",
                        len: n,
                        limit: MAX_COVERAGE_DISKS,
                    });
                }
                let mut required_voters = Vec::with_capacity(n);
                for _ in 0..n {
                    required_voters.push(VoterDiskId::decode(src, pos)?);
                }
                Ok(Body::BeginEntityDeletion {
                    op_id,
                    org,
                    project,
                    kind,
                    entity_id,
                    coverage_epoch,
                    required_voters,
                })
            }
            TAG_RECORD_ENTITY_DELETION_ACK => Ok(Body::RecordEntityDeletionAck {
                org: read_id(src, pos)?,
                project: read_id(src, pos)?,
                op_id: read_id(src, pos)?,
                ack: EntityVoterAck::decode(src, pos)?,
            }),
            unknown => Err(CommandError::UnknownCommand(unknown)),
        }
    }
}

/// Control command envelope (`plan2` Task 2.17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub id: Id,
    pub issued_at_ns: i64,
    pub scope: CommandScope,
    pub precondition: Precondition,
    pub body: Body,
}

impl Command {
    /// Validates closed-scope authorization, record size bounds, `O102-1` record-scoped
    /// preconditions on instance/login commands, and `C05-20` no-local-path layout rules.
    pub fn validate_shape(&self) -> Result<(), CommandError> {
        self.precondition.validate()?;
        match &self.body {
            Body::AddNode(node) => {
                if self.scope != CommandScope::ClusterLayout {
                    return Err(CommandError::ScopeMismatch);
                }
                if node.node_id == 0 {
                    return Err(CommandError::InvalidField("node_id"));
                }
                if node.incarnation == 0 {
                    return Err(CommandError::InvalidField("incarnation"));
                }
                validate_layout_label(&node.failure_domain, "failure_domain")?;
                validate_layout_label(&node.storage_identity, "storage_identity")?;
            }
            Body::RemoveNode { node_id } => {
                if self.scope != CommandScope::ClusterLayout {
                    return Err(CommandError::ScopeMismatch);
                }
                if *node_id == 0 {
                    return Err(CommandError::InvalidField("node_id"));
                }
            }
            Body::ReplaceNode {
                node_id,
                new_incarnation,
                storage_identity,
                failure_domain,
            } => {
                if self.scope != CommandScope::ClusterLayout {
                    return Err(CommandError::ScopeMismatch);
                }
                if *node_id == 0 {
                    return Err(CommandError::InvalidField("node_id"));
                }
                if *new_incarnation == 0 {
                    return Err(CommandError::InvalidField("new_incarnation"));
                }
                validate_layout_label(storage_identity, "storage_identity")?;
                validate_layout_label(failure_domain, "failure_domain")?;
            }
            Body::SetLayout { voters, .. } => {
                if self.scope != CommandScope::ClusterLayout {
                    return Err(CommandError::ScopeMismatch);
                }
                if voters.is_empty() || voters.len() > 16 {
                    return Err(CommandError::InvalidField("voters"));
                }
            }
            Body::AdvancePolicyEpoch { org, new_epoch } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if *new_epoch == 0 {
                    return Err(CommandError::InvalidField("new_epoch"));
                }
            }
            Body::SetClosingOrg { org, .. }
            | Body::SetClosingProject { org, .. }
            | Body::RecordAuthorityBarrier { org, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
            }
            Body::PutBookRecord { org, value, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if value.len() > MAX_BOOK_VALUE_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "book_value",
                        len: value.len(),
                        limit: MAX_BOOK_VALUE_BYTES,
                    });
                }
            }
            Body::DeleteBookRecord { org, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
            }
            Body::PutInstanceRecord { key, value } => {
                if self.scope != CommandScope::InstanceAdmin {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if key.is_empty() || key.len() > MAX_INSTANCE_KEY_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "instance_key",
                        len: key.len(),
                        limit: MAX_INSTANCE_KEY_BYTES,
                    });
                }
                if value.len() > MAX_INSTANCE_VALUE_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "instance_value",
                        len: value.len(),
                        limit: MAX_INSTANCE_VALUE_BYTES,
                    });
                }
            }
            Body::RecordLogin { principal, .. } => {
                if self.scope
                    != (CommandScope::LoginScoped {
                        principal: *principal,
                    })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
            }
            Body::PutAdmissionRecord { org, slot, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if *slot >= ROUTE_SLOTS {
                    return Err(CommandError::InvalidField("slot"));
                }
            }
            Body::PutSettlementWindow { scope, .. } | Body::SettleWindow { scope, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *scope }) {
                    return Err(CommandError::ScopeMismatch);
                }
            }
            Body::ReserveAdmission {
                org,
                slot,
                policy_epoch,
                new_canonical_series_ids,
                ..
            } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if *slot >= ROUTE_SLOTS {
                    return Err(CommandError::InvalidField("slot"));
                }
                if *policy_epoch == 0 {
                    return Err(CommandError::InvalidField("policy_epoch"));
                }
                if new_canonical_series_ids.len() > MAX_RESERVATION_SERIES_IDS {
                    return Err(CommandError::Oversized {
                        kind: "reservation_series_ids",
                        len: new_canonical_series_ids.len(),
                        limit: MAX_RESERVATION_SERIES_IDS,
                    });
                }
            }
            Body::FinalizeAdmission {
                org, slot, index, ..
            } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if *slot >= ROUTE_SLOTS {
                    return Err(CommandError::InvalidField("slot"));
                }
                if *index == 0 {
                    return Err(CommandError::InvalidField("index"));
                }
            }
            Body::CancelReservation { org, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
            }
            Body::SetQuota { target, reason, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: target.org() }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if reason.is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::PolicyChange {
                org,
                policy_revision,
                operation_id,
                target_slots,
                ..
            } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *policy_revision == 0 {
                    return Err(CommandError::InvalidField("policy_revision"));
                }
                if operation_id.is_some()
                    && (target_slots.is_empty()
                        || target_slots.len() > MAX_SAGA_SLOTS
                        || target_slots.iter().any(|&s| s >= ROUTE_SLOTS))
                {
                    return Err(CommandError::InvalidField("target_slots"));
                }
            }
            Body::BeginFence {
                org, target_slots, ..
            } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if target_slots.is_empty()
                    || target_slots.len() > MAX_SAGA_SLOTS
                    || target_slots.iter().any(|&s| s >= ROUTE_SLOTS)
                {
                    return Err(CommandError::InvalidField("target_slots"));
                }
            }
            Body::RecordBarrier {
                org,
                slot,
                barrier_index,
                ..
            } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *slot >= ROUTE_SLOTS {
                    return Err(CommandError::InvalidField("slot"));
                }
                if *barrier_index == 0 {
                    return Err(CommandError::InvalidField("barrier_index"));
                }
            }
            Body::CompleteFence { org, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
            }
            Body::DeleteScope {
                org, target_slots, ..
            } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
                // O82-1: scope deletion keeps the global control revision as its precondition.
                if !matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::InvalidField(
                        "delete_scope_requires_global_precondition",
                    ));
                }
                if target_slots.is_empty()
                    || target_slots.len() > MAX_SAGA_SLOTS
                    || target_slots.iter().any(|&s| s >= ROUTE_SLOTS)
                {
                    return Err(CommandError::InvalidField("target_slots"));
                }
            }
            Body::Audit { org, reason, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org })
                    && self.scope != CommandScope::InstanceAdmin
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if reason.is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::PutPlanRecord { org, .. } | Body::PutEvaluationRecord { org, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org }) {
                    return Err(CommandError::ScopeMismatch);
                }
            }
            Body::BeginErasureOp {
                coverage_epoch,
                mode,
                deny_fence_index,
                deny_epoch,
                initial_voters,
                ..
            } => {
                let org = mode.org();
                if self.scope != (CommandScope::OrgScoped { org })
                    && self.scope != CommandScope::InstanceAdmin
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if *coverage_epoch == 0
                    || *deny_fence_index == 0
                    || *deny_epoch == 0
                    || initial_voters.is_empty()
                    || initial_voters.len() > MAX_COVERAGE_DISKS
                {
                    return Err(CommandError::InvalidField("begin_erasure_op"));
                }
                let mut seen_voters = std::collections::BTreeSet::new();
                for d in initial_voters {
                    if d.voter == 0 || d.incarnation == 0 || !seen_voters.insert(d.voter) {
                        return Err(CommandError::InvalidField(
                            "duplicate or zero voter in initial_voters",
                        ));
                    }
                }
            }
            Body::RecordVoterErasureAck { ack } => {
                // O43-2: anti-forgery — only the voter's own authenticated VoterSelf scope may
                // submit an acknowledgement for `ack.voter`.
                if self.scope != (CommandScope::VoterSelf { voter: ack.voter }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if ack.voter == 0 || ack.incarnation == 0 || ack.coverage_epoch == 0 {
                    return Err(CommandError::InvalidField("voter_erasure_ack"));
                }
            }
            Body::WithdrawVoterErasureAck {
                voter,
                incarnation,
                coverage_epoch,
                ..
            } => {
                // O43-2: anti-forgery — only the voter itself may withdraw its own ack.
                if self.scope != (CommandScope::VoterSelf { voter: *voter }) {
                    return Err(CommandError::ScopeMismatch);
                }
                if *voter == 0 || *incarnation == 0 || *coverage_epoch == 0 {
                    return Err(CommandError::InvalidField("withdraw_voter_erasure_ack"));
                }
            }
            Body::RegisterDiskReplacement {
                coverage_epoch,
                voter,
                old_incarnation,
                new_incarnation,
                ..
            } => {
                if self.scope != CommandScope::ClusterLayout
                    && self.scope != CommandScope::InstanceAdmin
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if *coverage_epoch == 0
                    || *voter == 0
                    || *old_incarnation == 0
                    || *new_incarnation <= *old_incarnation
                {
                    return Err(CommandError::InvalidField("register_disk_replacement"));
                }
            }
            Body::ConfirmRetiredDiskGone {
                coverage_epoch,
                voter,
                incarnation,
                ..
            } => {
                if self.scope != CommandScope::ClusterLayout
                    && self.scope != CommandScope::InstanceAdmin
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if *coverage_epoch == 0 || *voter == 0 || *incarnation == 0 {
                    return Err(CommandError::InvalidField("confirm_retired_disk_gone"));
                }
            }
            Body::PlaceLegalHold { hold } => {
                if self.scope != (CommandScope::OrgScoped { org: hold.org })
                    && self.scope != CommandScope::InstanceAdmin
                {
                    return Err(CommandError::ScopeMismatch);
                }
                hold.validate()?;
            }
            Body::ReleaseLegalHold { org, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *org })
                    && self.scope != CommandScope::InstanceAdmin
                {
                    return Err(CommandError::ScopeMismatch);
                }
            }
            Body::RecordErasureReceipt { receipt } => {
                if self.scope != CommandScope::InstanceAdmin
                    && !matches!(self.scope, CommandScope::OrgScoped { .. })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if receipt.coverage_epoch == 0 || receipt.read_point == 0 {
                    return Err(CommandError::InvalidField("erasure_receipt"));
                }
            }
            Body::BootstrapInstance {
                bootstrap_token_hash,
                admin_email,
                password_hash,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *bootstrap_token_hash == [0u8; 32] {
                    return Err(CommandError::InvalidField("bootstrap_token_hash"));
                }
                if admin_email.trim().is_empty() || admin_email.len() > MAX_NAME_BYTES {
                    return Err(CommandError::InvalidField("admin_email"));
                }
                if password_hash.is_empty() || password_hash.len() > MAX_PASSWORD_HASH_BYTES {
                    return Err(CommandError::InvalidField("password_hash"));
                }
            }
            Body::UpsertOrg {
                org, name, reason, ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if name.trim().is_empty() || name.len() > MAX_NAME_BYTES {
                    return Err(CommandError::InvalidField("org_name"));
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::UpsertProject {
                org, name, reason, ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if name.trim().is_empty() || name.len() > MAX_NAME_BYTES {
                    return Err(CommandError::InvalidField("project_name"));
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::UpsertUser {
                email,
                password_hash,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if email.trim().is_empty() || email.len() > MAX_NAME_BYTES {
                    return Err(CommandError::InvalidField("user_email"));
                }
                if password_hash.is_empty() || password_hash.len() > MAX_PASSWORD_HASH_BYTES {
                    return Err(CommandError::InvalidField("password_hash"));
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::UpsertTeam {
                org,
                name,
                members,
                projects,
                permissions,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if name.trim().is_empty() || name.len() > MAX_NAME_BYTES {
                    return Err(CommandError::InvalidField("team_name"));
                }
                if members.len() > MAX_TEAM_MEMBERS {
                    return Err(CommandError::Oversized {
                        kind: "team_members",
                        len: members.len(),
                        limit: MAX_TEAM_MEMBERS,
                    });
                }
                if projects.len() > MAX_TEAM_PROJECTS {
                    return Err(CommandError::Oversized {
                        kind: "team_projects",
                        len: projects.len(),
                        limit: MAX_TEAM_PROJECTS,
                    });
                }
                if permissions.contains(&Permission::InstanceAdmin) {
                    return Err(CommandError::InvalidField("team_permissions"));
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::UpsertRoleGrant {
                org,
                permissions,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if permissions.contains(&Permission::InstanceAdmin) {
                    return Err(CommandError::InvalidField("role_grant_permissions"));
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::RevokeTeam { org, reason, .. }
            | Body::UpsertMembership { org, reason, .. }
            | Body::RevokeMembership { org, reason, .. }
            | Body::RevokeRoleGrant { org, reason, .. }
            | Body::RevokeApiToken { org, reason, .. }
            | Body::RevokeSource { org, reason, .. }
            | Body::SetRestrictedSourceReader { org, reason, .. } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::CreateSession {
                principal,
                session_token_hash,
                csrf_token_hash,
                expires_at_ns,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope
                        != (CommandScope::LoginScoped {
                            principal: *principal,
                        })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *session_token_hash == [0u8; 32]
                    || *csrf_token_hash == [0u8; 32]
                    || *expires_at_ns <= 0
                {
                    return Err(CommandError::InvalidField("create_session"));
                }
            }
            Body::RotateSession {
                principal,
                old_session_id,
                new_session_id,
                new_session_token_hash,
                new_csrf_token_hash,
                new_expires_at_ns,
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope
                        != (CommandScope::LoginScoped {
                            principal: *principal,
                        })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if old_session_id == new_session_id
                    || *new_session_token_hash == [0u8; 32]
                    || *new_csrf_token_hash == [0u8; 32]
                    || *new_expires_at_ns <= 0
                {
                    return Err(CommandError::InvalidField("rotate_session"));
                }
            }
            Body::RevokeSession { principal, .. } | Body::RevokeElevation { principal, .. } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope
                        != (CommandScope::LoginScoped {
                            principal: *principal,
                        })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
            }
            Body::SetTotp {
                principal,
                encrypted_secret_envelope,
                key_id,
                recovery_code_hashes,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope
                        != (CommandScope::LoginScoped {
                            principal: *principal,
                        })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if encrypted_secret_envelope.is_empty()
                    || encrypted_secret_envelope.len() > MAX_TOTP_ENVELOPE_BYTES
                {
                    return Err(CommandError::InvalidField("totp_envelope"));
                }
                if key_id.is_empty() || key_id.len() > MAX_KEY_ID_BYTES {
                    return Err(CommandError::InvalidField("totp_key_id"));
                }
                if recovery_code_hashes.len() > MAX_RECOVERY_CODES {
                    return Err(CommandError::Oversized {
                        kind: "recovery_codes",
                        len: recovery_code_hashes.len(),
                        limit: MAX_RECOVERY_CODES,
                    });
                }
                let mut seen = BTreeSet::new();
                for h in recovery_code_hashes {
                    if *h == [0u8; 32] || !seen.insert(*h) {
                        return Err(CommandError::InvalidField("recovery_code_hashes"));
                    }
                }
            }
            Body::ConsumeTotpStep { principal, step } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope
                        != (CommandScope::LoginScoped {
                            principal: *principal,
                        })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *step == 0 {
                    return Err(CommandError::InvalidField("totp_step"));
                }
            }
            Body::ConsumeRecoveryCode {
                principal,
                code_hash,
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope
                        != (CommandScope::LoginScoped {
                            principal: *principal,
                        })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *code_hash == [0u8; 32] {
                    return Err(CommandError::InvalidField("recovery_code_hash"));
                }
            }
            Body::IssueApiToken {
                org,
                token_hash,
                projects,
                permissions,
                expires_at_ns,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *token_hash == [0u8; 32] || *expires_at_ns <= 0 {
                    return Err(CommandError::InvalidField("api_token"));
                }
                if projects.len() > MAX_TOKEN_PROJECTS {
                    return Err(CommandError::Oversized {
                        kind: "token_projects",
                        len: projects.len(),
                        limit: MAX_TOKEN_PROJECTS,
                    });
                }
                // Server API tokens cannot administer organizations or instances.
                if permissions.is_empty()
                    || permissions.contains(&Permission::OrgAdmin)
                    || permissions.contains(&Permission::InstanceAdmin)
                {
                    return Err(CommandError::InvalidField("api_token_permissions"));
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::GrantElevation {
                principal,
                orgs,
                ttl_ns,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope
                        != (CommandScope::LoginScoped {
                            principal: *principal,
                        })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if orgs.is_empty() || orgs.len() > MAX_ELEVATION_ORGS {
                    return Err(CommandError::InvalidField("elevation_orgs"));
                }
                if *ttl_ns <= 0 || *ttl_ns > MAX_ELEVATION_LIFETIME_NS {
                    return Err(CommandError::InvalidField("elevation_ttl_ns"));
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::OnboardSource {
                org,
                name,
                kind,
                class,
                allowed_origins,
                credential_hash,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if SourceName::new(name).is_err() {
                    return Err(CommandError::InvalidField("source_name"));
                }
                if *credential_hash == [0u8; 32] {
                    return Err(CommandError::InvalidField("credential_hash"));
                }
                if allowed_origins.len() > MAX_ALLOWED_ORIGINS {
                    return Err(CommandError::Oversized {
                        kind: "allowed_origins",
                        len: allowed_origins.len(),
                        limit: MAX_ALLOWED_ORIGINS,
                    });
                }
                for o in allowed_origins {
                    if o.len() > MAX_ORIGIN_BYTES {
                        return Err(CommandError::Oversized {
                            kind: "origin",
                            len: o.len(),
                            limit: MAX_ORIGIN_BYTES,
                        });
                    }
                }
                for origin in allowed_origins {
                    if !validate_https_origin(origin) {
                        return Err(CommandError::InvalidField("allowed_origin"));
                    }
                }
                if *kind == SourceKind::Browser {
                    if *class == SourceClassPolicy::RestrictedRaw {
                        return Err(CommandError::InvalidField(
                            "browser_cannot_be_restricted_raw",
                        ));
                    }
                    if allowed_origins.is_empty() {
                        return Err(CommandError::InvalidField("browser_requires_origins"));
                    }
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::PublishTypedSourcePolicy {
                org,
                policy_revision,
                class,
                allowed_signals,
                templates,
                restricted_raw,
                source_policy_days,
                signing,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                validate_typed_policy_spec(
                    *policy_revision,
                    *class,
                    allowed_signals,
                    templates,
                    restricted_raw.as_ref(),
                    *source_policy_days,
                    signing,
                )?;
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::RotateSourceCredential {
                org,
                new_credential_hash,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *new_credential_hash == [0u8; 32] {
                    return Err(CommandError::InvalidField("credential_hash"));
                }
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::SetRetentionOverride {
                org,
                project,
                kind,
                days,
                reason,
                ..
            } => {
                if self.scope != CommandScope::InstanceAdmin
                    && self.scope != (CommandScope::OrgScoped { org: *org })
                {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                validate_retention_override(*project, *kind, *days)?;
                if reason.trim().is_empty() || reason.len() > MAX_AUDIT_REASON_BYTES {
                    return Err(CommandError::InvalidField("audit_reason"));
                }
            }
            Body::PruneExpiredAuthState { now_ns } => {
                if self.scope != CommandScope::InstanceAdmin {
                    return Err(CommandError::ScopeMismatch);
                }
                if matches!(self.precondition, Precondition::Global(_)) {
                    return Err(CommandError::GlobalPreconditionForbidden);
                }
                if *now_ns <= 0 {
                    return Err(CommandError::InvalidField("now_ns"));
                }
            }
            Body::UpsertRule {
                org,
                kind,
                name,
                profile,
                expr,
                interval_ns,
                for_duration_ns,
                keep_firing_for_ns,
                allow_partial,
                labels,
                annotations,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                RuleDefinition::validate_spec(
                    *kind,
                    name,
                    profile,
                    expr,
                    *interval_ns,
                    *for_duration_ns,
                    *keep_firing_for_ns,
                    *allow_partial,
                    labels,
                    annotations,
                )?;
            }
            Body::DeleteRule { org, .. }
            | Body::DeleteSavedView { org, .. }
            | Body::DeleteGitLabLink { org, .. }
            | Body::DeleteEventWebhook { org, .. }
            | Body::DeleteNotificationDest { org, .. } => {
                check_org_or_admin_scope(self.scope, *org)?;
            }
            Body::CommitRuleEval {
                org,
                rule_version,
                eval_at_ns,
                leader_epoch,
                condition_payload,
                outbox_intents,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *rule_version == 0 || *leader_epoch == 0 || *eval_at_ns <= 0 {
                    return Err(CommandError::InvalidField("rule_eval_fence"));
                }
                if condition_payload.len() > MAX_CONDITION_STATE_PAYLOAD_BYTES {
                    return Err(CommandError::Oversized {
                        kind: "condition_state_payload",
                        len: condition_payload.len(),
                        limit: MAX_CONDITION_STATE_PAYLOAD_BYTES,
                    });
                }
                if outbox_intents.len() > MAX_RULE_OUTBOX_INTENTS {
                    return Err(CommandError::Oversized {
                        kind: "rule_outbox_intents",
                        len: outbox_intents.len(),
                        limit: MAX_RULE_OUTBOX_INTENTS,
                    });
                }
                let mut seen_intents = BTreeSet::new();
                for intent in outbox_intents {
                    intent.validate()?;
                    if !seen_intents.insert(intent.intent_id) {
                        return Err(CommandError::InvalidField("duplicate_rule_intent_id"));
                    }
                }
            }
            Body::UpsertSavedView {
                org,
                name,
                profile,
                query_expr,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                SavedViewRecord::validate_spec(name, profile, query_expr)?;
            }
            Body::UpsertIssueGroup {
                org,
                grouping_version,
                title,
                seen_at_ns,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *grouping_version == 0
                    || *seen_at_ns <= 0
                    || title.trim().is_empty()
                    || title.len() > MAX_WORKFLOW_TITLE_BYTES
                {
                    return Err(CommandError::InvalidField("issue_group"));
                }
            }
            Body::RecordIssueGap {
                org,
                gap_seq,
                start_ns,
                end_ns,
                reason,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *gap_seq == 0
                    || *start_ns >= *end_ns
                    || reason.trim().is_empty()
                    || reason.len() > MAX_WORKFLOW_REASON_BYTES
                {
                    return Err(CommandError::InvalidField("issue_gap"));
                }
            }
            Body::ApplyIssueCmd { org, .. } => {
                check_org_or_admin_scope(self.scope, *org)?;
            }
            Body::UpsertIncident {
                org,
                severity,
                title,
                outbox_intent,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *severity > 4
                    || title.trim().is_empty()
                    || title.len() > MAX_WORKFLOW_TITLE_BYTES
                {
                    return Err(CommandError::InvalidField("incident"));
                }
                if let Some(intent) = outbox_intent {
                    intent.validate()?;
                }
            }
            Body::TransitionIncident {
                org,
                severity,
                outbox_intent,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *severity > 4 {
                    return Err(CommandError::InvalidField("incident_severity"));
                }
                if let Some(intent) = outbox_intent {
                    intent.validate()?;
                }
            }
            Body::RecordIncidentLateCmd { org, reason, .. } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if reason.trim().is_empty() || reason.len() > MAX_WORKFLOW_REASON_BYTES {
                    return Err(CommandError::InvalidField("incident_late_cmd_reason"));
                }
            }
            Body::UpsertJobDef {
                org,
                name,
                timezone,
                schedule_expr,
                grace_ns,
                timeout_ns,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if name.trim().is_empty()
                    || name.len() > MAX_WORKFLOW_NAME_BYTES
                    || timezone.trim().is_empty()
                    || timezone.len() > MAX_WORKFLOW_SHORT_BYTES
                    || schedule_expr.trim().is_empty()
                    || schedule_expr.len() > MAX_WORKFLOW_NAME_BYTES
                    || *grace_ns < 0
                    || *timeout_ns <= 0
                {
                    return Err(CommandError::InvalidField("job_def"));
                }
            }
            Body::UpsertJobRun {
                org,
                scheduled_at_ns,
                schedule_zone,
                schedule_fold,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *scheduled_at_ns <= 0
                    || schedule_zone.trim().is_empty()
                    || schedule_zone.len() > MAX_WORKFLOW_SHORT_BYTES
                    || *schedule_fold > 1
                {
                    return Err(CommandError::InvalidField("job_run"));
                }
            }
            Body::RecordJobAttempt {
                org,
                attempt_no,
                state,
                started_at_ns,
                finished_at_ns,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *attempt_no == 0 || *started_at_ns <= 0 {
                    return Err(CommandError::InvalidField("job_attempt"));
                }
                if state.is_terminal() && *finished_at_ns < *started_at_ns {
                    return Err(CommandError::InvalidField("job_attempt_finished_at"));
                }
            }
            Body::ClaimOutboxIntent {
                org,
                lease_until_ns,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *lease_until_ns <= 0 {
                    return Err(CommandError::InvalidField("outbox_lease_until"));
                }
            }
            Body::CompleteOutboxIntent {
                org,
                claim_epoch,
                outcome,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *claim_epoch == 0
                    || matches!(
                        outcome,
                        OutboxDeliveryOutcome::Pending | OutboxDeliveryOutcome::Claimed
                    )
                {
                    return Err(CommandError::InvalidField("outbox_complete_outcome"));
                }
            }
            Body::UpsertRelease {
                org,
                version_label,
                commit_sha,
                parent_releases,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if version_label.trim().is_empty()
                    || version_label.len() > MAX_WORKFLOW_NAME_BYTES
                    || commit_sha.len() > MAX_WORKFLOW_SHORT_BYTES
                    || parent_releases.len() > MAX_PARENT_RELEASES
                {
                    return Err(CommandError::InvalidField("release"));
                }
            }
            Body::RecordDeploy {
                org, environment, ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if environment.trim().is_empty() || environment.len() > MAX_WORKFLOW_SHORT_BYTES {
                    return Err(CommandError::InvalidField("deploy_environment"));
                }
            }
            Body::UpsertGitLabLink {
                org,
                project_path,
                external_iid,
                external_url,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if project_path.trim().is_empty()
                    || project_path.len() > MAX_WORKFLOW_TITLE_BYTES
                    || *external_iid == 0
                    || external_url.trim().is_empty()
                    || external_url.len() > MAX_WORKFLOW_URL_BYTES
                {
                    return Err(CommandError::InvalidField("gitlab_link"));
                }
            }
            Body::UpsertEventWebhook {
                org,
                name,
                url,
                secret_key_id,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if name.trim().is_empty()
                    || name.len() > MAX_WORKFLOW_NAME_BYTES
                    || url.trim().is_empty()
                    || url.len() > MAX_WORKFLOW_URL_BYTES
                    || secret_key_id.trim().is_empty()
                    || secret_key_id.len() > MAX_WORKFLOW_SHORT_BYTES
                {
                    return Err(CommandError::InvalidField("event_webhook"));
                }
            }
            Body::UpsertNotificationDest {
                org,
                name,
                endpoint,
                secret_ref,
                recipient_tz,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if name.trim().is_empty()
                    || name.len() > MAX_WORKFLOW_NAME_BYTES
                    || endpoint.trim().is_empty()
                    || endpoint.len() > MAX_WORKFLOW_URL_BYTES
                    || secret_ref.len() > MAX_WORKFLOW_NAME_BYTES
                    || recipient_tz.trim().is_empty()
                    || recipient_tz.len() > MAX_WORKFLOW_SHORT_BYTES
                {
                    return Err(CommandError::InvalidField("notification_dest"));
                }
            }
            Body::CommitArtifactRef {
                org,
                owner_slot,
                fragment_count,
                total_bytes,
                content_sha256,
                fragments_verified,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *owner_slot >= ROUTE_SLOTS
                    || *fragment_count == 0
                    || *total_bytes == 0
                    || *content_sha256 == [0u8; 32]
                    || !*fragments_verified
                    || u64::from(*fragment_count).saturating_mul(MAX_ARTIFACT_FRAGMENT_BYTES)
                        < *total_bytes
                {
                    return Err(CommandError::InvalidField("artifact_ref_unverified"));
                }
            }
            Body::CancelArtifactRef {
                org, owner_slot, ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *owner_slot >= ROUTE_SLOTS {
                    return Err(CommandError::InvalidField("artifact_owner_slot"));
                }
            }
            Body::AppendReplayCheckpoint {
                org,
                seq,
                timestamp_ns,
                chunk_digest,
                retention_deadline_ns,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if (*seq as usize) >= MAX_REPLAY_CHECKPOINTS
                    || *timestamp_ns <= 0
                    || *retention_deadline_ns <= 0
                    || *chunk_digest == [0u8; 32]
                {
                    return Err(CommandError::InvalidField("replay_checkpoint"));
                }
            }
            Body::AppendLifecycleEvidence {
                org,
                reason,
                outbox_intent,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if reason.trim().is_empty() || reason.len() > MAX_WORKFLOW_REASON_BYTES {
                    return Err(CommandError::InvalidField("lifecycle_evidence_reason"));
                }
                if let Some(intent) = outbox_intent {
                    intent.validate()?;
                }
            }
            Body::CheckpointLifecycleWorker {
                org,
                checkpoint_seq,
                outbox_intent,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *checkpoint_seq == 0 {
                    return Err(CommandError::InvalidField("lifecycle_checkpoint_seq"));
                }
                if let Some(intent) = outbox_intent {
                    intent.validate()?;
                }
            }
            Body::ExpireLifecycleEvidence {
                org,
                now_ns,
                gap_reason,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *now_ns <= 0
                    || gap_reason.trim().is_empty()
                    || gap_reason.len() > MAX_WORKFLOW_REASON_BYTES
                {
                    return Err(CommandError::InvalidField("lifecycle_expire"));
                }
            }
            Body::BeginEntityDeletion {
                org,
                coverage_epoch,
                required_voters,
                ..
            } => {
                check_org_or_admin_scope(self.scope, *org)?;
                if *coverage_epoch == 0
                    || required_voters.is_empty()
                    || required_voters.len() > MAX_COVERAGE_DISKS
                    || required_voters
                        .iter()
                        .any(|v| v.voter == 0 || v.incarnation == 0)
                {
                    return Err(CommandError::InvalidField("entity_deletion"));
                }
            }
            Body::RecordEntityDeletionAck { ack, .. } => {
                match self.scope {
                    CommandScope::InstanceAdmin => {}
                    CommandScope::VoterSelf { voter } if voter == ack.voter => {}
                    _ => return Err(CommandError::ScopeMismatch),
                }
                if ack.voter == 0 || ack.incarnation == 0 || ack.proof_digest == [0u8; 32] {
                    return Err(CommandError::InvalidField("entity_deletion_ack"));
                }
            }
        }
        Ok(())
    }

    /// Canonical SHA-256 digest of the command's semantic content `(scope, precondition, body)`
    /// (excludes `issued_at_ns` so a retry with a restamped timestamp hashes identically, PR-3).
    pub fn content_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(128);
        buf.push(0x01);
        self.scope.encode(&mut buf);
        // Valid commands always encode cleanly; if oversized, hash raw debug fallback deterministically
        // with a distinct domain-separation tag (0x00 vs 0x01).
        if self.precondition.encode(&mut buf).is_err() || self.body.encode(&mut buf).is_err() {
            buf.clear();
            buf.push(0x00);
            buf.extend_from_slice(
                format!("{:?}:{:?}:{:?}", self.scope, self.precondition, self.body).as_bytes(),
            );
        }
        sha256(&buf)
    }

    /// Encodes `self` into its canonical `"SPCC"` v1 wire form.
    pub fn encode(&self) -> Result<Vec<u8>, CommandError> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&CONTROL_COMMAND_MAGIC);
        out.extend_from_slice(&CONTROL_WIRE_VERSION.to_le_bytes());
        out.extend_from_slice(self.id.as_bytes());
        out.extend_from_slice(&self.issued_at_ns.to_le_bytes());
        self.scope.encode(&mut out);
        self.precondition.encode(&mut out)?;
        self.body.encode(&mut out)?;
        if out.len() > MAX_CONTROL_ENTRY_BYTES {
            return Err(CommandError::Oversized {
                kind: "command",
                len: out.len(),
                limit: MAX_CONTROL_ENTRY_BYTES,
            });
        }
        Ok(out)
    }

    /// Returns the byte offset of the `u16` body tag in an encoded `"SPCC"` buffer.
    pub fn wire_body_tag_offset(src: &[u8]) -> Result<usize, CommandError> {
        let mut pos = 0usize;
        if src.len() < 4 || src[0..4] != CONTROL_COMMAND_MAGIC {
            return Err(CommandError::BadMagic);
        }
        pos += 4;
        let ver = read_u16(src, &mut pos)?;
        if ver != CONTROL_WIRE_VERSION {
            return Err(CommandError::UnknownVersion(ver));
        }
        let _ = read_id(src, &mut pos)?;
        let _ = read_i64(src, &mut pos)?;
        let _ = CommandScope::decode(src, &mut pos)?;
        let _ = Precondition::decode(src, &mut pos)?;
        if pos + 2 > src.len() {
            return Err(CommandError::Truncated);
        }
        Ok(pos)
    }

    /// Decodes a canonical `"SPCC"` v1 wire buffer.
    pub fn decode(src: &[u8]) -> Result<Command, CommandError> {
        if src.len() > MAX_CONTROL_ENTRY_BYTES {
            return Err(CommandError::Oversized {
                kind: "command",
                len: src.len(),
                limit: MAX_CONTROL_ENTRY_BYTES,
            });
        }
        let mut pos = 0usize;
        if src.len() < 4 || src[0..4] != CONTROL_COMMAND_MAGIC {
            return Err(CommandError::BadMagic);
        }
        pos += 4;
        let ver = read_u16(src, &mut pos)?;
        if ver != CONTROL_WIRE_VERSION {
            return Err(CommandError::UnknownVersion(ver));
        }
        let id = read_id(src, &mut pos)?;
        let issued_at_ns = read_i64(src, &mut pos)?;
        let scope = CommandScope::decode(src, &mut pos)?;
        let precondition = Precondition::decode(src, &mut pos)?;
        let body = Body::decode(src, &mut pos)?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(Command {
            id,
            issued_at_ns,
            scope,
            precondition,
            body,
        })
    }
}

/// Replicated control WAL entry carrying leader-assigned admission metadata outside pure apply
/// (`plan2` Task 2.17, `C05-16`, PR-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlEntry {
    /// Leader-assigned strictly monotonic admission sequence used for PR-3 exclusion-floor ordering.
    pub admission_seq: u64,
    /// Leader-assigned monotonic admission timestamp (nanoseconds; never read inside apply).
    pub admitted_at_ns: i64,
    /// Raft term at which this entry was proposed.
    pub term: u64,
    /// Raft log index of this entry.
    pub index: u64,
    /// The command payload.
    pub command: Command,
}

impl ControlEntry {
    pub fn encode(&self) -> Result<Vec<u8>, CommandError> {
        let cmd_bytes = self.command.encode()?;
        let mut out = Vec::with_capacity(42 + cmd_bytes.len());
        out.extend_from_slice(&CONTROL_ENTRY_MAGIC);
        out.extend_from_slice(&CONTROL_WIRE_VERSION.to_le_bytes());
        out.extend_from_slice(&self.admission_seq.to_le_bytes());
        out.extend_from_slice(&self.admitted_at_ns.to_le_bytes());
        out.extend_from_slice(&self.term.to_le_bytes());
        out.extend_from_slice(&self.index.to_le_bytes());
        push_bytes(&mut out, &cmd_bytes);
        if out.len() > MAX_CONTROL_ENTRY_BYTES {
            return Err(CommandError::Oversized {
                kind: "control_entry",
                len: out.len(),
                limit: MAX_CONTROL_ENTRY_BYTES,
            });
        }
        Ok(out)
    }

    pub fn decode(src: &[u8]) -> Result<ControlEntry, CommandError> {
        if src.len() > MAX_CONTROL_ENTRY_BYTES {
            return Err(CommandError::Oversized {
                kind: "control_entry",
                len: src.len(),
                limit: MAX_CONTROL_ENTRY_BYTES,
            });
        }
        let mut pos = 0usize;
        if src.len() < 4 || src[0..4] != CONTROL_ENTRY_MAGIC {
            return Err(CommandError::BadMagic);
        }
        pos += 4;
        let ver = read_u16(src, &mut pos)?;
        if ver != CONTROL_WIRE_VERSION {
            return Err(CommandError::UnknownVersion(ver));
        }
        let admission_seq = read_u64(src, &mut pos)?;
        let admitted_at_ns = read_i64(src, &mut pos)?;
        let term = read_u64(src, &mut pos)?;
        let index = read_u64(src, &mut pos)?;
        let cmd_bytes = read_bytes(src, &mut pos, MAX_CONTROL_ENTRY_BYTES, "command")?;
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        let command = Command::decode(&cmd_bytes)?;
        Ok(ControlEntry {
            admission_seq,
            admitted_at_ns,
            term,
            index,
            command,
        })
    }
}

/// Compact deterministic result returned by an applied control command (`plan2` Task 2.17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandResult {
    pub revision: u64,
    pub affected: Vec<RecordKey>,
    pub cursor: Cursor,
}

impl CommandResult {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), CommandError> {
        if self.affected.len() > MAX_AFFECTED_KEYS {
            return Err(CommandError::Oversized {
                kind: "affected_keys",
                len: self.affected.len(),
                limit: MAX_AFFECTED_KEYS,
            });
        }
        out.extend_from_slice(&self.revision.to_le_bytes());
        out.extend_from_slice(self.cursor.group.as_bytes());
        out.extend_from_slice(&self.cursor.index.to_le_bytes());
        out.push(self.affected.len() as u8);
        for k in &self.affected {
            k.encode(out)?;
        }
        Ok(())
    }

    pub fn decode(src: &[u8], pos: &mut usize) -> Result<CommandResult, CommandError> {
        let revision = read_u64(src, pos)?;
        let group = read_id(src, pos)?;
        let index = read_u64(src, pos)?;
        let count = read_u8(src, pos)? as usize;
        if count > MAX_AFFECTED_KEYS {
            return Err(CommandError::Oversized {
                kind: "affected_keys",
                len: count,
                limit: MAX_AFFECTED_KEYS,
            });
        }
        let mut affected = Vec::with_capacity(count);
        for _ in 0..count {
            affected.push(RecordKey::decode(src, pos)?);
        }
        Ok(CommandResult {
            revision,
            affected,
            cursor: Cursor { group, index },
        })
    }
}

// ------------------------------------------------------------------------------------------------
// Bounded little-endian codec helpers
// ------------------------------------------------------------------------------------------------

pub(crate) fn encode_group_kind(out: &mut Vec<u8>, group: GroupKind) {
    match group {
        GroupKind::Control => {
            out.push(0);
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        GroupKind::Slot(slot) => {
            out.push(1);
            out.extend_from_slice(&slot.get().to_le_bytes());
        }
    }
}

pub(crate) fn decode_group_kind(src: &[u8], pos: &mut usize) -> Result<GroupKind, CommandError> {
    let tag = read_u8(src, pos)?;
    let raw = read_u16(src, pos)?;
    match tag {
        0 => Ok(GroupKind::Control),
        1 => Ok(GroupKind::Slot(
            RouteSlot::new(raw).map_err(|_| CommandError::InvalidField("route_slot"))?,
        )),
        _ => Err(CommandError::InvalidField("group_kind")),
    }
}

pub(crate) fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

pub(crate) fn push_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

pub(crate) fn read_u8(src: &[u8], pos: &mut usize) -> Result<u8, CommandError> {
    if *pos + 1 > src.len() {
        return Err(CommandError::Truncated);
    }
    let v = src[*pos];
    *pos += 1;
    Ok(v)
}

pub(crate) fn read_bool(src: &[u8], pos: &mut usize) -> Result<bool, CommandError> {
    match read_u8(src, pos)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(CommandError::InvalidField("bool")),
    }
}

pub(crate) fn read_u16(src: &[u8], pos: &mut usize) -> Result<u16, CommandError> {
    if *pos + 2 > src.len() {
        return Err(CommandError::Truncated);
    }
    let v = u16::from_le_bytes([src[*pos], src[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

pub(crate) fn read_u32(src: &[u8], pos: &mut usize) -> Result<u32, CommandError> {
    if *pos + 4 > src.len() {
        return Err(CommandError::Truncated);
    }
    let v = u32::from_le_bytes(src[*pos..*pos + 4].try_into().expect("4 bytes"));
    *pos += 4;
    Ok(v)
}

pub(crate) fn read_u64(src: &[u8], pos: &mut usize) -> Result<u64, CommandError> {
    if *pos + 8 > src.len() {
        return Err(CommandError::Truncated);
    }
    let v = u64::from_le_bytes(src[*pos..*pos + 8].try_into().expect("8 bytes"));
    *pos += 8;
    Ok(v)
}

pub(crate) fn read_i64(src: &[u8], pos: &mut usize) -> Result<i64, CommandError> {
    if *pos + 8 > src.len() {
        return Err(CommandError::Truncated);
    }
    let v = i64::from_le_bytes(src[*pos..*pos + 8].try_into().expect("8 bytes"));
    *pos += 8;
    Ok(v)
}

fn read_i32_le(src: &[u8], pos: &mut usize) -> Result<i32, CommandError> {
    if *pos + 4 > src.len() {
        return Err(CommandError::Truncated);
    }
    let v = i32::from_le_bytes(src[*pos..*pos + 4].try_into().expect("4 bytes"));
    *pos += 4;
    Ok(v)
}

fn check_org_or_admin_scope(scope: CommandScope, org: Id) -> Result<(), CommandError> {
    if scope != CommandScope::InstanceAdmin && scope != (CommandScope::OrgScoped { org }) {
        return Err(CommandError::ScopeMismatch);
    }
    Ok(())
}

fn encode_opt_id(out: &mut Vec<u8>, id: Option<Id>) {
    match id {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            out.extend_from_slice(v.as_bytes());
        }
    }
}

fn decode_opt_id(src: &[u8], pos: &mut usize) -> Result<Option<Id>, CommandError> {
    if read_bool(src, pos)? {
        Ok(Some(read_id(src, pos)?))
    } else {
        Ok(None)
    }
}

fn encode_opt_outbox_intent(
    out: &mut Vec<u8>,
    intent: Option<&OutboxIntentSpec>,
) -> Result<(), CommandError> {
    match intent {
        None => {
            out.push(0);
            Ok(())
        }
        Some(spec) => {
            out.push(1);
            spec.encode(out)
        }
    }
}

fn decode_opt_outbox_intent(
    src: &[u8],
    pos: &mut usize,
) -> Result<Option<OutboxIntentSpec>, CommandError> {
    if read_bool(src, pos)? {
        Ok(Some(OutboxIntentSpec::decode(src, pos)?))
    } else {
        Ok(None)
    }
}

pub(crate) fn read_id(src: &[u8], pos: &mut usize) -> Result<Id, CommandError> {
    if *pos + 16 > src.len() {
        return Err(CommandError::Truncated);
    }
    let mut b = [0u8; 16];
    b.copy_from_slice(&src[*pos..*pos + 16]);
    *pos += 16;
    Id::from_bytes(b).map_err(|_| CommandError::InvalidField("zero_id"))
}

pub(crate) fn read_fixed_32(src: &[u8], pos: &mut usize) -> Result<[u8; 32], CommandError> {
    if *pos + 32 > src.len() {
        return Err(CommandError::Truncated);
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&src[*pos..*pos + 32]);
    *pos += 32;
    Ok(b)
}

pub(crate) fn read_bytes(
    src: &[u8],
    pos: &mut usize,
    limit: usize,
    kind: &'static str,
) -> Result<Vec<u8>, CommandError> {
    let len = read_u32(src, pos)? as usize;
    if len > limit {
        return Err(CommandError::Oversized { kind, len, limit });
    }
    if *pos + len > src.len() {
        return Err(CommandError::Truncated);
    }
    let out = src[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

pub(crate) fn read_str(
    src: &[u8],
    pos: &mut usize,
    limit: usize,
    kind: &'static str,
) -> Result<String, CommandError> {
    let len = read_u16(src, pos)? as usize;
    if len > limit {
        return Err(CommandError::Oversized { kind, len, limit });
    }
    if *pos + len > src.len() {
        return Err(CommandError::Truncated);
    }
    let s = std::str::from_utf8(&src[*pos..*pos + len])
        .map_err(|_| CommandError::InvalidField("utf8"))?
        .to_owned();
    *pos += len;
    Ok(s)
}
