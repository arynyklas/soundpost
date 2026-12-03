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

use sp_model::{Cause, Cursor, Fault, Id, InvalidReason, ROUTE_SLOTS, RouteSlot, Stage, sha256};
use sp_storage::erase_voter::VoterErasureAck;
use sp_storage::reservation::{CancelEvidence, CancelEvidenceOutcome};

use crate::audit::{AuditAction, MAX_AUDIT_REASON_BYTES};
use crate::erase::{
    ControlErasureMode, ErasureReceipt, LegalHoldRecord, MAX_COVERAGE_DISKS, VoterDiskId,
};
use crate::fence::{MAX_SAGA_SLOTS, SagaKind};
use crate::layout::{GroupKind, Incarnation, NodeId, NodeRecord};
use crate::reserve::{CancelPhase, CanonicalSeriesId, MAX_RESERVATION_SERIES_IDS, QuotaTarget};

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
            Body::RecordVoterErasureAck { .. } | Body::WithdrawVoterErasureAck { .. }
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
