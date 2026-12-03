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

use crate::layout::{GroupKind, Incarnation, NodeId, NodeRecord};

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
    Book { org: Id, book_id: Id },
    InstanceRecord { key: String },
    LoginSession { principal: Id, session_id: Id },
    Node { node_id: NodeId },
    GroupLayout { group: GroupKind },
    OrgAuthority { org: Id },
    ProjectAuthority { org: Id, project: Id },
    Admission { reservation_id: Id },
    Settlement { window_id: u64, scope: Id },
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
    OrgScoped { org: Id },
    LoginScoped { principal: Id },
    ClusterLayout,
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
            Body::PutSettlementWindow { scope, .. } => {
                if self.scope != (CommandScope::OrgScoped { org: *scope }) {
                    return Err(CommandError::ScopeMismatch);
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
