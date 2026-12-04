//! Leader calls, follower forwarding, pinned idempotency keys, certificate-bound caller
//! identity, and refusal preservation (Task 2.15).
//!
//! Covers obligations `O104-1`, `O104-2`, `O104-3`, `O104-4`, `C05-15`, `C05-19`, and `D3-7`.
//!
//! # Notes on the four leader-call kinds
//!
//! Four kinds are modeled with pinned idempotency keys:
//! * [`LeaderCallKind::Admission`] — pinned by control `CommandId` (`Id`).
//! * [`LeaderCallKind::Finalization`] — pinned by `(reservation_id, batch_id)`.
//! * [`LeaderCallKind::Settlement`] — pinned by `(org, window_id)`. Per `plan2` Task 2.15
//!   amendments, the production settlement DTO and reducer belong to Task 2.18; this module
//!   provides the framing, idempotency key, and forwarding contract without inventing Task 2.18
//!   business-logic fields.
//! * [`LeaderCallKind::SlotAppend`] — pinned by the full C03 batch dedup identity
//!   `(org, project, source, producer, slot, batch_id)`.
//!
//! # Certificate binding (`D3-7`)
//!
//! Caller identity (`node_id`, `incarnation`, `role`, `installation`) is ALWAYS sourced from the
//! transport's verified mTLS leaf certificate ([`AuthenticatedPeer`]), NEVER trusted from the
//! request body. Raw `sp_auth::Scope` values are NEVER serialized on the wire.
//!
//! This module is a pure sans-IO core scanned by `cargo xtask lint-seams`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use raft::StateRole;
use sp_auth::{Permission, Scope, SourceName};
use sp_model::{
    Cause, Ctx, Fault, Id, InvalidReason, Outcome, ROUTE_SLOTS, Refusal, RouteSlot, Signal, Stage,
    sha256,
};
use sp_sim::Clock;

use crate::engine::{ScannedRow, ShardWatermark};
use crate::errors::{CommittedPosition, MAX_ENTRY, check_entry_bound};
use crate::faultmap::{CallStage, FaultTrigger, map_fault};
pub use crate::net::flow::AuthenticatedPeer;
use crate::net::flow::{OutboundFrame, SendStatus, UnreachableReason};
use crate::net::wire::{PeerRole, WireError, check_peer_message_bound, crc32c};
use crate::node::ReplicaCore;

/// Four-byte magic starting every encoded [`LeaderCallRequest`] (`"SPLC"`).
pub const LEADER_CALL_MAGIC: [u8; 4] = *b"SPLC";

/// Four-byte magic starting every encoded [`LeaderCallReply`] (`"SPLR"`).
pub const LEADER_REPLY_MAGIC: [u8; 4] = *b"SPLR";

/// Four-byte magic starting replicated leader-call log entries (`"SPLE"`).
const REPLICATED_CALL_MAGIC: [u8; 4] = *b"SPLE";

/// Wire format version for leader calls and replies (`1`).
pub const LEADER_CALL_WIRE_VERSION: u16 = 1;

/// Four-byte magic starting every encoded [`ForwardedReadRequest`] (`"SPFR"`, `D7.2-7`).
pub const FORWARDED_READ_MAGIC: [u8; 4] = *b"SPFR";

/// Wire format version for forwarded peer reads (`1`, `D7.2-7`).
pub const FORWARDED_READ_WIRE_VERSION: u16 = 1;

/// Maximum projects carried in one [`ForwardedReadRequest`].
const MAX_FORWARDED_PROJECTS: usize = 64;

/// Maximum explicit project/permission grants carried in one [`ForwardedReadScope`].
const MAX_FORWARDED_GRANTS: usize = 256;

/// Maximum explicit restricted-source grants carried in one [`ForwardedReadScope`].
const MAX_FORWARDED_SOURCES: usize = 256;

/// Maximum installation identifier length in [`AuthorityClaim`].
const MAX_INSTALLATION_LEN: usize = 64;

/// Maximum serialized receipt body length inside [`CallReceipt`].
const MAX_RECEIPT_BYTES: usize = 65_536;

// ------------------------------------------------------------------------------------------------
// Core types: kinds, pinned idempotency keys, CallId, AuthorityClaim, Request, Receipt, Reply
// ------------------------------------------------------------------------------------------------

/// The four leader-call kinds forwarded from followers to the group leader (`O104-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeaderCallKind {
    Admission = 1,
    Finalization = 2,
    Settlement = 3,
    SlotAppend = 4,
}

impl LeaderCallKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<LeaderCallKind> {
        match code {
            1 => Some(LeaderCallKind::Admission),
            2 => Some(LeaderCallKind::Finalization),
            3 => Some(LeaderCallKind::Settlement),
            4 => Some(LeaderCallKind::SlotAppend),
            _ => None,
        }
    }

    /// Every one of the four leader-call kinds carries a pinned idempotency key (`O104-2`).
    pub const fn is_idempotent(self) -> bool {
        true
    }
}

/// Pinned effect-carried idempotency key for each [`LeaderCallKind`] (`O104-2`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyKey {
    /// Control admission command ID.
    CommandId(Id),
    /// Reservation finalization identity `(reservation_id, batch_id)`.
    ReservationBatch { reservation_id: Id, batch_id: Id },
    /// Settlement window identity `(org, window_id)` (full DTO/reducer in Task 2.18).
    WindowId { org: Id, window_id: u64 },
    /// Full C03 batch dedup identity for a data slot append.
    BatchIdentity {
        org: Id,
        project: Id,
        source: Id,
        producer: Id,
        slot: u16,
        batch_id: Id,
    },
}

impl IdempotencyKey {
    /// The [`LeaderCallKind`] this key is pinned to.
    pub const fn kind(&self) -> LeaderCallKind {
        match self {
            IdempotencyKey::CommandId(_) => LeaderCallKind::Admission,
            IdempotencyKey::ReservationBatch { .. } => LeaderCallKind::Finalization,
            IdempotencyKey::WindowId { .. } => LeaderCallKind::Settlement,
            IdempotencyKey::BatchIdentity { .. } => LeaderCallKind::SlotAppend,
        }
    }

    /// Organization ID embedded in the key, if any.
    pub const fn org(&self) -> Option<Id> {
        match self {
            IdempotencyKey::WindowId { org, .. } | IdempotencyKey::BatchIdentity { org, .. } => {
                Some(*org)
            }
            IdempotencyKey::CommandId(_) | IdempotencyKey::ReservationBatch { .. } => None,
        }
    }
}

/// Unique caller-scoped call identifier `{caller_node, incarnation, sequence}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallId {
    pub caller_node: u64,
    pub incarnation: u64,
    pub sequence: u64,
}

/// Bounded authority metadata carried alongside a forwarded leader call (`D3-7`).
///
/// Never serializes an `sp_auth::Scope`; the leader validates every field against the
/// transport's mTLS certificate ([`AuthenticatedPeer`]) and its own authoritative membership and
/// policy-epoch tables before processing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthorityClaim {
    pub org: Id,
    pub policy_epoch: u64,
    pub installation: String,
    pub caller_role: PeerRole,
}

/// Forwarded leader-call request carried inside `FrameKind::LeaderCall`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaderCallRequest {
    pub call_id: CallId,
    pub group: u64,
    pub kind: LeaderCallKind,
    pub idempotency_key: IdempotencyKey,
    pub authority: AuthorityClaim,
    pub payload: Vec<u8>,
}

/// Canonical durable receipt returned on `Outcome::Applied` and reproduced identically on retry
/// (`O104-2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallReceipt {
    pub group: u64,
    pub kind: LeaderCallKind,
    pub idempotency_key: IdempotencyKey,
    pub term: u64,
    pub index: u64,
    pub payload_digest: [u8; 32],
    pub receipt_bytes: Vec<u8>,
}

/// Lossless wire representation of a leader-call [`Outcome<CallReceipt>`], preserving exact
/// `(Stage, Cause)` across forwarding (`C05-19`, `O104-4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallOutcomeWire {
    Applied(CallReceipt),
    NotCommitted { cause: Cause },
    Ambiguous { cause: Cause },
    AppliedRejected { cause: Cause },
}

impl CallOutcomeWire {
    pub fn into_outcome(self) -> Outcome<CallReceipt> {
        match self {
            CallOutcomeWire::Applied(r) => Outcome::Applied(r),
            CallOutcomeWire::NotCommitted { cause } => Outcome::not_committed(cause),
            CallOutcomeWire::Ambiguous { cause } => Outcome::ambiguous(cause),
            CallOutcomeWire::AppliedRejected { cause } => Outcome::applied_rejected(cause),
        }
    }

    pub const fn stage(&self) -> Option<Stage> {
        match self {
            CallOutcomeWire::Applied(_) => None,
            CallOutcomeWire::NotCommitted { .. } => Some(Stage::NotCommitted),
            CallOutcomeWire::Ambiguous { .. } => Some(Stage::Ambiguous),
            CallOutcomeWire::AppliedRejected { .. } => Some(Stage::AppliedRejected),
        }
    }

    pub const fn cause(&self) -> Option<Cause> {
        match self {
            CallOutcomeWire::Applied(_) => None,
            CallOutcomeWire::NotCommitted { cause }
            | CallOutcomeWire::Ambiguous { cause }
            | CallOutcomeWire::AppliedRejected { cause } => Some(*cause),
        }
    }
}

/// Reply sent from leader back to forwarding follower inside `FrameKind::LeaderReply`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaderCallReply {
    pub call_id: CallId,
    pub group: u64,
    pub leader_id: u64,
    pub term: u64,
    pub outcome: CallOutcomeWire,
}

// ------------------------------------------------------------------------------------------------
// Wire codec (`SPLC` v1 / `SPLR` v1) with CRC-32C and pre-allocation bounds
// ------------------------------------------------------------------------------------------------

/// Errors returned while encoding or decoding leader-call wire frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallWireError {
    BadMagic,
    UnsupportedVersion(u16),
    Truncated,
    TrailingBytes,
    ChecksumMismatch,
    InvalidCallId,
    UnknownKind(u8),
    KeyKindMismatch,
    InvalidSlot(u16),
    ZeroId,
    InvalidInstallation,
    UnknownRole(u8),
    UnknownOutcomeTag(u8),
    UnknownCauseTag(u8),
    PayloadTooLarge { length: usize, limit: usize },
    Wire(WireError),
}

impl fmt::Display for CallWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "bad leader call wire magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported leader call wire version {v}"),
            Self::Truncated => write!(f, "truncated leader call wire message"),
            Self::TrailingBytes => write!(f, "trailing bytes in leader call wire message"),
            Self::ChecksumMismatch => write!(f, "leader call wire CRC-32C mismatch"),
            Self::InvalidCallId => write!(f, "call_id fields must be nonzero"),
            Self::UnknownKind(k) => write!(f, "unknown leader call kind {k}"),
            Self::KeyKindMismatch => write!(f, "idempotency key does not match leader call kind"),
            Self::InvalidSlot(s) => write!(f, "invalid route slot {s}"),
            Self::ZeroId => write!(f, "nonzero 128-bit ID required"),
            Self::InvalidInstallation => write!(f, "invalid installation identifier"),
            Self::UnknownRole(r) => write!(f, "unknown peer role {r}"),
            Self::UnknownOutcomeTag(t) => write!(f, "unknown leader reply outcome tag {t}"),
            Self::UnknownCauseTag(t) => write!(f, "unknown fault cause tag {t}"),
            Self::PayloadTooLarge { length, limit } => {
                write!(f, "leader call payload {length} exceeds limit {limit}")
            }
            Self::Wire(e) => write!(f, "peer wire framing error: {e}"),
        }
    }
}

impl std::error::Error for CallWireError {}

impl From<WireError> for CallWireError {
    fn from(e: WireError) -> CallWireError {
        CallWireError::Wire(e)
    }
}

fn valid_inst(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_INSTALLATION_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CallWireError> {
        let end = self.pos.checked_add(n).ok_or(CallWireError::Truncated)?;
        if end > self.buf.len() {
            return Err(CallWireError::Truncated);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, CallWireError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, CallWireError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, CallWireError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, CallWireError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    fn id(&mut self) -> Result<Id, CallWireError> {
        let b = self.take(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(b);
        Id::from_bytes(arr).map_err(|_| CallWireError::ZeroId)
    }

    fn finish(self) -> Result<(), CallWireError> {
        if self.pos != self.buf.len() {
            return Err(CallWireError::TrailingBytes);
        }
        Ok(())
    }
}

fn encode_key(out: &mut Vec<u8>, key: &IdempotencyKey) -> Result<(), CallWireError> {
    match key {
        IdempotencyKey::CommandId(id) => {
            out.push(LeaderCallKind::Admission.code());
            out.extend_from_slice(id.as_bytes());
        }
        IdempotencyKey::ReservationBatch {
            reservation_id,
            batch_id,
        } => {
            out.push(LeaderCallKind::Finalization.code());
            out.extend_from_slice(reservation_id.as_bytes());
            out.extend_from_slice(batch_id.as_bytes());
        }
        IdempotencyKey::WindowId { org, window_id } => {
            out.push(LeaderCallKind::Settlement.code());
            out.extend_from_slice(org.as_bytes());
            out.extend_from_slice(&window_id.to_le_bytes());
        }
        IdempotencyKey::BatchIdentity {
            org,
            project,
            source,
            producer,
            slot,
            batch_id,
        } => {
            if *slot >= ROUTE_SLOTS {
                return Err(CallWireError::InvalidSlot(*slot));
            }
            out.push(LeaderCallKind::SlotAppend.code());
            out.extend_from_slice(org.as_bytes());
            out.extend_from_slice(project.as_bytes());
            out.extend_from_slice(source.as_bytes());
            out.extend_from_slice(producer.as_bytes());
            out.extend_from_slice(&slot.to_le_bytes());
            out.extend_from_slice(batch_id.as_bytes());
        }
    }
    Ok(())
}

fn decode_key(r: &mut Reader<'_>) -> Result<IdempotencyKey, CallWireError> {
    let tag = r.u8()?;
    let kind = LeaderCallKind::from_code(tag).ok_or(CallWireError::UnknownKind(tag))?;
    match kind {
        LeaderCallKind::Admission => Ok(IdempotencyKey::CommandId(r.id()?)),
        LeaderCallKind::Finalization => Ok(IdempotencyKey::ReservationBatch {
            reservation_id: r.id()?,
            batch_id: r.id()?,
        }),
        LeaderCallKind::Settlement => Ok(IdempotencyKey::WindowId {
            org: r.id()?,
            window_id: r.u64()?,
        }),
        LeaderCallKind::SlotAppend => {
            let org = r.id()?;
            let project = r.id()?;
            let source = r.id()?;
            let producer = r.id()?;
            let slot = r.u16()?;
            if slot >= ROUTE_SLOTS {
                return Err(CallWireError::InvalidSlot(slot));
            }
            let batch_id = r.id()?;
            Ok(IdempotencyKey::BatchIdentity {
                org,
                project,
                source,
                producer,
                slot,
                batch_id,
            })
        }
    }
}

fn encode_cause(cause: Cause) -> (u8, u8) {
    match cause {
        Cause::NoLeader => (1, 0),
        Cause::QuorumLostOnReadFence => (2, 0),
        Cause::RetryableRefusal(Refusal::Overloaded) => (3, 1),
        Cause::RetryableRefusal(Refusal::RateLimited) => (3, 2),
        Cause::RetryableRefusal(Refusal::CatchingUp) => (3, 3),
        Cause::ReadBehind => (4, 0),
        Cause::Latched => (5, 0),
        Cause::Closing => (6, 0),
        Cause::FailedClosed => (7, 0),
        Cause::Invalid(InvalidReason::Json) => (8, 1),
        Cause::Invalid(InvalidReason::Utf8) => (8, 2),
        Cause::Invalid(InvalidReason::DuplicateKey) => (8, 3),
        Cause::Invalid(InvalidReason::Surrogate) => (8, 4),
        Cause::Invalid(InvalidReason::Depth) => (8, 5),
        Cause::Invalid(InvalidReason::Id) => (8, 6),
        Cause::Invalid(InvalidReason::SpanId) => (8, 7),
        Cause::Invalid(InvalidReason::Labels) => (8, 8),
        Cause::Invalid(InvalidReason::Batch) => (8, 9),
        Cause::Invalid(InvalidReason::Route) => (8, 10),
        Cause::Unauthenticated => (9, 0),
        Cause::Forbidden => (10, 0),
        Cause::Conflict => (11, 0),
        Cause::TooLarge => (12, 0),
        Cause::Unsupported => (13, 0),
        Cause::QuotaExceeded => (14, 0),
        Cause::DeadlineExceeded => (15, 0),
        Cause::Cancelled => (16, 0),
        Cause::NotFound => (17, 0),
        Cause::Corrupt => (18, 0),
        Cause::Untyped => (19, 0),
    }
}

fn decode_cause(tag: u8, sub: u8) -> Result<Cause, CallWireError> {
    match (tag, sub) {
        (1, 0) => Ok(Cause::NoLeader),
        (2, 0) => Ok(Cause::QuorumLostOnReadFence),
        (3, 1) => Ok(Cause::RetryableRefusal(Refusal::Overloaded)),
        (3, 2) => Ok(Cause::RetryableRefusal(Refusal::RateLimited)),
        (3, 3) => Ok(Cause::RetryableRefusal(Refusal::CatchingUp)),
        (4, 0) => Ok(Cause::ReadBehind),
        (5, 0) => Ok(Cause::Latched),
        (6, 0) => Ok(Cause::Closing),
        (7, 0) => Ok(Cause::FailedClosed),
        (8, 1) => Ok(Cause::Invalid(InvalidReason::Json)),
        (8, 2) => Ok(Cause::Invalid(InvalidReason::Utf8)),
        (8, 3) => Ok(Cause::Invalid(InvalidReason::DuplicateKey)),
        (8, 4) => Ok(Cause::Invalid(InvalidReason::Surrogate)),
        (8, 5) => Ok(Cause::Invalid(InvalidReason::Depth)),
        (8, 6) => Ok(Cause::Invalid(InvalidReason::Id)),
        (8, 7) => Ok(Cause::Invalid(InvalidReason::SpanId)),
        (8, 8) => Ok(Cause::Invalid(InvalidReason::Labels)),
        (8, 9) => Ok(Cause::Invalid(InvalidReason::Batch)),
        (8, 10) => Ok(Cause::Invalid(InvalidReason::Route)),
        (9, 0) => Ok(Cause::Unauthenticated),
        (10, 0) => Ok(Cause::Forbidden),
        (11, 0) => Ok(Cause::Conflict),
        (12, 0) => Ok(Cause::TooLarge),
        (13, 0) => Ok(Cause::Unsupported),
        (14, 0) => Ok(Cause::QuotaExceeded),
        (15, 0) => Ok(Cause::DeadlineExceeded),
        (16, 0) => Ok(Cause::Cancelled),
        (17, 0) => Ok(Cause::NotFound),
        (18, 0) => Ok(Cause::Corrupt),
        (19, 0) => Ok(Cause::Untyped),
        _ => Err(CallWireError::UnknownCauseTag(tag)),
    }
}

/// Encodes a [`LeaderCallRequest`] into canonical `"SPLC"` v1 bytes with trailing CRC-32C.
pub fn encode_leader_call(req: &LeaderCallRequest) -> Result<Vec<u8>, CallWireError> {
    if req.call_id.caller_node == 0 || req.call_id.incarnation == 0 || req.call_id.sequence == 0 {
        return Err(CallWireError::InvalidCallId);
    }
    if req.idempotency_key.kind() != req.kind {
        return Err(CallWireError::KeyKindMismatch);
    }
    if !valid_inst(&req.authority.installation) {
        return Err(CallWireError::InvalidInstallation);
    }
    if req.payload.len() > MAX_ENTRY {
        return Err(CallWireError::PayloadTooLarge {
            length: req.payload.len(),
            limit: MAX_ENTRY,
        });
    }
    let mut out = Vec::with_capacity(192 + req.payload.len());
    out.extend_from_slice(&LEADER_CALL_MAGIC);
    out.extend_from_slice(&LEADER_CALL_WIRE_VERSION.to_le_bytes());
    out.push(req.kind.code());
    out.push(req.authority.caller_role.code());
    out.extend_from_slice(&req.call_id.caller_node.to_le_bytes());
    out.extend_from_slice(&req.call_id.incarnation.to_le_bytes());
    out.extend_from_slice(&req.call_id.sequence.to_le_bytes());
    out.extend_from_slice(&req.group.to_le_bytes());
    out.extend_from_slice(req.authority.org.as_bytes());
    out.extend_from_slice(&req.authority.policy_epoch.to_le_bytes());
    let inst_bytes = req.authority.installation.as_bytes();
    out.extend_from_slice(&(inst_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(inst_bytes);
    encode_key(&mut out, &req.idempotency_key)?;
    out.extend_from_slice(&(req.payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&req.payload);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    check_peer_message_bound(out.len())?;
    Ok(out)
}

/// Strictly decodes and verifies a `"SPLC"` v1 [`LeaderCallRequest`].
pub fn decode_leader_call(bytes: &[u8]) -> Result<LeaderCallRequest, CallWireError> {
    check_peer_message_bound(bytes.len())?;
    if bytes.len() < 12 {
        return Err(CallWireError::Truncated);
    }
    let (body, tail) = bytes.split_at(bytes.len() - 4);
    let want_crc = u32::from_le_bytes(tail.try_into().expect("4 bytes"));
    if crc32c(body) != want_crc {
        return Err(CallWireError::ChecksumMismatch);
    }
    let mut r = Reader::new(body);
    if r.take(4)? != LEADER_CALL_MAGIC {
        return Err(CallWireError::BadMagic);
    }
    let version = r.u16()?;
    if version != LEADER_CALL_WIRE_VERSION {
        return Err(CallWireError::UnsupportedVersion(version));
    }
    let kind_code = r.u8()?;
    let kind = LeaderCallKind::from_code(kind_code).ok_or(CallWireError::UnknownKind(kind_code))?;
    let role_code = r.u8()?;
    let caller_role =
        PeerRole::from_code(role_code).ok_or(CallWireError::UnknownRole(role_code))?;
    let caller_node = r.u64()?;
    let incarnation = r.u64()?;
    let sequence = r.u64()?;
    if caller_node == 0 || incarnation == 0 || sequence == 0 {
        return Err(CallWireError::InvalidCallId);
    }
    let group = r.u64()?;
    let org = r.id()?;
    let policy_epoch = r.u64()?;
    let inst_len = r.u16()? as usize;
    if inst_len == 0 || inst_len > MAX_INSTALLATION_LEN {
        return Err(CallWireError::InvalidInstallation);
    }
    let inst_raw = r.take(inst_len)?;
    let installation =
        core::str::from_utf8(inst_raw).map_err(|_| CallWireError::InvalidInstallation)?;
    if !valid_inst(installation) {
        return Err(CallWireError::InvalidInstallation);
    }
    let idempotency_key = decode_key(&mut r)?;
    if idempotency_key.kind() != kind {
        return Err(CallWireError::KeyKindMismatch);
    }
    let payload_len = r.u32()? as usize;
    if payload_len > MAX_ENTRY {
        return Err(CallWireError::PayloadTooLarge {
            length: payload_len,
            limit: MAX_ENTRY,
        });
    }
    let payload = r.take(payload_len)?.to_vec();
    r.finish()?;
    Ok(LeaderCallRequest {
        call_id: CallId {
            caller_node,
            incarnation,
            sequence,
        },
        group,
        kind,
        idempotency_key,
        authority: AuthorityClaim {
            org,
            policy_epoch,
            installation: installation.to_owned(),
            caller_role,
        },
        payload,
    })
}

/// Encodes a [`LeaderCallReply`] into canonical `"SPLR"` v1 bytes with trailing CRC-32C.
pub fn encode_leader_reply(reply: &LeaderCallReply) -> Result<Vec<u8>, CallWireError> {
    if reply.call_id.caller_node == 0
        || reply.call_id.incarnation == 0
        || reply.call_id.sequence == 0
    {
        return Err(CallWireError::InvalidCallId);
    }
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&LEADER_REPLY_MAGIC);
    out.extend_from_slice(&LEADER_CALL_WIRE_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&reply.call_id.caller_node.to_le_bytes());
    out.extend_from_slice(&reply.call_id.incarnation.to_le_bytes());
    out.extend_from_slice(&reply.call_id.sequence.to_le_bytes());
    out.extend_from_slice(&reply.group.to_le_bytes());
    out.extend_from_slice(&reply.leader_id.to_le_bytes());
    out.extend_from_slice(&reply.term.to_le_bytes());

    match &reply.outcome {
        CallOutcomeWire::Applied(receipt) => {
            if receipt.idempotency_key.kind() != receipt.kind {
                return Err(CallWireError::KeyKindMismatch);
            }
            if receipt.receipt_bytes.len() > MAX_RECEIPT_BYTES {
                return Err(CallWireError::PayloadTooLarge {
                    length: receipt.receipt_bytes.len(),
                    limit: MAX_RECEIPT_BYTES,
                });
            }
            out.push(1);
            out.push(receipt.kind.code());
            out.extend_from_slice(&receipt.group.to_le_bytes());
            out.extend_from_slice(&receipt.term.to_le_bytes());
            out.extend_from_slice(&receipt.index.to_le_bytes());
            out.extend_from_slice(&receipt.payload_digest);
            encode_key(&mut out, &receipt.idempotency_key)?;
            out.extend_from_slice(&(receipt.receipt_bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(&receipt.receipt_bytes);
        }
        CallOutcomeWire::NotCommitted { cause } => {
            let (tag, sub) = encode_cause(*cause);
            out.push(2);
            out.push(tag);
            out.push(sub);
        }
        CallOutcomeWire::Ambiguous { cause } => {
            let (tag, sub) = encode_cause(*cause);
            out.push(3);
            out.push(tag);
            out.push(sub);
        }
        CallOutcomeWire::AppliedRejected { cause } => {
            let (tag, sub) = encode_cause(*cause);
            out.push(4);
            out.push(tag);
            out.push(sub);
        }
    }

    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    check_peer_message_bound(out.len())?;
    Ok(out)
}

/// Strictly decodes and verifies a `"SPLR"` v1 [`LeaderCallReply`].
pub fn decode_leader_reply(bytes: &[u8]) -> Result<LeaderCallReply, CallWireError> {
    check_peer_message_bound(bytes.len())?;
    if bytes.len() < 12 {
        return Err(CallWireError::Truncated);
    }
    let (body, tail) = bytes.split_at(bytes.len() - 4);
    let want_crc = u32::from_le_bytes(tail.try_into().expect("4 bytes"));
    if crc32c(body) != want_crc {
        return Err(CallWireError::ChecksumMismatch);
    }
    let mut r = Reader::new(body);
    if r.take(4)? != LEADER_REPLY_MAGIC {
        return Err(CallWireError::BadMagic);
    }
    let version = r.u16()?;
    if version != LEADER_CALL_WIRE_VERSION {
        return Err(CallWireError::UnsupportedVersion(version));
    }
    let reserved = r.u16()?;
    if reserved != 0 {
        return Err(CallWireError::Wire(WireError::NonZeroReserved));
    }
    let caller_node = r.u64()?;
    let incarnation = r.u64()?;
    let sequence = r.u64()?;
    if caller_node == 0 || incarnation == 0 || sequence == 0 {
        return Err(CallWireError::InvalidCallId);
    }
    let group = r.u64()?;
    let leader_id = r.u64()?;
    let term = r.u64()?;
    let outcome_tag = r.u8()?;
    let outcome = match outcome_tag {
        1 => {
            let kcode = r.u8()?;
            let kind = LeaderCallKind::from_code(kcode).ok_or(CallWireError::UnknownKind(kcode))?;
            let r_group = r.u64()?;
            let r_term = r.u64()?;
            let r_index = r.u64()?;
            let mut payload_digest = [0u8; 32];
            payload_digest.copy_from_slice(r.take(32)?);
            let idempotency_key = decode_key(&mut r)?;
            if idempotency_key.kind() != kind {
                return Err(CallWireError::KeyKindMismatch);
            }
            let rlen = r.u32()? as usize;
            if rlen > MAX_RECEIPT_BYTES {
                return Err(CallWireError::PayloadTooLarge {
                    length: rlen,
                    limit: MAX_RECEIPT_BYTES,
                });
            }
            let receipt_bytes = r.take(rlen)?.to_vec();
            CallOutcomeWire::Applied(CallReceipt {
                group: r_group,
                kind,
                idempotency_key,
                term: r_term,
                index: r_index,
                payload_digest,
                receipt_bytes,
            })
        }
        2 => {
            let tag = r.u8()?;
            let sub = r.u8()?;
            CallOutcomeWire::NotCommitted {
                cause: decode_cause(tag, sub)?,
            }
        }
        3 => {
            let tag = r.u8()?;
            let sub = r.u8()?;
            CallOutcomeWire::Ambiguous {
                cause: decode_cause(tag, sub)?,
            }
        }
        4 => {
            let tag = r.u8()?;
            let sub = r.u8()?;
            CallOutcomeWire::AppliedRejected {
                cause: decode_cause(tag, sub)?,
            }
        }
        other => return Err(CallWireError::UnknownOutcomeTag(other)),
    };
    r.finish()?;
    Ok(LeaderCallReply {
        call_id: CallId {
            caller_node,
            incarnation,
            sequence,
        },
        group,
        leader_id,
        term,
        outcome,
    })
}

/// Encodes `req` into a `peer-v1` [`OutboundFrame`] of kind `FrameKind::LeaderCall`.
pub fn encode_leader_call_frame(req: &LeaderCallRequest) -> Result<OutboundFrame, CallWireError> {
    let payload = encode_leader_call(req)?;
    Ok(OutboundFrame::leader_call(u128::from(req.group), payload)?)
}

/// Encodes `reply` into a `peer-v1` [`OutboundFrame`] of kind `FrameKind::LeaderReply`.
pub fn encode_leader_reply_frame(reply: &LeaderCallReply) -> Result<OutboundFrame, CallWireError> {
    let payload = encode_leader_reply(reply)?;
    Ok(OutboundFrame::leader_reply(
        u128::from(reply.group),
        payload,
    )?)
}

// ------------------------------------------------------------------------------------------------
// Certificate-Bound Caller Identity & Authority Validation (`D3-7`)
// ------------------------------------------------------------------------------------------------

/// Authoritative leader-side verification tables for forwarded leader calls (`D3-7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityContext {
    pub local_installation: String,
    pub required_caller_role: PeerRole,
    /// Authorized member `node_id -> current incarnation`.
    pub authorized_members: BTreeMap<u64, u64>,
    /// Active organization `org_id -> minimum required policy_epoch`.
    pub org_policy_epochs: BTreeMap<Id, u64>,
    /// Optional per-member allowlist of organizations that member may forward for.
    pub member_allowed_orgs: Option<BTreeMap<u64, BTreeSet<Id>>>,
}

/// Typed pre-processing refusal when a forwarded leader call violates certificate binding or
/// authority freshness (`D3-7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallerAuthError {
    ForeignInstallation {
        expected: String,
        got: String,
    },
    RoleMismatch {
        expected: PeerRole,
        got: PeerRole,
    },
    CallerNodeSpoofed {
        cert_node: u64,
        claimed_node: u64,
    },
    IncarnationSpoofed {
        cert_incarnation: u64,
        claimed_incarnation: u64,
    },
    AuthorityClaimMismatch,
    UnknownMember {
        node_id: u64,
    },
    StaleIncarnation {
        node_id: u64,
        expected: u64,
        got: u64,
    },
    ForeignOrganization {
        org: Id,
    },
    CrossOrgEscalation {
        node_id: u64,
        org: Id,
    },
    BodyOrgMismatch {
        authority_org: Id,
        body_org: Id,
    },
    StalePolicyEpoch {
        got: u64,
        required: u64,
    },
    InvalidRequest(InvalidReason),
    PayloadTooLarge {
        length: usize,
        limit: usize,
    },
}

impl CallerAuthError {
    /// Converts this pre-processing refusal to a typed wire outcome (never recast as `NoLeader`).
    pub fn to_outcome_wire(&self) -> CallOutcomeWire {
        match self {
            Self::ForeignInstallation { .. }
            | Self::UnknownMember { .. }
            | Self::StaleIncarnation { .. } => CallOutcomeWire::NotCommitted {
                cause: Cause::Unauthenticated,
            },
            Self::RoleMismatch { .. }
            | Self::CallerNodeSpoofed { .. }
            | Self::IncarnationSpoofed { .. }
            | Self::AuthorityClaimMismatch
            | Self::ForeignOrganization { .. }
            | Self::CrossOrgEscalation { .. }
            | Self::BodyOrgMismatch { .. }
            | Self::StalePolicyEpoch { .. } => CallOutcomeWire::NotCommitted {
                cause: Cause::Forbidden,
            },
            Self::InvalidRequest(reason) => CallOutcomeWire::NotCommitted {
                cause: Cause::Invalid(*reason),
            },
            Self::PayloadTooLarge { .. } => CallOutcomeWire::NotCommitted {
                cause: Cause::TooLarge,
            },
        }
    }

    /// Converts this pre-processing refusal to a typed [`Fault`] (`Stage::NotCommitted`).
    pub fn to_fault(&self) -> Fault {
        match self.to_outcome_wire() {
            CallOutcomeWire::NotCommitted { cause } => Fault::at(Stage::NotCommitted, cause),
            _ => unreachable!("to_outcome_wire always emits NotCommitted"),
        }
    }
}

impl fmt::Display for CallerAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignInstallation { expected, got } => {
                write!(f, "foreign installation {got} (expected {expected})")
            }
            Self::RoleMismatch { expected, got } => {
                write!(f, "certificate role {got:?} does not match {expected:?}")
            }
            Self::CallerNodeSpoofed {
                cert_node,
                claimed_node,
            } => write!(
                f,
                "request caller_node {claimed_node} disagrees with authenticated cert node {cert_node}"
            ),
            Self::IncarnationSpoofed {
                cert_incarnation,
                claimed_incarnation,
            } => write!(
                f,
                "request incarnation {claimed_incarnation} disagrees with handshake incarnation {cert_incarnation}"
            ),
            Self::AuthorityClaimMismatch => {
                write!(f, "request authority claim disagrees with peer certificate")
            }
            Self::UnknownMember { node_id } => {
                write!(f, "caller node {node_id} is not an authorized member")
            }
            Self::StaleIncarnation {
                node_id,
                expected,
                got,
            } => write!(
                f,
                "caller node {node_id} presented stale incarnation {got} (expected {expected})"
            ),
            Self::ForeignOrganization { org } => {
                write!(f, "organization {org} is unknown or foreign")
            }
            Self::CrossOrgEscalation { node_id, org } => {
                write!(f, "member {node_id} is not authorized for org {org}")
            }
            Self::BodyOrgMismatch {
                authority_org,
                body_org,
            } => write!(
                f,
                "body org {body_org} disagrees with authority org {authority_org}"
            ),
            Self::StalePolicyEpoch { got, required } => {
                write!(f, "stale policy epoch {got} (required >= {required})")
            }
            Self::InvalidRequest(r) => write!(f, "invalid leader call request: {r:?}"),
            Self::PayloadTooLarge { length, limit } => {
                write!(f, "payload length {length} exceeds {limit}")
            }
        }
    }
}

impl std::error::Error for CallerAuthError {}

/// Strictly validates a forwarded [`LeaderCallRequest`] against the transport's mTLS-verified
/// [`AuthenticatedPeer`] and the leader's [`AuthorityContext`] BEFORE any processing (`D3-7`).
pub fn validate_forwarded_caller(
    peer: &AuthenticatedPeer,
    req: &LeaderCallRequest,
    ctx: &AuthorityContext,
) -> Result<(), CallerAuthError> {
    if peer.installation != ctx.local_installation {
        return Err(CallerAuthError::ForeignInstallation {
            expected: ctx.local_installation.clone(),
            got: peer.installation.clone(),
        });
    }
    if peer.role != ctx.required_caller_role {
        return Err(CallerAuthError::RoleMismatch {
            expected: ctx.required_caller_role,
            got: peer.role,
        });
    }
    if req.call_id.caller_node != peer.node_id {
        return Err(CallerAuthError::CallerNodeSpoofed {
            cert_node: peer.node_id,
            claimed_node: req.call_id.caller_node,
        });
    }
    if req.call_id.incarnation != peer.incarnation {
        return Err(CallerAuthError::IncarnationSpoofed {
            cert_incarnation: peer.incarnation,
            claimed_incarnation: req.call_id.incarnation,
        });
    }
    if req.authority.installation != peer.installation || req.authority.caller_role != peer.role {
        return Err(CallerAuthError::AuthorityClaimMismatch);
    }
    let Some(&expected_incarnation) = ctx.authorized_members.get(&peer.node_id) else {
        return Err(CallerAuthError::UnknownMember {
            node_id: peer.node_id,
        });
    };
    if expected_incarnation != peer.incarnation {
        return Err(CallerAuthError::StaleIncarnation {
            node_id: peer.node_id,
            expected: expected_incarnation,
            got: peer.incarnation,
        });
    }
    let Some(&required_epoch) = ctx.org_policy_epochs.get(&req.authority.org) else {
        return Err(CallerAuthError::ForeignOrganization {
            org: req.authority.org,
        });
    };
    if let Some(allowed_map) = &ctx.member_allowed_orgs {
        let permitted = allowed_map
            .get(&peer.node_id)
            .is_some_and(|orgs| orgs.contains(&req.authority.org));
        if !permitted {
            return Err(CallerAuthError::CrossOrgEscalation {
                node_id: peer.node_id,
                org: req.authority.org,
            });
        }
    }
    if let Some(body_org) = req.idempotency_key.org()
        && body_org != req.authority.org
    {
        return Err(CallerAuthError::BodyOrgMismatch {
            authority_org: req.authority.org,
            body_org,
        });
    }
    if req.authority.policy_epoch < required_epoch {
        return Err(CallerAuthError::StalePolicyEpoch {
            got: req.authority.policy_epoch,
            required: required_epoch,
        });
    }
    if req.idempotency_key.kind() != req.kind {
        return Err(CallerAuthError::InvalidRequest(InvalidReason::Batch));
    }
    if let IdempotencyKey::BatchIdentity { slot, .. } = req.idempotency_key
        && slot >= ROUTE_SLOTS
    {
        return Err(CallerAuthError::InvalidRequest(InvalidReason::Route));
    }
    if check_entry_bound(req.payload.len()).is_err() {
        return Err(CallerAuthError::PayloadTooLarge {
            length: req.payload.len(),
            limit: MAX_ENTRY,
        });
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Leader-Side Call Server (`O104-1`, `O104-2`, `C05-15`, `C05-19`, `D3-7`)
// ------------------------------------------------------------------------------------------------

/// Policy hook allowing domain crates (control / storage) to evaluate authorization, optimistic
/// preconditions, and deterministic ordered apply while keeping `sp-replica` sans-IO.
pub trait LeaderCallPolicy {
    /// Pre-lookup authorization check (`D3-7`, `C05-19`). Runs BEFORE idempotency lookup so an
    /// unauthorized caller cannot probe cached receipts. Returning `Err(outcome)` preserves the
    /// exact typed leader refusal back to the caller unchanged.
    fn authorize(
        &self,
        peer: &AuthenticatedPeer,
        req: &LeaderCallRequest,
    ) -> Result<(), Box<CallOutcomeWire>>;

    /// Post-dedup optimistic precondition check (`C05-19`, `O104-2`, `O104-4`). Runs AFTER
    /// durable idempotency lookup and in-flight coalescing so a retry of an already-applied call
    /// returns its original receipt even though the first apply mutated the guarded state/version.
    fn check_precondition(
        &self,
        _peer: &AuthenticatedPeer,
        _req: &LeaderCallRequest,
    ) -> Result<(), Box<CallOutcomeWire>> {
        Ok(())
    }

    /// Deterministic ordered apply evaluation. Returns canonical receipt bytes on success, or
    /// `Err(cause)` to record an ordered durable rejection (`AppliedRejected(cause)`).
    fn evaluate_apply(
        &self,
        req: &LeaderCallRequest,
        term: u64,
        index: u64,
    ) -> Result<Vec<u8>, Cause>;
}

/// Default deterministic policy that accepts every authenticated call and builds a canonical
/// receipt from `(group, kind, term, index, sha256(payload))`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AcceptAllPolicy;

impl LeaderCallPolicy for AcceptAllPolicy {
    fn authorize(
        &self,
        _peer: &AuthenticatedPeer,
        _req: &LeaderCallRequest,
    ) -> Result<(), Box<CallOutcomeWire>> {
        Ok(())
    }

    fn evaluate_apply(
        &self,
        req: &LeaderCallRequest,
        term: u64,
        index: u64,
    ) -> Result<Vec<u8>, Cause> {
        let mut receipt = Vec::with_capacity(57);
        receipt.extend_from_slice(&req.group.to_le_bytes());
        receipt.push(req.kind.code());
        receipt.extend_from_slice(&term.to_le_bytes());
        receipt.extend_from_slice(&index.to_le_bytes());
        receipt.extend_from_slice(&sha256(&req.payload));
        Ok(receipt)
    }
}

/// Actions emitted by [`LeaderCallServer`] to the group driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaderCallAction {
    /// Submit `payload` to `ReplicaCore` via `Event::Propose { token, payload }`.
    Propose { token: u64, payload: Vec<u8> },
    /// Run a fresh Safe ReadIndex round (`Event::ReadIndex { token }`) before releasing a cached
    /// receipt on retry/lookup so a partitioned or deposed leader never answers (`C05-15`).
    ReadIndexForLookup { token: u64 },
    /// Transmit `reply` back to peer `to` via `FrameKind::LeaderReply`.
    Reply { to: u64, reply: LeaderCallReply },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RecordedOutcome {
    Applied(CallReceipt),
    AppliedRejected(Cause),
}

#[derive(Clone, Debug)]
struct RecordedEffect {
    payload_digest: [u8; 32],
    outcome: RecordedOutcome,
    apply_count: u64,
}

#[derive(Clone, Debug)]
struct InFlightCall {
    kind: LeaderCallKind,
    key: IdempotencyKey,
    proposed_term: u64,
    payload_digest: [u8; 32],
    req: LeaderCallRequest,
    waiters: Vec<(u64, CallId)>,
}

#[derive(Clone, Debug)]
struct PendingLookup {
    waiters: Vec<(u64, CallId)>,
    issued_term: u64,
    outcome: CallOutcomeWire,
}

fn encode_replicated_call(req: &LeaderCallRequest) -> Result<Vec<u8>, CallWireError> {
    let body = encode_leader_call(req)?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&REPLICATED_CALL_MAGIC);
    out.extend_from_slice(&body);
    if check_entry_bound(out.len()).is_err() {
        return Err(CallWireError::PayloadTooLarge {
            length: out.len(),
            limit: MAX_ENTRY,
        });
    }
    Ok(out)
}

fn decode_replicated_call(entry_data: &[u8]) -> Option<LeaderCallRequest> {
    if entry_data.len() < 4 || entry_data[0..4] != REPLICATED_CALL_MAGIC {
        return None;
    }
    decode_leader_call(&entry_data[4..]).ok()
}

/// Sans-IO leader-side handler for forwarded leader calls (`O104-1`, `O104-2`, `C05-15`, `C05-19`,
/// `D3-7`).
#[derive(Debug)]
pub struct LeaderCallServer {
    node_id: u64,
    group: u64,
    authority: AuthorityContext,
    next_proposal_token: u64,
    next_read_token: u64,
    /// Durable applied idempotency table keyed by `(kind, idempotency_key)`.
    recorded: BTreeMap<(LeaderCallKind, IdempotencyKey), RecordedEffect>,
    /// Active proposals keyed by `proposal_token`.
    in_flight: BTreeMap<u64, InFlightCall>,
    /// Index `(kind, idempotency_key) -> proposal_token` to coalesce retries arriving mid-flight.
    in_flight_by_key: BTreeMap<(LeaderCallKind, IdempotencyKey), u64>,
    /// Cached receipt lookups waiting on a live Safe ReadIndex round (`C05-15`).
    pending_lookups: BTreeMap<u64, PendingLookup>,
    rejected_requests: u64,
}

impl LeaderCallServer {
    pub fn new(node_id: u64, group: u64, authority: AuthorityContext) -> LeaderCallServer {
        LeaderCallServer {
            node_id,
            group,
            authority,
            next_proposal_token: 10_000,
            next_read_token: 50_000,
            recorded: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            in_flight_by_key: BTreeMap::new(),
            pending_lookups: BTreeMap::new(),
            rejected_requests: 0,
        }
    }

    pub fn authority_mut(&mut self) -> &mut AuthorityContext {
        &mut self.authority
    }

    pub fn effect_count(&self) -> usize {
        self.recorded.len()
    }

    pub fn applied_count_for(&self, kind: LeaderCallKind, key: &IdempotencyKey) -> u64 {
        self.recorded
            .get(&(kind, key.clone()))
            .map_or(0, |e| e.apply_count)
    }

    pub fn get_receipt(&self, kind: LeaderCallKind, key: &IdempotencyKey) -> Option<&CallReceipt> {
        match self.recorded.get(&(kind, key.clone()))?.outcome {
            RecordedOutcome::Applied(ref r) => Some(r),
            RecordedOutcome::AppliedRejected(_) => None,
        }
    }

    pub fn rejected_request_count(&self) -> u64 {
        self.rejected_requests
    }

    fn make_reply(&self, call_id: CallId, term: u64, outcome: CallOutcomeWire) -> LeaderCallReply {
        LeaderCallReply {
            call_id,
            group: self.group,
            leader_id: self.node_id,
            term,
            outcome,
        }
    }

    /// Handles one inbound `LeaderCallRequest` authenticated by `peer` (from the mTLS leaf cert).
    pub fn on_request(
        &mut self,
        peer: &AuthenticatedPeer,
        req: LeaderCallRequest,
        core: &ReplicaCore,
        policy: &dyn LeaderCallPolicy,
    ) -> Vec<LeaderCallAction> {
        let term = core.term();
        let reply_to = peer.node_id;

        // 1. Certificate-bound caller identity & authority freshness check FIRST (`D3-7`).
        if let Err(err) = validate_forwarded_caller(peer, &req, &self.authority) {
            self.rejected_requests = self.rejected_requests.saturating_add(1);
            return vec![LeaderCallAction::Reply {
                to: reply_to,
                reply: self.make_reply(req.call_id, term, err.to_outcome_wire()),
            }];
        }

        // 2. Group and replica readiness / leadership checks.
        if req.group != self.group {
            self.rejected_requests = self.rejected_requests.saturating_add(1);
            return vec![LeaderCallAction::Reply {
                to: reply_to,
                reply: self.make_reply(
                    req.call_id,
                    term,
                    CallOutcomeWire::NotCommitted {
                        cause: Cause::Invalid(InvalidReason::Route),
                    },
                ),
            }];
        }
        if core.is_latched() {
            return vec![LeaderCallAction::Reply {
                to: reply_to,
                reply: self.make_reply(
                    req.call_id,
                    term,
                    CallOutcomeWire::NotCommitted {
                        cause: Cause::Latched,
                    },
                ),
            }];
        }
        if !core.is_serving() {
            return vec![LeaderCallAction::Reply {
                to: reply_to,
                reply: self.make_reply(
                    req.call_id,
                    term,
                    CallOutcomeWire::NotCommitted {
                        cause: Cause::RetryableRefusal(Refusal::CatchingUp),
                    },
                ),
            }];
        }
        let cs = core.conf_state();
        let is_active_voter =
            cs.voters.contains(&self.node_id) || cs.voters_outgoing.contains(&self.node_id);
        if core.role() != StateRole::Leader || !is_active_voter {
            return vec![LeaderCallAction::Reply {
                to: reply_to,
                reply: self.make_reply(
                    req.call_id,
                    term,
                    CallOutcomeWire::NotCommitted {
                        cause: Cause::NoLeader,
                    },
                ),
            }];
        }

        // 3. Domain authorization check BEFORE idempotency lookup (`C05-19`, `D3-7`): preserve
        //    leader refusals unchanged without recasting them as NoLeader or probing receipts.
        if let Err(refusal_outcome) = policy.authorize(peer, &req) {
            self.rejected_requests = self.rejected_requests.saturating_add(1);
            return vec![LeaderCallAction::Reply {
                to: reply_to,
                reply: self.make_reply(req.call_id, term, *refusal_outcome),
            }];
        }

        let payload_digest = sha256(&req.payload);
        let map_key = (req.kind, req.idempotency_key.clone());

        // 4. Durable idempotency lookup (`O104-2` + `C05-15`):
        //    Even when already applied, release the cached receipt ONLY after a live Safe
        //    ReadIndex quorum observation so a partitioned or deposed leader answers nothing!
        if let Some(existing) = self.recorded.get(&map_key) {
            let outcome = if existing.payload_digest == payload_digest {
                match &existing.outcome {
                    RecordedOutcome::Applied(r) => CallOutcomeWire::Applied(r.clone()),
                    RecordedOutcome::AppliedRejected(c) => {
                        CallOutcomeWire::AppliedRejected { cause: *c }
                    }
                }
            } else {
                CallOutcomeWire::AppliedRejected {
                    cause: Cause::Conflict,
                }
            };
            self.next_read_token = self.next_read_token.saturating_add(1);
            let rtok = self.next_read_token;
            self.pending_lookups.insert(
                rtok,
                PendingLookup {
                    waiters: vec![(reply_to, req.call_id)],
                    issued_term: term,
                    outcome,
                },
            );
            return vec![LeaderCallAction::ReadIndexForLookup { token: rtok }];
        }

        // 5. Coalesce retries arriving while the original proposal is already in flight in the
        //    SAME leader term (never coalesce onto an undecided proposal from a prior deposed term).
        if let Some(&existing_tok) = self.in_flight_by_key.get(&map_key)
            && let Some(entry) = self.in_flight.get_mut(&existing_tok)
            && entry.proposed_term == term
            && entry.payload_digest == payload_digest
        {
            entry.waiters.push((reply_to, req.call_id));
            return Vec::new();
        }

        // 6. Post-dedup optimistic precondition check (`C05-19`, `O104-2`, `O104-4`): evaluated
        //    only for new calls so retries of already-applied effects return their original
        //    receipt even when the first apply advanced the guarded state/version.
        if let Err(refusal_outcome) = policy.check_precondition(peer, &req) {
            self.rejected_requests = self.rejected_requests.saturating_add(1);
            return vec![LeaderCallAction::Reply {
                to: reply_to,
                reply: self.make_reply(req.call_id, term, *refusal_outcome),
            }];
        }

        // 7. Encode replicated entry and emit Propose (`O104-1`).
        let entry_bytes = match encode_replicated_call(&req) {
            Ok(b) => b,
            Err(CallWireError::PayloadTooLarge { .. }) => {
                self.rejected_requests = self.rejected_requests.saturating_add(1);
                return vec![LeaderCallAction::Reply {
                    to: reply_to,
                    reply: self.make_reply(
                        req.call_id,
                        term,
                        CallOutcomeWire::NotCommitted {
                            cause: Cause::TooLarge,
                        },
                    ),
                }];
            }
            Err(_) => {
                self.rejected_requests = self.rejected_requests.saturating_add(1);
                return vec![LeaderCallAction::Reply {
                    to: reply_to,
                    reply: self.make_reply(
                        req.call_id,
                        term,
                        CallOutcomeWire::NotCommitted {
                            cause: Cause::Invalid(InvalidReason::Batch),
                        },
                    ),
                }];
            }
        };

        self.next_proposal_token = self.next_proposal_token.saturating_add(1);
        let prop_token = self.next_proposal_token;
        let replace_stale_term = self
            .in_flight_by_key
            .get(&map_key)
            .and_then(|tok| self.in_flight.get(tok))
            .is_none_or(|e| e.proposed_term != term);
        if replace_stale_term {
            self.in_flight_by_key.insert(map_key, prop_token);
        }
        let call_id = req.call_id;
        let kind = req.kind;
        let key = req.idempotency_key.clone();
        self.in_flight.insert(
            prop_token,
            InFlightCall {
                kind,
                key,
                proposed_term: term,
                payload_digest,
                req,
                waiters: vec![(reply_to, call_id)],
            },
        );
        vec![LeaderCallAction::Propose {
            token: prop_token,
            payload: entry_bytes,
        }]
    }

    /// Deterministically applies a committed replicated leader-call entry on any voter, populating
    /// the idempotency table and receipts so retries count ONCE even across leader changes.
    pub fn on_applied_entry(
        &mut self,
        entry_payload: &[u8],
        term: u64,
        index: u64,
        policy: &dyn LeaderCallPolicy,
    ) -> Option<CallReceipt> {
        let req = decode_replicated_call(entry_payload)?;
        let payload_digest = sha256(&req.payload);
        let map_key = (req.kind, req.idempotency_key.clone());
        if let Some(existing) = self.recorded.get(&map_key) {
            return match &existing.outcome {
                RecordedOutcome::Applied(r) if existing.payload_digest == payload_digest => {
                    Some(r.clone())
                }
                _ => None,
            };
        }
        match policy.evaluate_apply(&req, term, index) {
            Ok(receipt_bytes) => {
                let receipt = CallReceipt {
                    group: req.group,
                    kind: req.kind,
                    idempotency_key: req.idempotency_key.clone(),
                    term,
                    index,
                    payload_digest,
                    receipt_bytes,
                };
                self.recorded.insert(
                    map_key,
                    RecordedEffect {
                        payload_digest,
                        outcome: RecordedOutcome::Applied(receipt.clone()),
                        apply_count: 1,
                    },
                );
                Some(receipt)
            }
            Err(cause) => {
                self.recorded.insert(
                    map_key,
                    RecordedEffect {
                        payload_digest,
                        outcome: RecordedOutcome::AppliedRejected(cause),
                        apply_count: 1,
                    },
                );
                None
            }
        }
    }

    /// Resolves an in-flight proposal once `ReplicaCore` emits `Action::Reply { token, outcome }`
    /// (which occurs strictly AFTER quorum fsync and durable local apply while still leader).
    pub fn on_proposal_reply(
        &mut self,
        token: u64,
        outcome: Outcome<CommittedPosition>,
        leader_term: u64,
        policy: &dyn LeaderCallPolicy,
    ) -> Vec<LeaderCallAction> {
        let Some(call) = self.in_flight.remove(&token) else {
            return Vec::new();
        };
        let map_key = (call.kind, call.key.clone());
        if self.in_flight_by_key.get(&map_key) == Some(&token) {
            self.in_flight_by_key.remove(&map_key);
        }

        let wire_outcome = match outcome {
            Outcome::Applied(pos) => {
                // Ensure the effect is recorded even if the driver did not invoke `on_applied_entry`
                // directly, while NEVER incrementing `apply_count` past 1.
                if let Some(existing) = self.recorded.get(&map_key) {
                    if existing.payload_digest == call.payload_digest {
                        match &existing.outcome {
                            RecordedOutcome::Applied(r) => CallOutcomeWire::Applied(r.clone()),
                            RecordedOutcome::AppliedRejected(c) => {
                                CallOutcomeWire::AppliedRejected { cause: *c }
                            }
                        }
                    } else {
                        CallOutcomeWire::AppliedRejected {
                            cause: Cause::Conflict,
                        }
                    }
                } else {
                    match policy.evaluate_apply(&call.req, pos.term, pos.index) {
                        Ok(receipt_bytes) => {
                            let receipt = CallReceipt {
                                group: call.req.group,
                                kind: call.kind,
                                idempotency_key: call.key,
                                term: pos.term,
                                index: pos.index,
                                payload_digest: call.payload_digest,
                                receipt_bytes,
                            };
                            self.recorded.insert(
                                map_key,
                                RecordedEffect {
                                    payload_digest: call.payload_digest,
                                    outcome: RecordedOutcome::Applied(receipt.clone()),
                                    apply_count: 1,
                                },
                            );
                            CallOutcomeWire::Applied(receipt)
                        }
                        Err(cause) => {
                            self.recorded.insert(
                                map_key,
                                RecordedEffect {
                                    payload_digest: call.payload_digest,
                                    outcome: RecordedOutcome::AppliedRejected(cause),
                                    apply_count: 1,
                                },
                            );
                            CallOutcomeWire::AppliedRejected { cause }
                        }
                    }
                }
            }
            Outcome::NotCommitted(u) => CallOutcomeWire::NotCommitted {
                cause: fault_to_cause(u.fault()),
            },
            Outcome::Ambiguous(u) => CallOutcomeWire::Ambiguous {
                cause: fault_to_cause(u.fault()),
            },
            Outcome::AppliedRejected(r) => CallOutcomeWire::AppliedRejected {
                cause: fault_to_cause(r.fault()),
            },
        };

        // Gate externally visible Applied / AppliedRejected release behind a fresh Safe ReadIndex
        // quorum observation (`C05-15`, Global Constraint 5) so a leader partitioned between
        // commit/apply and release (before `check_quorum` steps it down) never acknowledges.
        if matches!(
            wire_outcome,
            CallOutcomeWire::Applied(_) | CallOutcomeWire::AppliedRejected { .. }
        ) {
            self.next_read_token = self.next_read_token.saturating_add(1);
            let rtok = self.next_read_token;
            self.pending_lookups.insert(
                rtok,
                PendingLookup {
                    waiters: call.waiters,
                    issued_term: leader_term,
                    outcome: wire_outcome,
                },
            );
            return vec![LeaderCallAction::ReadIndexForLookup { token: rtok }];
        }

        call.waiters
            .into_iter()
            .map(|(to, call_id)| LeaderCallAction::Reply {
                to,
                reply: self.make_reply(call_id, leader_term, wire_outcome.clone()),
            })
            .collect()
    }

    /// Releases a pending quorum-fenced reply (applied write or cached-receipt lookup) ONLY after
    /// a live Safe ReadIndex round confirmed quorum in the same leader term (`C05-15`, Global
    /// Constraint 5).
    pub fn on_read_ready(&mut self, token: u64, _index: u64, term: u64) -> Vec<LeaderCallAction> {
        let Some(lookup) = self.pending_lookups.remove(&token) else {
            return Vec::new();
        };
        let outcome = if term == lookup.issued_term {
            lookup.outcome
        } else {
            CallOutcomeWire::Ambiguous {
                cause: Cause::NoLeader,
            }
        };
        lookup
            .waiters
            .into_iter()
            .map(|(to, call_id)| LeaderCallAction::Reply {
                to,
                reply: self.make_reply(call_id, term, outcome.clone()),
            })
            .collect()
    }

    /// Fails a pending quorum-fenced release or cached-receipt lookup when quorum was lost or
    /// leadership ended (`C05-15`).
    ///
    /// Returns `Ambiguous` rather than `NotCommitted` because the key is already recorded locally
    /// and a partitioned/deposed leader must never falsely promise `NotCommitted`.
    pub fn on_read_failed(&mut self, token: u64, fault: Fault) -> Vec<LeaderCallAction> {
        let Some(lookup) = self.pending_lookups.remove(&token) else {
            return Vec::new();
        };
        let cause = fault_to_cause(&fault);
        lookup
            .waiters
            .into_iter()
            .map(|(to, call_id)| LeaderCallAction::Reply {
                to,
                reply: self.make_reply(call_id, 0, CallOutcomeWire::Ambiguous { cause }),
            })
            .collect()
    }
}

fn fault_to_cause(fault: &Fault) -> Cause {
    match fault.detail() {
        "no_leader" => Cause::NoLeader,
        "quorum_lost" => Cause::QuorumLostOnReadFence,
        "overloaded" => Cause::RetryableRefusal(Refusal::Overloaded),
        "rate_limited" => Cause::RetryableRefusal(Refusal::RateLimited),
        "catching_up" => Cause::RetryableRefusal(Refusal::CatchingUp),
        "read_behind" => Cause::ReadBehind,
        "latched" => Cause::Latched,
        "closing" => Cause::Closing,
        "failed_closed" => Cause::FailedClosed,
        "json" => Cause::Invalid(InvalidReason::Json),
        "utf8" => Cause::Invalid(InvalidReason::Utf8),
        "duplicate_key" => Cause::Invalid(InvalidReason::DuplicateKey),
        "surrogate" => Cause::Invalid(InvalidReason::Surrogate),
        "depth" => Cause::Invalid(InvalidReason::Depth),
        "id" => Cause::Invalid(InvalidReason::Id),
        "span_id" => Cause::Invalid(InvalidReason::SpanId),
        "labels" => Cause::Invalid(InvalidReason::Labels),
        "batch" => Cause::Invalid(InvalidReason::Batch),
        "route" => Cause::Invalid(InvalidReason::Route),
        "unauthenticated" => Cause::Unauthenticated,
        "forbidden" => Cause::Forbidden,
        "conflict" => Cause::Conflict,
        "too_large" => Cause::TooLarge,
        "unsupported" => Cause::Unsupported,
        "quota_exceeded" => Cause::QuotaExceeded,
        "timeout" => Cause::DeadlineExceeded,
        "cancelled" => Cause::Cancelled,
        "not_found" => Cause::NotFound,
        "corrupt" => Cause::Corrupt,
        _ => Cause::Untyped,
    }
}

// ------------------------------------------------------------------------------------------------
// Follower-Side Forwarding Client (`O104-1`, `O104-2`, `O104-3`, `O104-4`, `C05-19`)
// ------------------------------------------------------------------------------------------------

/// Observed stage of a forwarded call inside [`LeaderCallClient`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardStage {
    BeforeSend,
    SentAwaitingReply,
    Completed,
}

/// Actions emitted by [`LeaderCallClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForwardAction {
    Send {
        to: u64,
        frame: OutboundFrame,
    },
    Resolved {
        call_id: CallId,
        outcome: Outcome<CallReceipt>,
    },
}

#[derive(Clone, Debug)]
struct PendingForward {
    active_wire_call_id: CallId,
    /// Wire call IDs of earlier attempts kept mapped so a reordered late `Applied` /
    /// `AppliedRejected` reply from attempt 1 still resolves cleanly while stale non-final
    /// failures are ignored (`O104-2`).
    prior_wire_call_ids: Vec<CallId>,
    req: LeaderCallRequest,
    idempotent: bool,
    ctx: Ctx,
    stage: ForwardStage,
    /// Becomes `true` once any attempt has crossed the wire and NEVER reverts to `false`, so a
    /// failed retry after a prior send never downgrades `Ambiguous` to `NotCommitted`.
    ever_sent: bool,
    /// True once a retry has been emitted after an earlier attempt crossed the wire.
    retried_after_send: bool,
}

/// Sans-IO follower-side forwarding client (`O104-1`, `O104-2`, `O104-3`, `O104-4`, `C05-19`).
///
/// Structurally possesses NO local apply or local fallback path: after an ambiguous transport
/// failure, a follower NEVER runs the transition locally (`C05-19`).
#[derive(Debug)]
pub struct LeaderCallClient {
    caller_node: u64,
    incarnation: u64,
    installation: String,
    caller_role: PeerRole,
    next_sequence: u64,
    pending: BTreeMap<CallId, PendingForward>,
    wire_to_logical: BTreeMap<CallId, CallId>,
}

impl LeaderCallClient {
    pub fn new(
        caller_node: u64,
        incarnation: u64,
        installation: String,
        caller_role: PeerRole,
    ) -> LeaderCallClient {
        LeaderCallClient {
            caller_node,
            incarnation,
            installation,
            caller_role,
            next_sequence: 0,
            pending: BTreeMap::new(),
            wire_to_logical: BTreeMap::new(),
        }
    }

    /// Structurally always `0`: followers never perform local fallback after ambiguity (`C05-19`).
    pub const fn local_fallback_attempts(&self) -> u64 {
        0
    }

    pub fn stage(&self, call_id: CallId) -> Option<ForwardStage> {
        self.pending.get(&call_id).map(|p| p.stage)
    }

    fn alloc_call_id(&mut self) -> CallId {
        self.next_sequence = self.next_sequence.saturating_add(1);
        CallId {
            caller_node: self.caller_node,
            incarnation: self.incarnation,
            sequence: self.next_sequence,
        }
    }

    /// Initiates a forwarded leader call, checking `ctx` and target leader before emitting
    /// `ForwardAction::Send`.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_call(
        &mut self,
        group: u64,
        leader: Option<u64>,
        kind: LeaderCallKind,
        idempotency_key: IdempotencyKey,
        org: Id,
        policy_epoch: u64,
        payload: Vec<u8>,
        idempotent: bool,
        ctx: Ctx,
        clock: &dyn Clock,
    ) -> (CallId, Vec<ForwardAction>) {
        let call_id = self.alloc_call_id();

        if let Err(fault) = ctx.check(clock) {
            let cause = fault_to_cause(&fault);
            let mapped = if cause == Cause::Cancelled {
                map_fault(CallStage::BeforeSend, FaultTrigger::CallerCancelled)
            } else {
                map_fault(CallStage::BeforeSend, FaultTrigger::ReadFenceTimeout)
            };
            return (
                call_id,
                vec![ForwardAction::Resolved {
                    call_id,
                    outcome: mapped.to_outcome(),
                }],
            );
        }

        let Some(target_leader) = leader.filter(|&id| id != 0) else {
            let mapped = map_fault(CallStage::BeforeSend, FaultTrigger::NoLeaderKnown);
            return (
                call_id,
                vec![ForwardAction::Resolved {
                    call_id,
                    outcome: mapped.to_outcome(),
                }],
            );
        };

        let req = LeaderCallRequest {
            call_id,
            group,
            kind,
            idempotency_key,
            authority: AuthorityClaim {
                org,
                policy_epoch,
                installation: self.installation.clone(),
                caller_role: self.caller_role,
            },
            payload,
        };
        let frame = match encode_leader_call_frame(&req) {
            Ok(f) => f,
            Err(CallWireError::PayloadTooLarge { .. }) => {
                return (
                    call_id,
                    vec![ForwardAction::Resolved {
                        call_id,
                        outcome: Outcome::not_committed(Cause::TooLarge),
                    }],
                );
            }
            Err(_) => {
                return (
                    call_id,
                    vec![ForwardAction::Resolved {
                        call_id,
                        outcome: Outcome::not_committed(Cause::Invalid(InvalidReason::Batch)),
                    }],
                );
            }
        };

        self.wire_to_logical.insert(call_id, call_id);
        self.pending.insert(
            call_id,
            PendingForward {
                active_wire_call_id: call_id,
                prior_wire_call_ids: Vec::new(),
                req,
                idempotent,
                ctx,
                stage: ForwardStage::BeforeSend,
                ever_sent: false,
                retried_after_send: false,
            },
        );
        (
            call_id,
            vec![ForwardAction::Send {
                to: target_leader,
                frame,
            }],
        )
    }

    /// Reports the synchronous enqueue result from [`crate::net::PeerNet::send`].
    pub fn on_send_status(
        &mut self,
        call_id: CallId,
        status: SendStatus,
        _clock: &dyn Clock,
    ) -> Vec<ForwardAction> {
        let Some(p) = self.pending.get_mut(&call_id) else {
            return Vec::new();
        };
        match status {
            SendStatus::Queued | SendStatus::Superseded | SendStatus::Merged => {
                p.stage = ForwardStage::SentAwaitingReply;
                p.ever_sent = true;
                Vec::new()
            }
            SendStatus::Unreachable(reason) => {
                if p.stage == ForwardStage::Completed {
                    return Vec::new();
                }
                let stage = if p.ever_sent {
                    CallStage::SendCompletedNoReply
                } else {
                    CallStage::BeforeSend
                };
                self.remove_pending(call_id);
                let trigger = match reason {
                    UnreachableReason::Closed => FaultTrigger::NodeClosing,
                    UnreachableReason::PayloadTooLarge => {
                        let outcome = if stage == CallStage::SendCompletedNoReply {
                            Outcome::ambiguous(Cause::TooLarge)
                        } else {
                            Outcome::not_committed(Cause::TooLarge)
                        };
                        return vec![ForwardAction::Resolved { call_id, outcome }];
                    }
                    UnreachableReason::QueueFull
                    | UnreachableReason::GroupQueueFull
                    | UnreachableReason::Disconnected => FaultTrigger::LeaderUnreachable,
                };
                let mapped = map_fault(stage, trigger);
                vec![ForwardAction::Resolved {
                    call_id,
                    outcome: mapped.to_outcome(),
                }]
            }
        }
    }

    /// Handles a connection drop or lost reply for `call_id` (`O104-2`, `O104-3`, `O104-4`).
    pub fn on_transport_drop(
        &mut self,
        call_id: CallId,
        new_leader: Option<u64>,
        clock: &dyn Clock,
    ) -> Vec<ForwardAction> {
        let Some(p) = self.pending.get(&call_id).cloned() else {
            return Vec::new();
        };
        if p.stage == ForwardStage::Completed {
            return Vec::new();
        }
        let stage = if p.ever_sent {
            CallStage::SendCompletedNoReply
        } else {
            CallStage::BeforeSend
        };

        // Check caller cancellation first so cancellation NEVER turns into NoLeader or Timeout (`O104-4`).
        if p.ctx.token().is_cancelled() {
            self.remove_pending(call_id);
            let mapped = map_fault(stage, FaultTrigger::CallerCancelled);
            return vec![ForwardAction::Resolved {
                call_id,
                outcome: mapped.to_outcome(),
            }];
        }

        let deadline_remaining = p.ctx.check(clock).is_ok();
        let mapped = map_fault(
            stage,
            FaultTrigger::TransportDrop {
                idempotent: p.idempotent,
                deadline_remaining,
            },
        );
        if mapped.retry_with_same_identity
            && let Some(target) = new_leader.filter(|&id| id != 0)
        {
            let retry_wire_id = self.alloc_call_id();
            let mut retry_req = p.req.clone();
            retry_req.call_id = retry_wire_id;
            if let Ok(frame) = encode_leader_call_frame(&retry_req) {
                if let Some(entry) = self.pending.get_mut(&call_id) {
                    let prev_wire_id = entry.active_wire_call_id;
                    entry.prior_wire_call_ids.push(prev_wire_id);
                    entry.active_wire_call_id = retry_wire_id;
                    entry.req = retry_req;
                    entry.stage = ForwardStage::BeforeSend;
                    entry.retried_after_send = entry.ever_sent;
                    self.wire_to_logical.insert(retry_wire_id, call_id);
                }
                return vec![ForwardAction::Send { to: target, frame }];
            }
        }

        self.remove_pending(call_id);
        vec![ForwardAction::Resolved {
            call_id,
            outcome: mapped.to_outcome(),
        }]
    }

    /// Handles an untyped transport fault (`O104-3`): always non-retryable, no `Retry-After`.
    pub fn on_untyped_transport_fault(&mut self, call_id: CallId) -> Vec<ForwardAction> {
        let Some(p) = self.remove_pending(call_id) else {
            return Vec::new();
        };
        if p.stage == ForwardStage::Completed {
            return Vec::new();
        }
        let stage = if p.ever_sent {
            CallStage::SendCompletedNoReply
        } else {
            CallStage::BeforeSend
        };
        let mapped = map_fault(stage, FaultTrigger::UntypedTransportFault);
        vec![ForwardAction::Resolved {
            call_id,
            outcome: mapped.to_outcome(),
        }]
    }

    /// Polls caller cancellation or deadline expiry for an in-flight call (`O104-4`).
    pub fn on_poll_ctx(&mut self, call_id: CallId, clock: &dyn Clock) -> Vec<ForwardAction> {
        let Some(p) = self.pending.get(&call_id) else {
            return Vec::new();
        };
        let Err(fault) = p.ctx.check(clock) else {
            return Vec::new();
        };
        if p.stage == ForwardStage::Completed {
            return Vec::new();
        }
        let stage = if p.ever_sent {
            CallStage::SendCompletedNoReply
        } else {
            CallStage::BeforeSend
        };
        let cause = fault_to_cause(&fault);
        self.remove_pending(call_id);
        let mapped = if cause == Cause::Cancelled {
            map_fault(stage, FaultTrigger::CallerCancelled)
        } else if stage == CallStage::BeforeSend {
            map_fault(stage, FaultTrigger::ReadFenceTimeout)
        } else {
            map_fault(
                stage,
                FaultTrigger::TransportDrop {
                    idempotent: true,
                    deadline_remaining: false,
                },
            )
        };
        vec![ForwardAction::Resolved {
            call_id,
            outcome: mapped.to_outcome(),
        }]
    }

    /// Delivers a `LeaderCallReply` from the leader, preserving the leader's exact outcome, stage,
    /// cause, and retryability unchanged (`C05-19`, `O104-4`).
    pub fn on_reply(&mut self, reply: LeaderCallReply) -> Vec<ForwardAction> {
        let Some(&logical_id) = self.wire_to_logical.get(&reply.call_id) else {
            return Vec::new();
        };
        let Some(p) = self.pending.get(&logical_id) else {
            self.wire_to_logical.remove(&reply.call_id);
            return Vec::new();
        };
        if reply.group != p.req.group {
            return Vec::new();
        }
        if let CallOutcomeWire::Applied(ref receipt) = reply.outcome
            && (receipt.group != p.req.group
                || receipt.kind != p.req.kind
                || receipt.idempotency_key != p.req.idempotency_key)
        {
            return Vec::new();
        }
        let is_active_attempt = reply.call_id == p.active_wire_call_id;
        if !is_active_attempt {
            // Reordered late reply from an earlier superseded attempt:
            // - A final `Applied` or `AppliedRejected` outcome resolves the call cleanly.
            // - A non-final `NotCommitted` or `Ambiguous` failure from the old attempt is ignored
            //   so the newer active retry is NOT aborted prematurely.
            if !matches!(
                reply.outcome,
                CallOutcomeWire::Applied(_) | CallOutcomeWire::AppliedRejected { .. }
            ) {
                self.wire_to_logical.remove(&reply.call_id);
                return Vec::new();
            }
        }
        let p = self.remove_pending(logical_id).expect("present");
        let outcome = match reply.outcome {
            // If an earlier attempt already crossed the wire without a definite `NotCommitted`
            // reply, a retry landing on a non-leader or failing before proposal MUST NOT promise
            // `NotCommitted` to the caller (preserve cause at `Ambiguous`).
            CallOutcomeWire::NotCommitted { cause } if p.retried_after_send => {
                Outcome::ambiguous(cause)
            }
            other => other.into_outcome(),
        };
        vec![ForwardAction::Resolved {
            call_id: logical_id,
            outcome,
        }]
    }

    fn remove_pending(&mut self, call_id: CallId) -> Option<PendingForward> {
        let p = self.pending.remove(&call_id)?;
        self.wire_to_logical.remove(&p.active_wire_call_id);
        for old in &p.prior_wire_call_ids {
            self.wire_to_logical.remove(old);
        }
        self.wire_to_logical.remove(&call_id);
        Some(p)
    }
}

// ------------------------------------------------------------------------------------------------
// PR-10 / D7.2-7 Peer-Forwarded Read Scope, Request, Response, Validation, and Wire Codec
// ------------------------------------------------------------------------------------------------

/// Minimal peer-bound read authorization token carried inside a [`ForwardedReadRequest`]
/// (`D7.2-7`, R-41 PR-10).
///
/// Never serializes or reconstructs a raw `sp_auth::Scope` (preserving `C02-1` and `C02-7`).
/// The receiving voter validates the transport's mTLS leaf certificate ([`AuthenticatedPeer`])
/// and its own [`AuthorityContext`] BEFORE consulting any project or source grant, and enforces
/// the same R-28 row-level, PR-5 authority-cell, and deny-set checks as a voter-local scan.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ForwardedReadScope {
    pub org: Id,
    pub principal: Id,
    pub policy_epoch: u64,
    /// Visibility fingerprint copied verbatim from `Scope::fingerprint().as_bytes()`.
    pub fingerprint: [u8; 32],
    pub installation: String,
    pub caller_role: PeerRole,
    /// Explicit per-project read grants projected from the caller's `Scope` (no wildcard).
    pub project_grants: Vec<(Id, Permission)>,
    /// Explicit named restricted-raw source grants `(project, source_id)` projected from the
    /// caller's `Scope` (only effective when `(project, Permission::RawRead)` is also granted).
    pub restricted_sources: Vec<(Id, Id)>,
}

impl ForwardedReadScope {
    /// Projects the minimal set of read entitlements needed for `(projects, signal)` from an
    /// authenticated `sp_auth::Scope` without serializing the `Scope` itself (`C02-1`, `D7.2-7`).
    pub fn from_scope(
        scope: &Scope,
        projects: &[Id],
        signal: Signal,
        restricted_sources: &[(Id, Id)],
        installation: String,
        caller_role: PeerRole,
    ) -> ForwardedReadScope {
        let sig_perm = match signal {
            Signal::ProfileChunk => Permission::ProfilesRead,
            Signal::ReplayChunk => Permission::ReplayRead,
            _ => Permission::TelemetryRead,
        };
        let allows_raw = !matches!(signal, Signal::ProfileChunk | Signal::ReplayChunk);
        let mut grants = BTreeSet::new();
        let mut sources = BTreeSet::new();
        for &proj in projects {
            if scope.allows(proj, sig_perm) {
                grants.insert((proj, sig_perm));
            }
            if allows_raw && scope.allows(proj, Permission::RawRead) {
                grants.insert((proj, Permission::RawRead));
                for &(sp, src_id) in restricted_sources {
                    if sp == proj
                        && SourceName::new(&src_id.to_string())
                            .is_ok_and(|name| scope.allows_source(proj, &name))
                    {
                        sources.insert((proj, src_id));
                    }
                }
            }
        }
        ForwardedReadScope {
            org: scope.org(),
            principal: scope.principal(),
            policy_epoch: scope.policy_epoch().get(),
            fingerprint: *scope.fingerprint().as_bytes(),
            installation,
            caller_role,
            project_grants: grants.into_iter().collect(),
            restricted_sources: sources.into_iter().collect(),
        }
    }

    /// Whether this forwarded read scope explicitly grants `perm` on `project` (no wildcard).
    pub fn allows(&self, project: Id, perm: Permission) -> bool {
        self.project_grants.contains(&(project, perm))
    }

    /// Whether this forwarded read scope grants both `Permission::RawRead` on `project` and the
    /// named restricted-raw source reader grant for `source` (R-28).
    pub fn allows_restricted_source(&self, project: Id, source: Id) -> bool {
        self.allows(project, Permission::RawRead)
            && self.restricted_sources.contains(&(project, source))
    }
}

/// Caller transport metadata needed when a non-voter node forwards a fenced slot read to a voter
/// peer (`D7.2-7`, PR-10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardedReadMeta {
    pub call_id: CallId,
    pub installation: String,
    pub caller_role: PeerRole,
    /// Candidate `(project, source_id)` restricted-raw source grants to project if and only if
    /// the caller's `Scope` already grants them.
    pub restricted_sources: Vec<(Id, Id)>,
}

/// Peer-forwarded fenced read request for a single data slot (`D7.2-7`, R-41 PR-10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardedReadRequest {
    pub call_id: CallId,
    pub slot: RouteSlot,
    pub fenced_index: u64,
    pub scope: ForwardedReadScope,
    pub projects: Vec<Id>,
    pub signal: Signal,
    pub start_ns: i64,
    pub end_ns: i64,
    pub now_wall_ns: u64,
}

/// Peer-forwarded fenced read response from a voter peer (`D7.2-7`, R-41 PR-10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardedReadResponse {
    pub call_id: CallId,
    pub slot: RouteSlot,
    pub responder_node: u64,
    pub result: Result<(Vec<ScannedRow>, ShardWatermark), Fault>,
}

/// Sans-IO forwarding seam implemented by the peer transport/router so a node hosting no voter
/// for a requested slot can forward its fenced read to a voter peer (`D7.2-7`, PR-10).
pub trait ForwardedReadExecutor {
    fn forward_read(&mut self, req: ForwardedReadRequest) -> Result<ForwardedReadResponse, Fault>;
}

/// Strictly validates a [`ForwardedReadRequest`] against the transport's mTLS-verified
/// [`AuthenticatedPeer`] and the voter's [`AuthorityContext`] BEFORE touching any group or view
/// (`D7.2-7`, `D3-7`).
pub fn validate_forwarded_read_caller(
    peer: &AuthenticatedPeer,
    req: &ForwardedReadRequest,
    ctx: &AuthorityContext,
) -> Result<(), CallerAuthError> {
    if peer.installation != ctx.local_installation {
        return Err(CallerAuthError::ForeignInstallation {
            expected: ctx.local_installation.clone(),
            got: peer.installation.clone(),
        });
    }
    if peer.role != ctx.required_caller_role {
        return Err(CallerAuthError::RoleMismatch {
            expected: ctx.required_caller_role,
            got: peer.role,
        });
    }
    if req.call_id.caller_node != peer.node_id {
        return Err(CallerAuthError::CallerNodeSpoofed {
            cert_node: peer.node_id,
            claimed_node: req.call_id.caller_node,
        });
    }
    if req.call_id.incarnation != peer.incarnation {
        return Err(CallerAuthError::IncarnationSpoofed {
            cert_incarnation: peer.incarnation,
            claimed_incarnation: req.call_id.incarnation,
        });
    }
    if req.call_id.sequence == 0 {
        return Err(CallerAuthError::InvalidRequest(InvalidReason::Batch));
    }
    if req.scope.installation != peer.installation || req.scope.caller_role != peer.role {
        return Err(CallerAuthError::AuthorityClaimMismatch);
    }
    let Some(&expected_incarnation) = ctx.authorized_members.get(&peer.node_id) else {
        return Err(CallerAuthError::UnknownMember {
            node_id: peer.node_id,
        });
    };
    if expected_incarnation != peer.incarnation {
        return Err(CallerAuthError::StaleIncarnation {
            node_id: peer.node_id,
            expected: expected_incarnation,
            got: peer.incarnation,
        });
    }
    let Some(&required_epoch) = ctx.org_policy_epochs.get(&req.scope.org) else {
        return Err(CallerAuthError::ForeignOrganization { org: req.scope.org });
    };
    if let Some(allowed_map) = &ctx.member_allowed_orgs {
        let permitted = allowed_map
            .get(&peer.node_id)
            .is_some_and(|orgs| orgs.contains(&req.scope.org));
        if !permitted {
            return Err(CallerAuthError::CrossOrgEscalation {
                node_id: peer.node_id,
                org: req.scope.org,
            });
        }
    }
    if req.scope.policy_epoch < required_epoch {
        return Err(CallerAuthError::StalePolicyEpoch {
            got: req.scope.policy_epoch,
            required: required_epoch,
        });
    }
    if req.scope.fingerprint == [0u8; 32] {
        return Err(CallerAuthError::AuthorityClaimMismatch);
    }
    if req.projects.is_empty()
        || req.projects.len() > MAX_FORWARDED_PROJECTS
        || req.scope.project_grants.len() > MAX_FORWARDED_GRANTS
        || req.scope.restricted_sources.len() > MAX_FORWARDED_SOURCES
        || req.start_ns > req.end_ns
    {
        return Err(CallerAuthError::InvalidRequest(InvalidReason::Batch));
    }
    let req_projects: BTreeSet<Id> = req.projects.iter().copied().collect();
    for &(proj, perm) in &req.scope.project_grants {
        if !is_forwarded_read_permission(perm) || !req_projects.contains(&proj) {
            return Err(CallerAuthError::AuthorityClaimMismatch);
        }
    }
    for &(proj, _) in &req.scope.restricted_sources {
        if !req_projects.contains(&proj) {
            return Err(CallerAuthError::AuthorityClaimMismatch);
        }
    }
    Ok(())
}

/// Only explicit read permissions may ever travel inside a [`ForwardedReadScope`] (`D7.2-7`,
/// `C02-1`): admin, write, and ingest permissions are strictly forbidden on the read wire token.
const fn is_forwarded_read_permission(p: Permission) -> bool {
    matches!(
        p,
        Permission::TelemetryRead
            | Permission::RawRead
            | Permission::ReplayRead
            | Permission::ProfilesRead
    )
}

fn encode_forwarded_read_permission(p: Permission) -> Result<u8, CallWireError> {
    match p {
        Permission::TelemetryRead => Ok(0),
        Permission::RawRead => Ok(2),
        Permission::ReplayRead => Ok(5),
        Permission::ProfilesRead => Ok(6),
        _ => Err(CallWireError::UnknownKind(0xff)),
    }
}

fn decode_forwarded_read_permission(code: u8) -> Result<Permission, CallWireError> {
    match code {
        0 => Ok(Permission::TelemetryRead),
        2 => Ok(Permission::RawRead),
        5 => Ok(Permission::ReplayRead),
        6 => Ok(Permission::ProfilesRead),
        other => Err(CallWireError::UnknownKind(other)),
    }
}

/// Encodes a [`ForwardedReadRequest`] into canonical `"SPFR"` v1 bytes with trailing CRC-32C
/// (`D7.2-7`, never serializing `sp_auth::Scope`).
pub fn encode_forwarded_read_request(req: &ForwardedReadRequest) -> Result<Vec<u8>, CallWireError> {
    if req.call_id.caller_node == 0 || req.call_id.incarnation == 0 || req.call_id.sequence == 0 {
        return Err(CallWireError::InvalidCallId);
    }
    if !valid_inst(&req.scope.installation) {
        return Err(CallWireError::InvalidInstallation);
    }
    if req.projects.is_empty() || req.start_ns > req.end_ns || req.scope.fingerprint == [0u8; 32] {
        return Err(CallWireError::ZeroId);
    }
    if req.projects.len() > MAX_FORWARDED_PROJECTS
        || req.scope.project_grants.len() > MAX_FORWARDED_GRANTS
        || req.scope.restricted_sources.len() > MAX_FORWARDED_SOURCES
    {
        return Err(CallWireError::PayloadTooLarge {
            length: req.projects.len()
                + req.scope.project_grants.len()
                + req.scope.restricted_sources.len(),
            limit: MAX_FORWARDED_PROJECTS + MAX_FORWARDED_GRANTS + MAX_FORWARDED_SOURCES,
        });
    }
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&FORWARDED_READ_MAGIC);
    out.extend_from_slice(&FORWARDED_READ_WIRE_VERSION.to_le_bytes());
    out.push(req.signal.code());
    out.push(req.scope.caller_role.code());
    out.extend_from_slice(&req.call_id.caller_node.to_le_bytes());
    out.extend_from_slice(&req.call_id.incarnation.to_le_bytes());
    out.extend_from_slice(&req.call_id.sequence.to_le_bytes());
    out.extend_from_slice(&req.slot.get().to_le_bytes());
    out.extend_from_slice(&req.fenced_index.to_le_bytes());
    out.extend_from_slice(&req.start_ns.to_le_bytes());
    out.extend_from_slice(&req.end_ns.to_le_bytes());
    out.extend_from_slice(&req.now_wall_ns.to_le_bytes());
    out.extend_from_slice(req.scope.org.as_bytes());
    out.extend_from_slice(req.scope.principal.as_bytes());
    out.extend_from_slice(&req.scope.policy_epoch.to_le_bytes());
    out.extend_from_slice(&req.scope.fingerprint);
    let inst = req.scope.installation.as_bytes();
    out.extend_from_slice(&(inst.len() as u16).to_le_bytes());
    out.extend_from_slice(inst);
    out.extend_from_slice(&(req.projects.len() as u16).to_le_bytes());
    for p in &req.projects {
        out.extend_from_slice(p.as_bytes());
    }
    out.extend_from_slice(&(req.scope.project_grants.len() as u16).to_le_bytes());
    for (p, perm) in &req.scope.project_grants {
        out.extend_from_slice(p.as_bytes());
        out.push(encode_forwarded_read_permission(*perm)?);
    }
    out.extend_from_slice(&(req.scope.restricted_sources.len() as u16).to_le_bytes());
    for (p, s) in &req.scope.restricted_sources {
        out.extend_from_slice(p.as_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    check_peer_message_bound(out.len())?;
    Ok(out)
}

/// Strictly decodes and verifies a `"SPFR"` v1 [`ForwardedReadRequest`] (`D7.2-7`).
pub fn decode_forwarded_read_request(bytes: &[u8]) -> Result<ForwardedReadRequest, CallWireError> {
    check_peer_message_bound(bytes.len())?;
    if bytes.len() < 12 {
        return Err(CallWireError::Truncated);
    }
    let (body, tail) = bytes.split_at(bytes.len() - 4);
    let want_crc = u32::from_le_bytes(tail.try_into().expect("4 bytes"));
    if crc32c(body) != want_crc {
        return Err(CallWireError::ChecksumMismatch);
    }
    let mut r = Reader::new(body);
    if r.take(4)? != FORWARDED_READ_MAGIC {
        return Err(CallWireError::BadMagic);
    }
    let version = r.u16()?;
    if version != FORWARDED_READ_WIRE_VERSION {
        return Err(CallWireError::UnsupportedVersion(version));
    }
    let sig_code = r.u8()?;
    let signal = Signal::from_code(sig_code).ok_or(CallWireError::UnknownKind(sig_code))?;
    let role_code = r.u8()?;
    let caller_role =
        PeerRole::from_code(role_code).ok_or(CallWireError::UnknownRole(role_code))?;
    let caller_node = r.u64()?;
    let incarnation = r.u64()?;
    let sequence = r.u64()?;
    if caller_node == 0 || incarnation == 0 || sequence == 0 {
        return Err(CallWireError::InvalidCallId);
    }
    let slot_raw = r.u16()?;
    let slot = RouteSlot::new(slot_raw).map_err(|_| CallWireError::InvalidSlot(slot_raw))?;
    let fenced_index = r.u64()?;
    let start_ns = i64::from_le_bytes(r.u64()?.to_le_bytes());
    let end_ns = i64::from_le_bytes(r.u64()?.to_le_bytes());
    if start_ns > end_ns {
        return Err(CallWireError::ZeroId);
    }
    let now_wall_ns = r.u64()?;
    let org = r.id()?;
    let principal = r.id()?;
    let policy_epoch = r.u64()?;
    let mut fingerprint = [0u8; 32];
    fingerprint.copy_from_slice(r.take(32)?);
    if fingerprint == [0u8; 32] {
        return Err(CallWireError::ZeroId);
    }
    let inst_len = r.u16()? as usize;
    if inst_len == 0 || inst_len > MAX_INSTALLATION_LEN {
        return Err(CallWireError::InvalidInstallation);
    }
    let inst_raw = r.take(inst_len)?;
    let installation =
        core::str::from_utf8(inst_raw).map_err(|_| CallWireError::InvalidInstallation)?;
    if !valid_inst(installation) {
        return Err(CallWireError::InvalidInstallation);
    }
    let proj_count = r.u16()? as usize;
    if proj_count == 0 {
        return Err(CallWireError::ZeroId);
    }
    if proj_count > MAX_FORWARDED_PROJECTS {
        return Err(CallWireError::PayloadTooLarge {
            length: proj_count,
            limit: MAX_FORWARDED_PROJECTS,
        });
    }
    let mut projects = Vec::with_capacity(proj_count);
    for _ in 0..proj_count {
        projects.push(r.id()?);
    }
    let grant_count = r.u16()? as usize;
    if grant_count > MAX_FORWARDED_GRANTS {
        return Err(CallWireError::PayloadTooLarge {
            length: grant_count,
            limit: MAX_FORWARDED_GRANTS,
        });
    }
    let mut project_grants = Vec::with_capacity(grant_count);
    for _ in 0..grant_count {
        let p = r.id()?;
        let perm = decode_forwarded_read_permission(r.u8()?)?;
        project_grants.push((p, perm));
    }
    let src_count = r.u16()? as usize;
    if src_count > MAX_FORWARDED_SOURCES {
        return Err(CallWireError::PayloadTooLarge {
            length: src_count,
            limit: MAX_FORWARDED_SOURCES,
        });
    }
    let mut restricted_sources = Vec::with_capacity(src_count);
    for _ in 0..src_count {
        let p = r.id()?;
        let s = r.id()?;
        restricted_sources.push((p, s));
    }
    r.finish()?;
    Ok(ForwardedReadRequest {
        call_id: CallId {
            caller_node,
            incarnation,
            sequence,
        },
        slot,
        fenced_index,
        scope: ForwardedReadScope {
            org,
            principal,
            policy_epoch,
            fingerprint,
            installation: installation.to_owned(),
            caller_role,
            project_grants,
            restricted_sources,
        },
        projects,
        signal,
        start_ns,
        end_ns,
        now_wall_ns,
    })
}
