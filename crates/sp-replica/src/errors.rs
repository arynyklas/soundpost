//! Typed errors, entry size bounds, and proposal-drop classification for `sp-replica` (Task 2.11).
//!
//! All size bounds match `sp-storage::entry` (`docs/replication/peer-v1.md`, design §6):
//! `MAX_ENTRY` is derived from `sp_model::{MAX_BATCH_BYTES, MAX_RECORDS}` plus fixed header and
//! per-record framing overhead, aligned to 4 KiB (`4_214_784` bytes).

use core::fmt;

use raft::StateRole;
use sp_model::{Cause, Fault, MAX_BATCH_BYTES, MAX_RECORDS, Stage};

use crate::seam::SeamError;

const BATCH_HEADER_LEN: usize = 232;
const RECORD_FRAME_OVERHEAD: usize = 34;
const MAX_BATCH_ENTRY_LEN: usize =
    BATCH_HEADER_LEN + MAX_BATCH_BYTES + MAX_RECORDS * RECORD_FRAME_OVERHEAD;
const ENTRY_ALIGN: usize = 4096;

/// Proven upper bound on any replicated entry payload (`4_214_784` bytes = `4 MiB + 20 KiB`).
/// Proposals above this bound are refused before reaching `raft-rs` with non-retryable
/// [`Cause::TooLarge`].
pub const MAX_ENTRY: usize = MAX_BATCH_ENTRY_LEN.div_ceil(ENTRY_ALIGN) * ENTRY_ALIGN;

/// Derived Raft `Config::max_size_per_msg`: equals [`MAX_ENTRY`] so a maximal entry travels in one
/// `MsgAppend` while smaller entries pack up to `MAX_ENTRY` bytes.
pub const RAFT_MAX_SIZE_PER_MSG: u64 = MAX_ENTRY as u64;

/// Derived Raft `Config::max_uncommitted_size`: four maximal entries (`>= MAX_ENTRY`).
pub const RAFT_MAX_UNCOMMITTED_SIZE: u64 = 4 * (MAX_ENTRY as u64);

/// Derived Raft `Config::max_committed_size_per_ready`: four maximal entries (`>= MAX_ENTRY`).
pub const RAFT_MAX_COMMITTED_SIZE_PER_READY: u64 = 4 * (MAX_ENTRY as u64);

/// Maximum peer message payload length (`MAX_ENTRY + (MAX_ENTRY / 2) + 4096 = 6_326_272` bytes).
pub const MAX_PEER_MESSAGE_LEN: usize = MAX_ENTRY + (MAX_ENTRY / 2) + 4096;

const _: () = {
    assert!(MAX_ENTRY == 4_214_784);
    assert!(MAX_PEER_MESSAGE_LEN == 6_326_272);
    assert!(RAFT_MAX_UNCOMMITTED_SIZE >= MAX_ENTRY as u64);
    assert!(RAFT_MAX_COMMITTED_SIZE_PER_READY >= MAX_ENTRY as u64);
};

/// Refuses an entry payload longer than [`MAX_ENTRY`] with non-retryable [`Cause::TooLarge`] at
/// [`Stage::NotCommitted`].
pub fn check_entry_bound(len: usize) -> Result<(), Fault> {
    if len > MAX_ENTRY {
        return Err(Fault::at(Stage::NotCommitted, Cause::TooLarge));
    }
    Ok(())
}

/// The committed and applied Raft log position returned on successful proposal completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommittedPosition {
    pub term: u64,
    pub index: u64,
}

/// Why a `Ready` persistence request failed. Any error is an unknown persistence outcome and
/// latches the core (Global Constraint 1, PR-2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PersistError {
    Io(String),
    Latched,
    Corrupt(String),
}

impl fmt::Display for PersistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PersistError::Io(msg) => write!(f, "persist I/O error: {msg}"),
            PersistError::Latched => write!(f, "WAL domain latched"),
            PersistError::Corrupt(msg) => write!(f, "persist corruption: {msg}"),
        }
    }
}

impl std::error::Error for PersistError {}

/// Why a durable apply cohort failed. Any error latches the core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyError {
    Io(String),
    Latched,
    Corrupt(String),
}

impl fmt::Display for ApplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplyError::Io(msg) => write!(f, "apply I/O error: {msg}"),
            ApplyError::Latched => write!(f, "apply domain latched"),
            ApplyError::Corrupt(msg) => write!(f, "apply corruption: {msg}"),
        }
    }
}

impl std::error::Error for ApplyError {}

/// Why a [`crate::node::ReplicaCore`] could not be opened.
#[derive(Debug)]
pub enum ReplicaError {
    Seam(SeamError),
    Corrupt(String),
}

impl fmt::Display for ReplicaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplicaError::Seam(e) => write!(f, "raft seam error: {e}"),
            ReplicaError::Corrupt(msg) => write!(f, "corrupt replica recovery state: {msg}"),
        }
    }
}

impl std::error::Error for ReplicaError {}

impl From<SeamError> for ReplicaError {
    fn from(e: SeamError) -> ReplicaError {
        ReplicaError::Seam(e)
    }
}

/// Classifies `raft::Error::ProposalDropped` from node state at the moment of the drop
/// (`docs/support/raft-audit.md`, finding F7; `O104-3`).
///
/// Delegates to [`crate::faultmap::classify_proposal_drop_reason`] so unclassified drops map to
/// non-retryable [`Cause::Untyped`] rather than retryable [`Cause::NoLeader`].
pub fn classify_proposal_drop(
    role: StateRole,
    lead_transferee: Option<u64>,
    uncommitted_size: u64,
    max_uncommitted_size: u64,
) -> Cause {
    let reason = crate::faultmap::classify_proposal_drop_reason(
        role,
        lead_transferee,
        uncommitted_size,
        max_uncommitted_size,
        false,
    );
    crate::faultmap::map_fault(
        crate::faultmap::CallStage::BeforeSend,
        crate::faultmap::FaultTrigger::ProposalDropped(reason),
    )
    .cause
}
