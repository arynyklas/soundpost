//! Sans-IO snapshot transfer token, sender target authorization (`D7.1-27`), per-node concurrent
//! snapshot budget, and Version 2 `SnapshotInstall.tla` schedule replay (`I-rmodel-12`) (Task 2.13).
//!
//! This module performs zero ambient I/O (`cargo xtask lint-seams`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use raft::eraftpb::{
    ConfState, Entry, HardState, Message, MessageType, Snapshot, SnapshotMetadata,
};
use sp_model::Id;
use sp_sim::schedule::{
    EventOutcome, ReplayReport, Schedule, ScheduleEvent, ScheduleModel, SnapshotEvent, SurviveEntry,
};
use sp_sim::{Disk, DiskConfig, Seed, SimDisk, SimRng};

use crate::net::wire::{PEER_LAYOUT_VERSION_V1, PEER_WIRE_VERSION_V1, crc32c};
use crate::node::{Action, Event, ReplicaConfig, ReplicaCore};
use crate::seam::RngTimeouts;
use crate::storage::{CacheLimits, ReplicaStorage};

/// Four-byte ASCII magic starting every `peer-v1` `SnapshotTransferToken` (`"SPTK"`).
pub const SNAPSHOT_TOKEN_MAGIC: [u8; 4] = *b"SPTK";
/// Format version of `SnapshotTransferToken` (`1`).
pub const SNAPSHOT_TOKEN_VERSION: u16 = 1;
/// Exact fixed byte length of an encoded `SnapshotTransferToken` (132 bytes — compact enough to
/// ride inside `eraftpb::Snapshot.data`).
pub const SNAPSHOT_TOKEN_LEN: usize = 132;

/// Default maximum concurrent outgoing snapshot transfers per node across all groups.
pub const DEFAULT_MAX_CONCURRENT_SNAPSHOTS: usize = 2;

/// Compact transfer token carried inside `eraftpb::Snapshot.data` (`peer-v1`, Task 2.13).
/// The actual sealed segments and metadata tables stream out-of-band on `ChannelLane::Snapshot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotTransferToken {
    pub group: Id,
    pub cut: u64,
    pub cut_term: u64,
    pub term: u64,
    pub digest: [u8; 32],
    pub transfer_id: u64,
    pub total_chunks: u32,
    pub total_bytes: u64,
    pub sender_id: u64,
    pub target_id: u64,
    pub target_incarnation: u64,
    pub format_version: u16,
    pub layout_version: u16,
}

/// Errors decoding a [`SnapshotTransferToken`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenError {
    BadLength { expected: usize, got: usize },
    BadMagic,
    UnsupportedVersion(u16),
    NonZeroReserved,
    ChecksumMismatch,
    ZeroGroup,
    ZeroField(&'static str),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength { expected, got } => {
                write!(f, "snapshot token length {got} != expected {expected}")
            }
            Self::BadMagic => write!(f, "bad snapshot token magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported snapshot token version {v}"),
            Self::NonZeroReserved => write!(f, "nonzero reserved bytes in snapshot token"),
            Self::ChecksumMismatch => write!(f, "snapshot token CRC-32C mismatch"),
            Self::ZeroGroup => write!(f, "snapshot token group ID must be nonzero"),
            Self::ZeroField(name) => write!(f, "snapshot token field {name} must be nonzero"),
        }
    }
}

impl std::error::Error for TokenError {}

impl SnapshotTransferToken {
    /// Encodes this transfer token into its fixed 132-byte `SPTK` v1 representation.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SNAPSHOT_TOKEN_LEN);
        out.extend_from_slice(&SNAPSHOT_TOKEN_MAGIC);
        out.extend_from_slice(&SNAPSHOT_TOKEN_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(self.group.as_bytes());
        out.extend_from_slice(&self.cut.to_le_bytes());
        out.extend_from_slice(&self.cut_term.to_le_bytes());
        out.extend_from_slice(&self.term.to_le_bytes());
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.transfer_id.to_le_bytes());
        out.extend_from_slice(&self.total_chunks.to_le_bytes());
        out.extend_from_slice(&self.total_bytes.to_le_bytes());
        out.extend_from_slice(&self.sender_id.to_le_bytes());
        out.extend_from_slice(&self.target_id.to_le_bytes());
        out.extend_from_slice(&self.target_incarnation.to_le_bytes());
        out.extend_from_slice(&self.format_version.to_le_bytes());
        out.extend_from_slice(&self.layout_version.to_le_bytes());
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        debug_assert_eq!(out.len(), SNAPSHOT_TOKEN_LEN);
        out
    }

    /// Decodes and validates a 132-byte `SPTK` v1 transfer token without panicking.
    pub fn decode(bytes: &[u8]) -> Result<SnapshotTransferToken, TokenError> {
        if bytes.len() != SNAPSHOT_TOKEN_LEN {
            return Err(TokenError::BadLength {
                expected: SNAPSHOT_TOKEN_LEN,
                got: bytes.len(),
            });
        }
        if bytes[0..4] != SNAPSHOT_TOKEN_MAGIC {
            return Err(TokenError::BadMagic);
        }
        let want_crc = u32::from_le_bytes(bytes[128..132].try_into().expect("4 bytes"));
        if crc32c(&bytes[..128]) != want_crc {
            return Err(TokenError::ChecksumMismatch);
        }
        let ver = u16::from_le_bytes([bytes[4], bytes[5]]);
        if ver != SNAPSHOT_TOKEN_VERSION {
            return Err(TokenError::UnsupportedVersion(ver));
        }
        if bytes[6..8] != [0, 0] {
            return Err(TokenError::NonZeroReserved);
        }
        let mut gid_raw = [0u8; 16];
        gid_raw.copy_from_slice(&bytes[8..24]);
        let group = Id::from_bytes(gid_raw).map_err(|_| TokenError::ZeroGroup)?;
        let u64_at = |at: usize| -> u64 {
            u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
        };
        let cut = u64_at(24);
        let cut_term = u64_at(32);
        let term = u64_at(40);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&bytes[48..80]);
        let transfer_id = u64_at(80);
        let total_chunks = u32::from_le_bytes(bytes[88..92].try_into().expect("4 bytes"));
        let total_bytes = u64_at(92);
        let sender_id = u64_at(100);
        let target_id = u64_at(108);
        let target_incarnation = u64_at(116);
        let format_version = u16::from_le_bytes([bytes[124], bytes[125]]);
        let layout_version = u16::from_le_bytes([bytes[126], bytes[127]]);

        if transfer_id == 0 {
            return Err(TokenError::ZeroField("transfer_id"));
        }
        if total_chunks == 0 {
            return Err(TokenError::ZeroField("total_chunks"));
        }
        if sender_id == 0 {
            return Err(TokenError::ZeroField("sender_id"));
        }
        if target_id == 0 {
            return Err(TokenError::ZeroField("target_id"));
        }
        if target_incarnation == 0 {
            return Err(TokenError::ZeroField("target_incarnation"));
        }

        Ok(SnapshotTransferToken {
            group,
            cut,
            cut_term,
            term,
            digest,
            transfer_id,
            total_chunks,
            total_bytes,
            sender_id,
            target_id,
            target_incarnation,
            format_version,
            layout_version,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// Target Authorization (`D7.1-27`)
// ------------------------------------------------------------------------------------------------

/// Authorized role of a member in the control membership record (`D7.1-27`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberRole {
    Voter,
    /// A newly added or replacement learner authorized by control membership before appearing
    /// in the snapshot's `ConfState`.
    BootstrappingLearner,
}

/// One member entry in the control membership record for a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberRecord {
    pub raft_id: u64,
    pub node_id: u64,
    pub incarnation: u64,
    pub role: MemberRole,
    pub format_version: u16,
    pub layout_version: u16,
}

/// Authoritative control membership record for one Raft group (`D7.1-27`).
/// Snapshot target authorization ALWAYS consults this record — never solely the snapshot's
/// `ConfState` — so bootstrapping learners are admitted and unauthorized peers are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlMembership {
    pub group: Id,
    pub members: BTreeMap<u64, MemberRecord>,
}

impl ControlMembership {
    pub fn new(group: Id) -> ControlMembership {
        ControlMembership {
            group,
            members: BTreeMap::new(),
        }
    }

    pub fn upsert(&mut self, record: MemberRecord) {
        self.members.insert(record.raft_id, record);
    }

    pub fn remove(&mut self, raft_id: u64) -> Option<MemberRecord> {
        self.members.remove(&raft_id)
    }

    pub fn get(&self, raft_id: u64) -> Option<&MemberRecord> {
        self.members.get(&raft_id)
    }
}

/// Why a snapshot sender refused a target member (`D7.1-27`); every variant explicitly names
/// `target_raft_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotAuthError {
    UnauthorizedMember {
        group: Id,
        target_raft_id: u64,
    },
    IncarnationMismatch {
        group: Id,
        target_raft_id: u64,
        expected: u64,
        got: u64,
    },
    IncompatibleFormat {
        group: Id,
        target_raft_id: u64,
        supported: u16,
        peer: u16,
    },
    IncompatibleLayout {
        group: Id,
        target_raft_id: u64,
        supported: u16,
        peer: u16,
    },
}

impl fmt::Display for SnapshotAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnauthorizedMember {
                group,
                target_raft_id,
            } => write!(
                f,
                "snapshot target member {target_raft_id} is not in authorized control membership for group {group}"
            ),
            Self::IncarnationMismatch {
                group,
                target_raft_id,
                expected,
                got,
            } => write!(
                f,
                "snapshot target member {target_raft_id} incarnation mismatch for group {group}: expected {expected}, got {got}"
            ),
            Self::IncompatibleFormat {
                group,
                target_raft_id,
                supported,
                peer,
            } => write!(
                f,
                "snapshot target member {target_raft_id} has incompatible format version {peer} (supported {supported}) for group {group}"
            ),
            Self::IncompatibleLayout {
                group,
                target_raft_id,
                supported,
                peer,
            } => write!(
                f,
                "snapshot target member {target_raft_id} has incompatible layout version {peer} (supported {supported}) for group {group}"
            ),
        }
    }
}

impl std::error::Error for SnapshotAuthError {}

/// Authorizes `target_raft_id` against the group's control membership record (`D7.1-27`).
/// Refuses any member absent from `membership`, with a mismatched incarnation, or with an
/// incompatible format/layout version, naming the refused member in the error.
pub fn authorize_snapshot_target(
    membership: &ControlMembership,
    target_raft_id: u64,
    target_incarnation: Option<u64>,
    supported_format: u16,
    supported_layout: u16,
) -> Result<&MemberRecord, SnapshotAuthError> {
    let Some(record) = membership.get(target_raft_id) else {
        return Err(SnapshotAuthError::UnauthorizedMember {
            group: membership.group,
            target_raft_id,
        });
    };
    if let Some(inc) = target_incarnation
        && inc != record.incarnation
    {
        return Err(SnapshotAuthError::IncarnationMismatch {
            group: membership.group,
            target_raft_id,
            expected: record.incarnation,
            got: inc,
        });
    }
    if record.format_version != supported_format {
        return Err(SnapshotAuthError::IncompatibleFormat {
            group: membership.group,
            target_raft_id,
            supported: supported_format,
            peer: record.format_version,
        });
    }
    if record.layout_version != supported_layout {
        return Err(SnapshotAuthError::IncompatibleLayout {
            group: membership.group,
            target_raft_id,
            supported: supported_layout,
            peer: record.layout_version,
        });
    }
    Ok(record)
}

// ------------------------------------------------------------------------------------------------
// Per-Node Bounded Concurrent Snapshot Transfer Manager
// ------------------------------------------------------------------------------------------------

/// Why [`SnapshotTransferManager::try_begin_send`] refused starting a transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferLimitError {
    Unauthorized(SnapshotAuthError),
    ConcurrencyLimitReached { in_flight: usize, max: usize },
    AlreadyInFlight { group: u64, peer: u64 },
}

impl fmt::Display for TransferLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(err) => write!(f, "{err}"),
            Self::ConcurrencyLimitReached { in_flight, max } => write!(
                f,
                "node concurrent snapshot limit reached ({in_flight}/{max} in flight)"
            ),
            Self::AlreadyInFlight { group, peer } => {
                write!(
                    f,
                    "snapshot transfer already in flight for group {group} peer {peer}"
                )
            }
        }
    }
}

impl std::error::Error for TransferLimitError {}

/// Metadata tracked for one active outgoing snapshot transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveTransfer {
    pub group: u64,
    pub peer: u64,
    pub token: SnapshotTransferToken,
    pub chunks_sent: u32,
}

/// Completed or aborted outgoing snapshot transfer returned by [`SnapshotTransferManager::on_report_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinishedTransfer {
    pub transfer: ActiveTransfer,
    pub ok: bool,
}

/// Node-wide controller bounding concurrent outgoing snapshots across all groups on a node.
#[derive(Clone, Debug)]
pub struct SnapshotTransferManager {
    max_concurrent: usize,
    active: BTreeMap<(u64, u64), ActiveTransfer>,
    peak_concurrent: usize,
    supported_format: u16,
    supported_layout: u16,
}

impl SnapshotTransferManager {
    pub fn new(max_concurrent: usize) -> SnapshotTransferManager {
        SnapshotTransferManager {
            max_concurrent: max_concurrent.max(1),
            active: BTreeMap::new(),
            peak_concurrent: 0,
            supported_format: PEER_WIRE_VERSION_V1,
            supported_layout: PEER_LAYOUT_VERSION_V1,
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    pub fn peak_concurrent(&self) -> usize {
        self.peak_concurrent
    }

    /// Authorizes `peer` against `membership` (`D7.1-27`) and admits a new outgoing snapshot
    /// transfer iff fewer than `max_concurrent` snapshots are in flight on this node.
    pub fn try_begin_send(
        &mut self,
        group: u64,
        peer: u64,
        membership: &ControlMembership,
        token: SnapshotTransferToken,
    ) -> Result<u64, TransferLimitError> {
        authorize_snapshot_target(
            membership,
            peer,
            Some(token.target_incarnation),
            self.supported_format,
            self.supported_layout,
        )
        .map_err(TransferLimitError::Unauthorized)?;
        if token.group != membership.group || token.target_id != peer {
            return Err(TransferLimitError::Unauthorized(
                SnapshotAuthError::UnauthorizedMember {
                    group: membership.group,
                    target_raft_id: peer,
                },
            ));
        }
        if token.format_version != self.supported_format {
            return Err(TransferLimitError::Unauthorized(
                SnapshotAuthError::IncompatibleFormat {
                    group: membership.group,
                    target_raft_id: peer,
                    supported: self.supported_format,
                    peer: token.format_version,
                },
            ));
        }
        if token.layout_version != self.supported_layout {
            return Err(TransferLimitError::Unauthorized(
                SnapshotAuthError::IncompatibleLayout {
                    group: membership.group,
                    target_raft_id: peer,
                    supported: self.supported_layout,
                    peer: token.layout_version,
                },
            ));
        }

        if self.active.contains_key(&(group, peer)) {
            return Err(TransferLimitError::AlreadyInFlight { group, peer });
        }
        if self.active.len() >= self.max_concurrent {
            return Err(TransferLimitError::ConcurrencyLimitReached {
                in_flight: self.active.len(),
                max: self.max_concurrent,
            });
        }
        let tid = token.transfer_id;
        self.active.insert(
            (group, peer),
            ActiveTransfer {
                group,
                peer,
                token,
                chunks_sent: 0,
            },
        );
        self.peak_concurrent = self.peak_concurrent.max(self.active.len());
        Ok(tid)
    }

    /// Records progress of one transmitted chunk for `(group, peer)`.
    pub fn note_chunk_sent(&mut self, group: u64, peer: u64) -> Option<u32> {
        let tr = self.active.get_mut(&(group, peer))?;
        tr.chunks_sent = tr.chunks_sent.saturating_add(1);
        Some(tr.chunks_sent)
    }

    /// Closes an active transfer when `report_snapshot` (or peer unreachable / cancellation) fires,
    /// freeing the node concurrency slot so queued snapshots may proceed.
    pub fn on_report_snapshot(
        &mut self,
        group: u64,
        peer: u64,
        ok: bool,
    ) -> Option<FinishedTransfer> {
        self.active
            .remove(&(group, peer))
            .map(|transfer| FinishedTransfer { transfer, ok })
    }
}

/// Returns true iff `raft_id` appears in `cs.voters`, `cs.learners`, or `cs.voters_outgoing`.
pub fn conf_state_contains(cs: &ConfState, raft_id: u64) -> bool {
    cs.voters.contains(&raft_id)
        || cs.learners.contains(&raft_id)
        || cs.voters_outgoing.contains(&raft_id)
}

/// Validates that `cs` is a well-formed non-empty Raft `ConfState` containing `raft_id` with
/// nonzero, unique IDs and disjoint incoming voters/learners (preventing `raft-rs`
/// `confchange::restore` from panicking on malformed peer metadata).
pub fn conf_state_is_valid_for_local(cs: &ConfState, raft_id: u64) -> bool {
    if (cs.voters.is_empty() && cs.voters_outgoing.is_empty()) || !conf_state_contains(cs, raft_id)
    {
        return false;
    }
    let check_unique_nonzero = |ids: &[u64]| -> Option<BTreeSet<u64>> {
        let mut set = BTreeSet::new();
        for &id in ids {
            if id == 0 || !set.insert(id) {
                return None;
            }
        }
        Some(set)
    };
    let Some(voters) = check_unique_nonzero(&cs.voters) else {
        return false;
    };
    let Some(learners) = check_unique_nonzero(&cs.learners) else {
        return false;
    };
    let Some(voters_outgoing) = check_unique_nonzero(&cs.voters_outgoing) else {
        return false;
    };
    let Some(learners_next) = check_unique_nonzero(&cs.learners_next) else {
        return false;
    };
    if !voters.is_disjoint(&learners) {
        return false;
    }
    if !learners_next.is_subset(&voters_outgoing) {
        return false;
    }
    if !learners_next.is_disjoint(&voters) || !learners_next.is_disjoint(&learners) {
        return false;
    }
    true
}

// ------------------------------------------------------------------------------------------------
// Version 2 `SnapshotInstall.tla` Schedule Replay (`I-rmodel-12`)
// ------------------------------------------------------------------------------------------------

/// Outcome of replaying a Version 2 `models/schedules/snapshot/*.json` fixture against real
/// `ReplicaCore` + `SimDisk` atomic-select staging.
#[derive(Clone, Debug)]
pub struct SnapshotScheduleReport {
    pub report: ReplayReport,
    pub torn_install: bool,
    pub acked_before_durable: bool,
    pub current_gen: u64,
    pub acks_sent: usize,
}

fn read_sim_opt(disk: &mut SimDisk, path: &str) -> Result<Option<Vec<u8>>, String> {
    match disk.open(Path::new(path)) {
        Ok(f) => {
            let len = disk.len(f).map_err(|e| format!("len {path}: {e}"))? as usize;
            let mut buf = vec![0u8; len];
            if len > 0 {
                disk.read_exact_at(f, 0, &mut buf)
                    .map_err(|e| format!("read {path}: {e}"))?;
            }
            Ok(Some(buf))
        }
        Err(sp_sim::DiskError::NotFound) => Ok(None),
        Err(e) => Err(format!("open {path}: {e}")),
    }
}

fn write_atomic_gen(disk: &mut SimDisk, gen_no: u64, cut: u64) -> Result<(), String> {
    let gen_file = format!("gen-{gen_no}/tuple");
    let data = [gen_no.to_le_bytes(), cut.to_le_bytes()].concat();
    let f = disk
        .create(Path::new(&gen_file))
        .map_err(|e| format!("create {gen_file}: {e}"))?;
    disk.write_all_at(f, 0, &data)
        .map_err(|e| format!("write {gen_file}: {e}"))?;
    disk.sync_data(f)
        .map_err(|e| format!("sync {gen_file}: {e}"))?;
    disk.sync_dir(Path::new(&format!("gen-{gen_no}")))
        .map_err(|e| format!("sync_dir gen-{gen_no}: {e}"))?;

    let tmp = Path::new("CURRENT.tmp");
    let cur = Path::new("CURRENT");
    let _ = disk.remove(tmp);
    let cf = disk.create(tmp).map_err(|e| format!("create tmp: {e}"))?;
    disk.write_all_at(cf, 0, &gen_no.to_le_bytes())
        .map_err(|e| format!("write tmp: {e}"))?;
    disk.sync_data(cf).map_err(|e| format!("sync tmp: {e}"))?;
    disk.rename(tmp, cur).map_err(|e| format!("rename: {e}"))?;
    disk.sync_dir(Path::new("."))
        .map_err(|e| format!("sync root: {e}"))?;
    Ok(())
}

/// Replays a Version 2 `SnapshotInstall.tla` schedule (`InstallInPlace.json`,
/// `AckBeforeInstall.json`) against a real follower [`ReplicaCore`] and [`SimDisk`], counting
/// applied and skipped events and verifying that:
/// 1. Chunks NEVER overwrite the live generation in place (`InstallIsAllOrNothing`);
/// 2. `SnapAck` (`MsgAppendResponse`) is NEVER emitted before complete chunks + durable root CAS
///    (`ReceiverAcksOnlyAfterDurableInstall`).
pub fn replay_snapshot_schedule(
    seed: Seed,
    schedule: &Schedule,
) -> Result<SnapshotScheduleReport, String> {
    if schedule.model != ScheduleModel::Snapshot {
        return Err(format!(
            "expected Snapshot schedule model, got {:?}",
            schedule.model
        ));
    }
    let num_chunks = schedule
        .constants
        .get("NumChunks")
        .and_then(|v| match v {
            sp_sim::schedule::JsonValue::Int(n) if *n > 0 => Some(*n as u64),
            _ => None,
        })
        .unwrap_or(2);
    let expected_group = schedule
        .constants
        .get("GroupId")
        .and_then(|v| match v {
            sp_sim::schedule::JsonValue::String(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "g1".to_owned());

    let mut disk = SimDisk::standalone(DiskConfig::default(), seed);
    // Seed initial live generation 0 durably.
    write_atomic_gen(&mut disk, 0, 0)?;

    let voters = [1u64, 2u64];
    let (mut follower, _) = ReplicaCore::open(
        ReplicaConfig::new(2, 1),
        ReplicaStorage::new(&voters),
        Box::new(RngTimeouts::new(SimRng::new(seed.fork("snap-sched-f")))),
    )
    .map_err(|e| format!("open follower: {e}"))?;

    let mut leader_entries: Vec<(u64, u64)> = Vec::new();
    let mut leader_cut: u64 = 0;
    let mut current_gen: u64 = 0;
    let mut next_gen: u64 = 1;
    let mut staged_chunks: BTreeSet<u64> = BTreeSet::new();
    let mut active_tid: Option<(u64, u64, u64)> = None;
    let mut acks_sent = 0usize;
    let mut torn_install = false;
    let mut acked_before_durable = false;

    let mut applied = 0usize;
    let mut skipped_indices = Vec::new();

    for (idx, ev) in schedule.events.iter().enumerate() {
        let ScheduleEvent::Snapshot(se) = ev else {
            skipped_indices.push(idx);
            continue;
        };
        let outcome = match se {
            SnapshotEvent::CommitEntry { idx: ei, term } => {
                leader_entries.push((*ei, *term));
                EventOutcome::Applied
            }
            SnapshotEvent::LeaderCut { cut, .. } => {
                leader_cut = leader_cut.max(*cut);
                EventOutcome::Applied
            }
            SnapshotEvent::LeaderTerm { .. } => EventOutcome::Applied,
            SnapshotEvent::DeliverChunk {
                chunk,
                cut,
                group,
                id,
                term,
            } => {
                if *group == expected_group && *cut > follower.committed_index() {
                    if active_tid != Some((*id, *cut, *term)) {
                        staged_chunks.clear();
                        active_tid = Some((*id, *cut, *term));
                    }
                    // Stage chunk into a SEPARATE staging file `stage-<next_gen>/chunk-<chunk>` —
                    // NEVER overwriting live `gen-<current_gen>/tuple` in place!
                    let stage_path = format!("stage-{next_gen}/chunk-{chunk}");
                    let f = disk
                        .create(Path::new(&stage_path))
                        .map_err(|e| format!("stage chunk: {e}"))?;
                    disk.write_all_at(f, 0, &chunk.to_le_bytes())
                        .map_err(|e| format!("write chunk: {e}"))?;
                    staged_chunks.insert(*chunk);

                    // Only when ALL `num_chunks` chunks have arrived do we offer MsgSnapshot to
                    // ReplicaCore and atomically commit `CURRENT`.
                    if staged_chunks.len() as u64 >= num_chunks {
                        let mut msg = Message {
                            msg_type: MessageType::MsgSnapshot as i32,
                            from: 1,
                            to: 2,
                            term: *term,
                            ..Message::default()
                        };
                        msg.snapshot = Some(Snapshot {
                            data: vec![],
                            metadata: Some(SnapshotMetadata {
                                index: *cut,
                                term: *term,
                                conf_state: Some(ConfState {
                                    voters: voters.to_vec(),
                                    ..ConfState::default()
                                }),
                            }),
                        });
                        let actions = follower.on_event(Event::Message(msg));
                        for a in &actions {
                            if matches!(a, Action::Send { .. }) {
                                acked_before_durable = true;
                            }
                        }
                        if let Some(num) = actions.iter().find_map(|a| match a {
                            Action::Persist {
                                number,
                                snapshot: Some(_),
                                ..
                            } => Some(*number),
                            _ => None,
                        }) {
                            write_atomic_gen(&mut disk, next_gen, *cut)?;
                            current_gen = next_gen;
                            next_gen += 1;
                            let post = follower.on_event(Event::Persisted {
                                generation: follower.owner_generation(),
                                number: num,
                                result: Ok(()),
                            });
                            for a in post {
                                if matches!(a, Action::Send { .. }) {
                                    acks_sent += 1;
                                }
                            }
                            if follower.term() < *term {
                                return Err(format!(
                                    "snapshot install did not advance follower term to {}",
                                    *term
                                ));
                            }
                            if follower.conf_state().voters != voters {
                                return Err(
                                    "snapshot install did not adopt conf_state voters".to_owned()
                                );
                            }
                        }
                        staged_chunks.clear();
                        active_tid = None;
                    }
                }
                EventOutcome::Applied
            }
            SnapshotEvent::Crash { survive, .. } => {
                // Volatile staging is discarded on crash; disk crashes under policy from `survive`.
                staged_chunks.clear();
                active_tid = None;
                let policy = SurviveEntry::crash_policy(survive);
                disk.crash(policy);
                EventOutcome::Applied
            }
            SnapshotEvent::Restart { .. } => {
                // Verify CURRENT and its named generation tuple read back intact (never torn!).
                let cur_bytes = read_sim_opt(&mut disk, "CURRENT")?;
                let Some(cb) = cur_bytes else {
                    torn_install = true;
                    applied += 1;
                    continue;
                };
                if cb.len() != 8 {
                    torn_install = true;
                } else {
                    let g = u64::from_le_bytes(cb.try_into().expect("8 bytes"));
                    let tup_path = format!("gen-{g}/tuple");
                    match read_sim_opt(&mut disk, &tup_path)? {
                        Some(tb) if tb.len() == 16 => {
                            let stored_g =
                                u64::from_le_bytes(tb[0..8].try_into().expect("8 bytes"));
                            let stored_cut =
                                u64::from_le_bytes(tb[8..16].try_into().expect("8 bytes"));
                            if stored_g != g {
                                torn_install = true;
                            } else {
                                current_gen = g;
                                let cs = ConfState {
                                    voters: voters.to_vec(),
                                    ..ConfState::default()
                                };
                                let meta = SnapshotMetadata {
                                    index: stored_cut,
                                    term: if stored_cut == 0 { 0 } else { 1 },
                                    conf_state: Some(cs.clone()),
                                };
                                let hs = HardState {
                                    term: if stored_cut == 0 { 0 } else { 1 },
                                    vote: 0,
                                    commit: stored_cut,
                                };
                                let storage = ReplicaStorage::from_recovered(
                                    meta,
                                    hs,
                                    cs,
                                    Vec::<Entry>::new(),
                                    stored_cut,
                                    CacheLimits::default(),
                                )
                                .map_err(|e| format!("recover storage: {e}"))?;
                                let (reopened, _) = ReplicaCore::open(
                                    ReplicaConfig::new(2, 1)
                                        .with_owner_generation(follower.owner_generation() + 1)
                                        .with_applied(stored_cut),
                                    storage,
                                    Box::new(RngTimeouts::new(SimRng::new(
                                        seed.fork("snap-sched-reopen"),
                                    ))),
                                )
                                .map_err(|e| format!("reopen follower: {e}"))?;
                                if reopened.conf_state().voters != voters
                                    || reopened.storage().conf_state_now().voters != voters
                                {
                                    return Err(
                                        "reopened follower lost snapshot conf_state voters"
                                            .to_owned(),
                                    );
                                }
                                follower = reopened;
                            }
                        }
                        _ => torn_install = true,
                    }
                }
                EventOutcome::Applied
            }
            SnapshotEvent::DropChunk { .. }
            | SnapshotEvent::DuplicateChunk { .. }
            | SnapshotEvent::InjectStale { .. }
            | SnapshotEvent::DeliverAppend { .. }
            | SnapshotEvent::DeliverAck { .. }
            | SnapshotEvent::StageFilesSync { .. }
            | SnapshotEvent::StageDirsSync { .. }
            | SnapshotEvent::RootDirSync { .. }
            | SnapshotEvent::WipeDisk { .. }
            | SnapshotEvent::Rejoin { .. } => EventOutcome::Skipped,
        };
        match outcome {
            EventOutcome::Applied => applied += 1,
            EventOutcome::Skipped => skipped_indices.push(idx),
        }
    }

    // Verify no SnapAck leaked while partial chunks were staged.
    if !staged_chunks.is_empty() && acks_sent > 0 {
        acked_before_durable = true;
    }
    let _ = leader_cut;

    Ok(SnapshotScheduleReport {
        report: ReplayReport {
            total: schedule.events.len(),
            applied,
            skipped: skipped_indices.len(),
            skipped_indices,
        },
        torn_install,
        acked_before_durable,
        current_gen,
        acks_sent,
    })
}
