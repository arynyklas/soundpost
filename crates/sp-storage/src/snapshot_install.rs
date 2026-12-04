//! Receiver-side snapshot wire codec, verification, staging, and atomic single-tuple install
//! (Task 2.13; obligations `D7.1-19`, `D7.1-26`, `C05-5`).
//!
//! # Single recoverable tuple (`SnapshotInstall.tla`, `D7.1-19`)
//!
//! An install commits `{generation, WAL base index/term, raft frontier + hard state, complete
//! ConfState including local Raft ID, applied cut, receipts, denies, tombstones, org_epochs,
//! sealed segments}` by one atomic `GenerationRoot::commit` (`CURRENT` compare-and-swap):
//!
//! 1. Chunks are validated for group, target incarnation, term, monotonic transfer ID, commit
//!    frontier, and per-chunk CRC-32C (`chunk_received`).
//! 2. Once all chunks arrive, the manifest is decoded and every required metadata table
//!    (`AppliedCut`, `Receipts`, `Tombstones`, `Denies`, `OrgEpochs`, `ConfState`) MUST be present
//!    (`D7.1-26`), `ConfState` must list the local Raft ID, every sealed segment's length, SHA-256
//!    digest (R-2), and `last_index <= cut` (`D7.1-28`) are verified, and the receiver builds its
//!    **own** fresh `gen-<local_gen>/` files, `snapshot.spsn`, and `conf_state.spcs` (`staged`) —
//!    never adopting the sender's root, manifest, or layout (`C05-5`).
//! 3. Staged files, the fresh empty `wal-<next>/` (seeded with `(cut, cut_term, hard_state)`), and
//!    the fresh `meta-<next>/meta.redb` are synced (`files_synced`), then directories are synced
//!    (`dirs_synced`).
//! 4. Only after Raft `restore` accepts (never on fast-forward, behind-commit, or refusal),
//!    [`MetaSide::commit_snapshot_install`] swaps `CURRENT` atomically (`selected`) and installs
//!    the new generation in memory; only then may the caller certify the Raft `Ready` and emit
//!    `SnapAck` (`acked`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use sp_durablefs::{
    CrashPoints, DomainDisk, DurableDisk, MANIFEST_FILE, MAX_MANIFEST_SEGMENTS, Member,
    Publication, read_file, sealed_path,
};
use sp_model::{Cause, Fault, Id, Payload, Signal, sha256};
use sp_sim::Disk;

use crate::apply::ApplyState;
use crate::deny::DenySet;
use crate::entry::{Reader, Writer};
use crate::meta::{
    DENY_KEY_LEN, DENY_LEN, Deny, DenyKey, MetaStore, ORG_EPOCH_KEY_LEN, ORG_EPOCH_LEN, OrgEpoch,
    RECEIPT_KEY_LEN, RECEIPT_LEN, Receipt, ReceiptKey, TOMBSTONE_KEY_LEN, TOMBSTONE_LEN, Tombstone,
    TombstoneKey,
};
use crate::reservation::{RESERVATION_SNAPSHOT_FILE, ReservationSnapshot};
use crate::segment::{Segment, SegmentSet};
use crate::snapshot::{
    CONF_STATE_FILE, GenerationSnapshot, SNAPSHOT_FILE, SnapshotConfState, SnapshotSegment,
};
use crate::store::{
    MetaSide, Retired, SharedCrash, StoreSource, clear_child, meta_child, meta_fault,
    mutable_files, read_fault, root_fault, wal_child, wal_fault, wal_group_of, write_fault,
};
use crate::wal::frame::crc32c;
use crate::wal::{GroupConfig, HARD_STATE_LEN, HardState, Proven, WalIo, WalReader};

/// Named crash points of snapshot installation, in execution order (`plan2` Task 2.13).
pub const SNAPSHOT_INSTALL_POINTS: [&str; 6] = [
    "chunk_received",
    "staged",
    "files_synced",
    "dirs_synced",
    "selected",
    "acked",
];

/// Wire magic of a `peer-v1` `SnapshotChunk` payload (`"SPSC"`).
pub const SNAPSHOT_CHUNK_MAGIC: [u8; 4] = *b"SPSC";
/// Wire format version of `SnapshotChunk` (`1`).
pub const SNAPSHOT_CHUNK_VERSION: u16 = 1;
/// Wire magic of a `SnapshotManifestPayload` (`"SPSM"`).
pub const SNAPSHOT_MANIFEST_MAGIC: [u8; 4] = *b"SPSM";
/// Wire format version of `SnapshotManifestPayload` (`1`).
pub const SNAPSHOT_MANIFEST_VERSION: u16 = 1;

/// Maximum payload bytes carried in a single `SnapshotChunk` (1 MiB, well below `MAX_PEER_MESSAGE_LEN`).
pub const MAX_SNAPSHOT_CHUNK_PAYLOAD: usize = 1024 * 1024;
/// Maximum number of chunks allowed in one transfer.
pub const MAX_SNAPSHOT_CHUNKS: u32 = 65_536;
/// Maximum segment filename length in a snapshot manifest.
const MAX_SEG_NAME_LEN: usize = 512;

/// Presence bitmask flags for the six required metadata tables (`D7.1-26`).
pub const TABLE_APPLIED_CUT: u16 = 1 << 0;
pub const TABLE_RECEIPTS: u16 = 1 << 1;
pub const TABLE_TOMBSTONES: u16 = 1 << 2;
pub const TABLE_DENIES: u16 = 1 << 3;
pub const TABLE_ORG_EPOCHS: u16 = 1 << 4;
pub const TABLE_CONF_STATE: u16 = 1 << 5;
/// Optional table flag carrying consumed reservations, cancel fences, and slot barriers (`C12-10`, `C12-14`).
pub const TABLE_RESERVATIONS: u16 = 1 << 6;
/// Optional table flag carrying the snapshot's logical deny/erasure epoch (`O110-19`, `O35-1`).
pub const TABLE_DENY_EPOCH: u16 = 1 << 7;

/// Bitmask requiring every metadata table (`D7.1-26`).
pub const REQUIRED_TABLES_MASK: u16 = TABLE_APPLIED_CUT
    | TABLE_RECEIPTS
    | TABLE_TOMBSTONES
    | TABLE_DENIES
    | TABLE_ORG_EPOCHS
    | TABLE_CONF_STATE;

/// Bitmask of all recognized table flags (required + optional `TABLE_RESERVATIONS` + `TABLE_DENY_EPOCH`).
pub const ALLOWED_TABLES_MASK: u16 = REQUIRED_TABLES_MASK | TABLE_RESERVATIONS | TABLE_DENY_EPOCH;

/// Which required metadata table was absent from a snapshot (`D7.1-26`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingTable {
    AppliedCut,
    Receipts,
    Tombstones,
    Denies,
    OrgEpochs,
    ConfState,
}

/// Transfer identity pinning one snapshot stream (`peer-v1`, `SnapshotInstall.tla`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotTransferId {
    pub group: Id,
    pub cut: u64,
    pub term: u64,
    pub digest: [u8; 32],
    pub id: u64,
}

/// Metadata descriptor of one sealed segment carried in a snapshot transfer.
/// Uses a flat filename (`name`, never a sender directory path) so the receiver always builds
/// its own local directory and generation layout (`C05-5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSegmentDescriptor {
    pub name: String,
    pub len: u64,
    pub sha256: [u8; 32],
    pub rows: u64,
    pub first_index: u64,
    pub last_index: u64,
}

/// Manifest payload transferred inside `SnapshotChunkKind::Manifest` chunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotManifestPayload {
    pub group: Id,
    pub present_tables: u16,
    /// `(applied_cut_index, cut_term)` — required (`TABLE_APPLIED_CUT`).
    pub applied_cut: Option<(u64, u64)>,
    pub hard_state: HardState,
    /// Required (`TABLE_RECEIPTS`).
    pub receipts: Option<Vec<(ReceiptKey, Receipt)>>,
    /// Required (`TABLE_DENIES`).
    pub denies: Option<Vec<(DenyKey, Deny)>>,
    /// Required (`TABLE_TOMBSTONES`).
    pub tombstones: Option<Vec<(TombstoneKey, Tombstone)>>,
    /// Required (`TABLE_ORG_EPOCHS`).
    pub org_epochs: Option<Vec<(Id, OrgEpoch)>>,
    /// Required (`TABLE_CONF_STATE`).
    pub conf_state: Option<SnapshotConfState>,
    /// Optional (`TABLE_RESERVATIONS`): consumed reservations, cancel fences, and slot barriers (`C12-10`, `C12-14`).
    pub reservation_snapshot: Option<ReservationSnapshot>,
    /// Optional (`TABLE_DENY_EPOCH`): logical deny/erasure epoch active when the snapshot was built (`O110-19`).
    pub deny_epoch: u64,
    pub segments: Vec<SnapshotSegmentDescriptor>,
}

fn count_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl SnapshotManifestPayload {
    /// Verifies that every required metadata table is present (`D7.1-26`).
    pub fn validate_required_tables(&self) -> Result<(), MissingTable> {
        if self.present_tables & TABLE_APPLIED_CUT == 0 || self.applied_cut.is_none() {
            return Err(MissingTable::AppliedCut);
        }
        if self.present_tables & TABLE_RECEIPTS == 0 || self.receipts.is_none() {
            return Err(MissingTable::Receipts);
        }
        if self.present_tables & TABLE_TOMBSTONES == 0 || self.tombstones.is_none() {
            return Err(MissingTable::Tombstones);
        }
        if self.present_tables & TABLE_DENIES == 0 || self.denies.is_none() {
            return Err(MissingTable::Denies);
        }
        if self.present_tables & TABLE_ORG_EPOCHS == 0 || self.org_epochs.is_none() {
            return Err(MissingTable::OrgEpochs);
        }
        if self.present_tables & TABLE_CONF_STATE == 0
            || self
                .conf_state
                .as_ref()
                .is_none_or(SnapshotConfState::is_empty)
        {
            return Err(MissingTable::ConfState);
        }
        Ok(())
    }

    /// Encodes this manifest canonically (`"SPSM"` v1 + trailing CRC-32C).
    pub fn encode_raw(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&SNAPSHOT_MANIFEST_MAGIC);
        w.u16(SNAPSHOT_MANIFEST_VERSION);
        w.u16(self.present_tables);
        w.id(&self.group);
        w.raw(&self.hard_state.encode());

        if self.present_tables & TABLE_APPLIED_CUT != 0 {
            let (cut, cut_term) = self.applied_cut.unwrap_or((0, 0));
            w.u64(cut);
            w.u64(cut_term);
        }
        if self.present_tables & TABLE_RECEIPTS != 0 {
            let mut items: Vec<_> = self
                .receipts
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|(k, v)| (k.encode(), v.encode()))
                .collect();
            items.sort_unstable();
            w.u32(count_u32(items.len()));
            for (k, v) in &items {
                w.raw(k);
                w.raw(v);
            }
        }
        if self.present_tables & TABLE_DENIES != 0 {
            let mut items: Vec<_> = self
                .denies
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|(k, v)| (k.encode(), v.encode()))
                .collect();
            items.sort_unstable();
            w.u32(count_u32(items.len()));
            for (k, v) in &items {
                w.raw(k);
                w.raw(v);
            }
        }
        if self.present_tables & TABLE_TOMBSTONES != 0 {
            let mut items: Vec<_> = self
                .tombstones
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|(k, v)| (k.encode(), v.encode()))
                .collect();
            items.sort_unstable();
            w.u32(count_u32(items.len()));
            for (k, v) in &items {
                w.raw(k);
                w.raw(v);
            }
        }
        if self.present_tables & TABLE_ORG_EPOCHS != 0 {
            let mut items: Vec<_> = self
                .org_epochs
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|(org, v)| (*org.as_bytes(), v.encode()))
                .collect();
            items.sort_unstable();
            w.u32(count_u32(items.len()));
            for (k, v) in &items {
                w.raw(k);
                w.raw(v);
            }
        }
        if self.present_tables & TABLE_CONF_STATE != 0 {
            let cs_bytes = self
                .conf_state
                .as_ref()
                .map_or_else(Vec::new, SnapshotConfState::encode);
            w.u32(count_u32(cs_bytes.len()));
            w.raw(&cs_bytes);
        }
        if self.present_tables & TABLE_RESERVATIONS != 0 {
            let rs_bytes = self
                .reservation_snapshot
                .as_ref()
                .map_or_else(Vec::new, ReservationSnapshot::encode);
            w.u32(count_u32(rs_bytes.len()));
            w.raw(&rs_bytes);
        }
        if self.present_tables & TABLE_DENY_EPOCH != 0 {
            w.u64(self.deny_epoch);
        }

        let mut segs = self.segments.clone();
        segs.sort_by(|a, b| a.name.cmp(&b.name));
        w.u32(count_u32(segs.len()));
        for seg in &segs {
            w.u16(u16::try_from(seg.name.len()).unwrap_or(u16::MAX));
            w.raw(seg.name.as_bytes());
            w.u64(seg.len);
            w.raw(&seg.sha256);
            w.u64(seg.rows);
            w.u64(seg.first_index);
            w.u64(seg.last_index);
        }

        let crc = crc32c(&w.0);
        w.u32(crc);
        w.0
    }

    /// Decodes `"SPSM"` v1 without yet refusing missing tables so callers can report the exact
    /// [`MissingTable`] via [`Self::validate_required_tables`].
    pub fn decode_raw(bytes: &[u8]) -> Result<SnapshotManifestPayload, SnapshotInstallError> {
        // Header (4 + 2 + 2 + 16 + 24 = 48) + seg_count (4) + CRC (4) = 56 bytes minimum.
        if bytes.len() < 56 {
            return Err(SnapshotInstallError::Corrupt(
                "manifest too short".to_owned(),
            ));
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want_crc = u32::from_le_bytes(
            tail.try_into()
                .map_err(|_| SnapshotInstallError::Corrupt("manifest crc".to_owned()))?,
        );
        if crc32c(body) != want_crc {
            return Err(SnapshotInstallError::Corrupt(
                "manifest CRC-32C mismatch".to_owned(),
            ));
        }
        let mut r = Reader::new(body);
        let map_c = |_: Fault| SnapshotInstallError::Corrupt("malformed manifest".to_owned());
        if r.array::<4>().map_err(map_c)? != SNAPSHOT_MANIFEST_MAGIC
            || r.u16().map_err(map_c)? != SNAPSHOT_MANIFEST_VERSION
        {
            return Err(SnapshotInstallError::Corrupt(
                "bad manifest magic or version".to_owned(),
            ));
        }
        let present_tables = r.u16().map_err(map_c)?;
        if present_tables & !ALLOWED_TABLES_MASK != 0 {
            return Err(SnapshotInstallError::Corrupt(
                "unknown table flag bits in manifest".to_owned(),
            ));
        }
        let group = r.id().map_err(map_c)?;
        let hard_state = HardState::decode(r.raw(HARD_STATE_LEN).map_err(map_c)?)
            .ok_or_else(|| SnapshotInstallError::Corrupt("bad hard_state".to_owned()))?;

        let applied_cut = if present_tables & TABLE_APPLIED_CUT != 0 {
            let cut = r.u64().map_err(map_c)?;
            let cut_term = r.u64().map_err(map_c)?;
            Some((cut, cut_term))
        } else {
            None
        };

        let receipts = if present_tables & TABLE_RECEIPTS != 0 {
            let n = r.u32().map_err(map_c)? as usize;
            if n.saturating_mul(RECEIPT_KEY_LEN + RECEIPT_LEN) > r.left() {
                return Err(SnapshotInstallError::Corrupt("receipt count".to_owned()));
            }
            let mut out = Vec::with_capacity(n);
            let mut last: Option<[u8; RECEIPT_KEY_LEN]> = None;
            for _ in 0..n {
                let raw = r.array::<RECEIPT_KEY_LEN>().map_err(map_c)?;
                if last.is_some_and(|prev| prev >= raw) {
                    return Err(SnapshotInstallError::Corrupt(
                        "non-ascending or duplicate receipt key".to_owned(),
                    ));
                }
                last = Some(raw);
                let k = ReceiptKey::decode(&raw)
                    .map_err(|_| SnapshotInstallError::Corrupt("receipt key".to_owned()))?;
                let v = Receipt::decode(&r.array::<RECEIPT_LEN>().map_err(map_c)?)
                    .map_err(|_| SnapshotInstallError::Corrupt("receipt val".to_owned()))?;
                out.push((k, v));
            }
            Some(out)
        } else {
            None
        };

        let denies = if present_tables & TABLE_DENIES != 0 {
            let n = r.u32().map_err(map_c)? as usize;
            if n.saturating_mul(DENY_KEY_LEN + DENY_LEN) > r.left() {
                return Err(SnapshotInstallError::Corrupt("deny count".to_owned()));
            }
            let mut out = Vec::with_capacity(n);
            let mut last: Option<[u8; DENY_KEY_LEN]> = None;
            for _ in 0..n {
                let raw = r.array::<DENY_KEY_LEN>().map_err(map_c)?;
                if last.is_some_and(|prev| prev >= raw) {
                    return Err(SnapshotInstallError::Corrupt(
                        "non-ascending or duplicate deny key".to_owned(),
                    ));
                }
                last = Some(raw);
                let k = DenyKey::decode(&raw)
                    .map_err(|_| SnapshotInstallError::Corrupt("deny key".to_owned()))?;
                let v = Deny::decode(&r.array::<DENY_LEN>().map_err(map_c)?);
                out.push((k, v));
            }
            Some(out)
        } else {
            None
        };

        let tombstones = if present_tables & TABLE_TOMBSTONES != 0 {
            let n = r.u32().map_err(map_c)? as usize;
            if n.saturating_mul(TOMBSTONE_KEY_LEN + TOMBSTONE_LEN) > r.left() {
                return Err(SnapshotInstallError::Corrupt("tombstone count".to_owned()));
            }
            let mut out = Vec::with_capacity(n);
            let mut last: Option<[u8; TOMBSTONE_KEY_LEN]> = None;
            for _ in 0..n {
                let raw = r.array::<TOMBSTONE_KEY_LEN>().map_err(map_c)?;
                if last.is_some_and(|prev| prev >= raw) {
                    return Err(SnapshotInstallError::Corrupt(
                        "non-ascending or duplicate tombstone key".to_owned(),
                    ));
                }
                last = Some(raw);
                let k = TombstoneKey::decode(&raw)
                    .map_err(|_| SnapshotInstallError::Corrupt("tombstone key".to_owned()))?;
                let v = Tombstone::decode(&r.array::<TOMBSTONE_LEN>().map_err(map_c)?);
                out.push((k, v));
            }
            Some(out)
        } else {
            None
        };

        let org_epochs = if present_tables & TABLE_ORG_EPOCHS != 0 {
            let n = r.u32().map_err(map_c)? as usize;
            if n.saturating_mul(ORG_EPOCH_KEY_LEN + ORG_EPOCH_LEN) > r.left() {
                return Err(SnapshotInstallError::Corrupt("org_epoch count".to_owned()));
            }
            let mut out = Vec::with_capacity(n);
            let mut last: Option<[u8; ORG_EPOCH_KEY_LEN]> = None;
            for _ in 0..n {
                let org = r.id().map_err(map_c)?;
                let raw = *org.as_bytes();
                if last.is_some_and(|prev| prev >= raw) {
                    return Err(SnapshotInstallError::Corrupt(
                        "non-ascending or duplicate org_epoch key".to_owned(),
                    ));
                }
                last = Some(raw);
                let v = OrgEpoch::decode(&r.array::<ORG_EPOCH_LEN>().map_err(map_c)?);
                out.push((org, v));
            }
            Some(out)
        } else {
            None
        };

        let conf_state = if present_tables & TABLE_CONF_STATE != 0 {
            let len = r.u32().map_err(map_c)? as usize;
            if len > r.left() {
                return Err(SnapshotInstallError::Corrupt("conf_state len".to_owned()));
            }
            let raw = r.raw(len).map_err(map_c)?;
            if raw.is_empty() {
                None
            } else {
                Some(SnapshotConfState::decode(raw).map_err(map_c)?)
            }
        } else {
            None
        };

        let reservation_snapshot = if present_tables & TABLE_RESERVATIONS != 0 {
            let len = r.u32().map_err(map_c)? as usize;
            if len > r.left() {
                return Err(SnapshotInstallError::Corrupt(
                    "reservation_snapshot len".to_owned(),
                ));
            }
            let raw = r.raw(len).map_err(map_c)?;
            if raw.is_empty() {
                None
            } else {
                Some(ReservationSnapshot::decode(raw).map_err(map_c)?)
            }
        } else {
            None
        };

        let deny_epoch = if present_tables & TABLE_DENY_EPOCH != 0 {
            r.u64().map_err(map_c)?
        } else {
            0
        };

        let seg_count = r.u32().map_err(map_c)? as usize;
        // Minimum width of one segment entry: 2 + 8 + 32 + 24 = 66 bytes.
        if seg_count.saturating_mul(66) > r.left() {
            return Err(SnapshotInstallError::Corrupt("segment count".to_owned()));
        }
        let mut segments = Vec::with_capacity(seg_count);
        for _ in 0..seg_count {
            let name_len = usize::from(r.u16().map_err(map_c)?);
            if name_len == 0 || name_len > MAX_SEG_NAME_LEN || name_len > r.left() {
                return Err(SnapshotInstallError::Corrupt("segment name len".to_owned()));
            }
            let name = String::from_utf8(r.raw(name_len).map_err(map_c)?.to_vec())
                .map_err(|_| SnapshotInstallError::Corrupt("segment name utf8".to_owned()))?;
            if segments
                .last()
                .is_some_and(|prev: &SnapshotSegmentDescriptor| prev.name >= name)
            {
                return Err(SnapshotInstallError::Corrupt(
                    "non-ascending or duplicate segment name".to_owned(),
                ));
            }
            let len = r.u64().map_err(map_c)?;
            let digest = r.array::<32>().map_err(map_c)?;
            let rows = r.u64().map_err(map_c)?;
            let first_index = r.u64().map_err(map_c)?;
            let last_index = r.u64().map_err(map_c)?;
            segments.push(SnapshotSegmentDescriptor {
                name,
                len,
                sha256: digest,
                rows,
                first_index,
                last_index,
            });
        }
        if r.left() != 0 {
            return Err(SnapshotInstallError::Corrupt(
                "trailing bytes in manifest".to_owned(),
            ));
        }
        Ok(SnapshotManifestPayload {
            group,
            present_tables,
            applied_cut,
            hard_state,
            receipts,
            denies,
            tombstones,
            org_epochs,
            conf_state,
            reservation_snapshot,
            deny_epoch,
            segments,
        })
    }
}

/// What one `SnapshotChunk` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotChunkKind {
    /// Part of the serialized [`SnapshotManifestPayload`].
    Manifest,
    /// Byte slice of sealed segment `segment_index` starting at byte `offset`.
    SegmentData { segment_index: u32, offset: u64 },
}

/// One bounded, CRC-32C-verified snapshot chunk (`peer-v1` `FrameKind::SnapshotChunk` payload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotChunk {
    pub transfer_id: SnapshotTransferId,
    pub target_incarnation: u64,
    pub chunk_index: u32,
    pub total_chunks: u32,
    pub kind: SnapshotChunkKind,
    pub payload: Vec<u8>,
}

const CHUNK_HEADER_LEN: usize = 4 + 2 + 1 + 1 + 16 + 8 + 8 + 32 + 8 + 8 + 4 + 4 + 4 + 8 + 4;

impl SnapshotChunk {
    /// Encodes one chunk (`"SPSC"` v1 + header + payload + trailing CRC-32C).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&SNAPSHOT_CHUNK_MAGIC);
        w.u16(SNAPSHOT_CHUNK_VERSION);
        let (kind_tag, seg_idx, seg_off) = match self.kind {
            SnapshotChunkKind::Manifest => (1u8, 0u32, 0u64),
            SnapshotChunkKind::SegmentData {
                segment_index,
                offset,
            } => (2u8, segment_index, offset),
        };
        w.u8(kind_tag);
        w.u8(0); // reserved
        w.id(&self.transfer_id.group);
        w.u64(self.transfer_id.cut);
        w.u64(self.transfer_id.term);
        w.raw(&self.transfer_id.digest);
        w.u64(self.transfer_id.id);
        w.u64(self.target_incarnation);
        w.u32(self.chunk_index);
        w.u32(self.total_chunks);
        w.u32(seg_idx);
        w.u64(seg_off);
        w.u32(count_u32(self.payload.len()));
        debug_assert_eq!(w.0.len(), CHUNK_HEADER_LEN);
        w.raw(&self.payload);
        let crc = crc32c(&w.0);
        w.u32(crc);
        w.0
    }

    /// Decodes and CRC-32C-verifies a `SnapshotChunk` without panicking on malformed input.
    pub fn decode(bytes: &[u8]) -> Result<SnapshotChunk, SnapshotInstallError> {
        if bytes.len() < CHUNK_HEADER_LEN + 4 {
            return Err(SnapshotInstallError::Corrupt("chunk too short".to_owned()));
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want_crc = u32::from_le_bytes(
            tail.try_into()
                .map_err(|_| SnapshotInstallError::Corrupt("chunk crc".to_owned()))?,
        );
        if crc32c(body) != want_crc {
            return Err(SnapshotInstallError::Corrupt(
                "chunk CRC-32C mismatch".to_owned(),
            ));
        }
        let map_c = |_: Fault| SnapshotInstallError::Corrupt("malformed chunk".to_owned());
        let mut r = Reader::new(body);
        if r.array::<4>().map_err(map_c)? != SNAPSHOT_CHUNK_MAGIC
            || r.u16().map_err(map_c)? != SNAPSHOT_CHUNK_VERSION
        {
            return Err(SnapshotInstallError::Corrupt(
                "bad chunk magic or version".to_owned(),
            ));
        }
        let kind_tag = r.u8().map_err(map_c)?;
        if r.u8().map_err(map_c)? != 0 {
            return Err(SnapshotInstallError::Corrupt(
                "nonzero chunk reserved byte".to_owned(),
            ));
        }
        let group = r.id().map_err(map_c)?;
        let cut = r.u64().map_err(map_c)?;
        let term = r.u64().map_err(map_c)?;
        let digest = r.array::<32>().map_err(map_c)?;
        let id = r.u64().map_err(map_c)?;
        let target_incarnation = r.u64().map_err(map_c)?;
        let chunk_index = r.u32().map_err(map_c)?;
        let total_chunks = r.u32().map_err(map_c)?;
        let seg_idx = r.u32().map_err(map_c)?;
        let seg_off = r.u64().map_err(map_c)?;
        let payload_len = r.u32().map_err(map_c)? as usize;

        if id == 0
            || target_incarnation == 0
            || total_chunks == 0
            || total_chunks > MAX_SNAPSHOT_CHUNKS
            || chunk_index >= total_chunks
            || payload_len > MAX_SNAPSHOT_CHUNK_PAYLOAD
            || payload_len != r.left()
        {
            return Err(SnapshotInstallError::Corrupt(
                "invalid chunk index, identity, or length".to_owned(),
            ));
        }
        let kind = match kind_tag {
            1 => {
                if seg_idx != 0 || seg_off != 0 {
                    return Err(SnapshotInstallError::Corrupt(
                        "manifest chunk has nonzero segment fields".to_owned(),
                    ));
                }
                SnapshotChunkKind::Manifest
            }
            2 => SnapshotChunkKind::SegmentData {
                segment_index: seg_idx,
                offset: seg_off,
            },
            _ => {
                return Err(SnapshotInstallError::Corrupt(format!(
                    "unknown chunk kind {kind_tag}"
                )));
            }
        };
        let payload = r.raw(payload_len).map_err(map_c)?.to_vec();
        Ok(SnapshotChunk {
            transfer_id: SnapshotTransferId {
                group,
                cut,
                term,
                digest,
                id,
            },
            target_incarnation,
            chunk_index,
            total_chunks,
            kind,
            payload,
        })
    }
}

/// Errors returned while receiving, verifying, staging, or committing a snapshot install.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotInstallError {
    ForeignGroup { expected: Id, got: Id },
    ForeignIncarnation { expected: u64, got: u64 },
    StaleTerm { current: u64, got: u64 },
    StaleTransfer,
    StaleDenyEpoch { local: u64, snapshot: u64 },
    BehindCommit { cut: u64, commit: u64 },
    MissingMetadataTable(MissingTable),
    LocalIdMissingFromConfState { local_id: u64 },
    DigestMismatch,
    BeyondCut { cut: u64, found: u64 },
    Incomplete { received: usize, expected: u32 },
    Corrupt(String),
    Fault(Fault),
}

impl fmt::Display for SnapshotInstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignGroup { expected, got } => {
                write!(f, "foreign snapshot group {got} (expected {expected})")
            }
            Self::ForeignIncarnation { expected, got } => {
                write!(f, "foreign target incarnation {got} (expected {expected})")
            }
            Self::StaleTerm { current, got } => {
                write!(f, "stale snapshot term {got} < current term {current}")
            }
            Self::StaleTransfer => write!(f, "stale snapshot transfer dropped"),
            Self::StaleDenyEpoch { local, snapshot } => write!(
                f,
                "stale pre-erasure snapshot refused: snapshot deny_epoch {snapshot} < local deny_epoch {local}"
            ),
            Self::BehindCommit { cut, commit } => {
                write!(f, "snapshot cut {cut} is at or below commit {commit}")
            }
            Self::MissingMetadataTable(t) => {
                write!(f, "snapshot refused: missing required metadata table {t:?}")
            }
            Self::LocalIdMissingFromConfState { local_id } => {
                write!(
                    f,
                    "snapshot refused: local Raft ID {local_id} absent from ConfState"
                )
            }
            Self::DigestMismatch => write!(f, "snapshot digest verification failed"),
            Self::BeyondCut { cut, found } => {
                write!(f, "snapshot contains state at {found} beyond cut {cut}")
            }
            Self::Incomplete { received, expected } => {
                write!(
                    f,
                    "incomplete snapshot transfer ({received}/{expected} chunks)"
                )
            }
            Self::Corrupt(msg) => write!(f, "corrupt snapshot: {msg}"),
            Self::Fault(fault) => write!(f, "storage fault during snapshot install: {fault:?}"),
        }
    }
}

impl std::error::Error for SnapshotInstallError {}

impl From<Fault> for SnapshotInstallError {
    fn from(fault: Fault) -> Self {
        SnapshotInstallError::Fault(fault)
    }
}

/// Validates that a segment filename in a snapshot manifest is a flat, safe `.seg` filename
/// (never a sender directory path, `MANIFEST`, `CURRENT`, `root-*`, or traversal).
fn validate_flat_segment_name(name: &str) -> Result<(), SnapshotInstallError> {
    if name.is_empty()
        || name.len() > MAX_SEG_NAME_LEN
        || !name.ends_with(".seg")
        || name == MANIFEST_FILE
        || name == SNAPSHOT_FILE
        || name == CONF_STATE_FILE
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.starts_with("root-")
        || name.starts_with("gen-")
    {
        return Err(SnapshotInstallError::Corrupt(format!(
            "unsafe segment filename {name:?}"
        )));
    }
    Ok(())
}

/// Stateful receiver assembling and validating an out-of-band chunked snapshot transfer.
pub struct SnapshotReceiver {
    local_group: Id,
    local_raft_id: u64,
    local_incarnation: u64,
    current_term: u64,
    current_commit: u64,
    local_deny_epoch: u64,
    max_seen: (u64, u64),
    last_completed: Option<(u64, u64)>,
    active_tid: Option<SnapshotTransferId>,
    total_chunks: u32,
    chunks: BTreeMap<u32, SnapshotChunk>,
}

impl SnapshotReceiver {
    pub fn new(
        local_group: Id,
        local_raft_id: u64,
        local_incarnation: u64,
        current_term: u64,
        current_commit: u64,
    ) -> SnapshotReceiver {
        SnapshotReceiver {
            local_group,
            local_raft_id,
            local_incarnation,
            current_term,
            current_commit,
            local_deny_epoch: 0,
            max_seen: (0, 0),
            last_completed: None,
            active_tid: None,
            total_chunks: 0,
            chunks: BTreeMap::new(),
        }
    }

    /// Updates this receiver's applied logical deny epoch so any stale pre-erasure snapshot
    /// (`snapshot.deny_epoch < local_deny_epoch`) is refused (`NoReintroductionAfterAck`, `O110-19`).
    pub fn set_local_deny_epoch(&mut self, epoch: u64) {
        self.local_deny_epoch = self.local_deny_epoch.max(epoch);
    }

    pub fn local_deny_epoch(&self) -> u64 {
        self.local_deny_epoch
    }

    /// Updates the receiver's observed Raft term and commit index so stale/behind transfers are
    /// rejected immediately.
    pub fn update_frontier(&mut self, term: u64, commit: u64) {
        self.current_term = self.current_term.max(term);
        self.current_commit = self.current_commit.max(commit);
    }

    pub fn active_transfer_id(&self) -> Option<SnapshotTransferId> {
        self.active_tid
    }

    pub fn received_chunks(&self) -> usize {
        self.chunks.len()
    }

    pub fn is_complete(&self) -> bool {
        self.active_tid.is_some()
            && self.total_chunks > 0
            && self.chunks.len() == self.total_chunks as usize
    }

    /// Accepts one decoded chunk into volatile staging; drops stale, foreign, or behind-commit
    /// chunks without mutating active staging.
    pub fn accept_chunk(
        &mut self,
        chunk: SnapshotChunk,
        crash: &SharedCrash,
    ) -> Result<(), SnapshotInstallError> {
        if chunk.transfer_id.group != self.local_group {
            return Err(SnapshotInstallError::ForeignGroup {
                expected: self.local_group,
                got: chunk.transfer_id.group,
            });
        }
        if chunk.target_incarnation != self.local_incarnation {
            return Err(SnapshotInstallError::ForeignIncarnation {
                expected: self.local_incarnation,
                got: chunk.target_incarnation,
            });
        }
        if chunk.transfer_id.term < self.current_term {
            return Err(SnapshotInstallError::StaleTerm {
                current: self.current_term,
                got: chunk.transfer_id.term,
            });
        }
        if chunk.transfer_id.cut <= self.current_commit {
            return Err(SnapshotInstallError::BehindCommit {
                cut: chunk.transfer_id.cut,
                commit: self.current_commit,
            });
        }
        if chunk.transfer_id.id == 0
            || chunk.target_incarnation == 0
            || chunk.total_chunks == 0
            || chunk.chunk_index >= chunk.total_chunks
        {
            return Err(SnapshotInstallError::Corrupt(
                "chunk identity or index out of bounds".to_owned(),
            ));
        }

        let order_key = (chunk.transfer_id.term, chunk.transfer_id.id);
        if self.last_completed.is_some_and(|done| order_key <= done) {
            return Err(SnapshotInstallError::StaleTransfer);
        }
        if let Some(active) = self.active_tid {
            if chunk.transfer_id != active {
                let active_key = (active.term, active.id);
                if order_key <= active_key || order_key < self.max_seen {
                    return Err(SnapshotInstallError::StaleTransfer);
                }
                // Strictly newer transfer (higher term or higher transfer_id in same term)
                // supersedes prior incomplete staging.
                self.chunks.clear();
                self.active_tid = Some(chunk.transfer_id);
                self.total_chunks = chunk.total_chunks;
            } else if chunk.total_chunks != self.total_chunks {
                return Err(SnapshotInstallError::Corrupt(
                    "inconsistent total_chunks within transfer".to_owned(),
                ));
            }
        } else {
            if order_key < self.max_seen {
                return Err(SnapshotInstallError::StaleTransfer);
            }
            self.active_tid = Some(chunk.transfer_id);
            self.total_chunks = chunk.total_chunks;
        }

        if order_key > self.max_seen {
            self.max_seen = order_key;
        }
        self.current_term = self.current_term.max(chunk.transfer_id.term);
        // Duplicate chunk delivery is idempotent; conflicting duplicate bytes are corrupt.
        if let Some(existing) = self.chunks.get(&chunk.chunk_index) {
            if existing != &chunk {
                return Err(SnapshotInstallError::Corrupt(
                    "conflicting duplicate chunk payload".to_owned(),
                ));
            }
        } else {
            self.chunks.insert(chunk.chunk_index, chunk);
        }
        crash.hit("chunk_received");
        Ok(())
    }

    /// Verifies the complete chunk set, builds receiver-local files in a fresh `gen-<local_gen>/`
    /// directory, syncs staged files + new WAL + new metadata store, and syncs directories —
    /// WITHOUT touching `CURRENT` (so crashes or Raft fast-forward/refusal leave the old tuple
    /// completely intact).
    pub fn stage_and_sync<X>(
        &mut self,
        meta: &mut MetaSide<X>,
        crash: &SharedCrash,
    ) -> Result<StagedSnapshotInstall<X>, SnapshotInstallError>
    where
        X: DurableDisk + Send + 'static,
        X::File: Send + Sync + 'static,
    {
        let Some(tid) = self.active_tid else {
            return Err(SnapshotInstallError::Incomplete {
                received: 0,
                expected: 0,
            });
        };
        if !self.is_complete() {
            return Err(SnapshotInstallError::Incomplete {
                received: self.chunks.len(),
                expected: self.total_chunks,
            });
        }

        // 1. Reassemble manifest chunks in chunk_index order.
        let mut manifest_bytes = Vec::new();
        for ch in self.chunks.values() {
            if matches!(ch.kind, SnapshotChunkKind::Manifest) {
                manifest_bytes.extend_from_slice(&ch.payload);
            }
        }
        let manifest = SnapshotManifestPayload::decode_raw(&manifest_bytes)?;

        // 2. Enforce presence of ALL required metadata tables (`D7.1-26`)!
        manifest
            .validate_required_tables()
            .map_err(SnapshotInstallError::MissingMetadataTable)?;

        // 2b. Refuse any stale pre-erasure snapshot whose deny epoch is behind this voter (`O110-19`).
        if self.local_deny_epoch > manifest.deny_epoch {
            return Err(SnapshotInstallError::StaleDenyEpoch {
                local: self.local_deny_epoch,
                snapshot: manifest.deny_epoch,
            });
        }

        // 3. Verify canonical manifest digest against transfer_id.digest.
        if sha256(&manifest_bytes) != tid.digest {
            return Err(SnapshotInstallError::DigestMismatch);
        }
        if manifest.group != self.local_group {
            return Err(SnapshotInstallError::ForeignGroup {
                expected: self.local_group,
                got: manifest.group,
            });
        }

        let (cut, cut_term) = manifest.applied_cut.expect("validated");
        if cut != tid.cut {
            return Err(SnapshotInstallError::Corrupt(
                "manifest applied_cut disagrees with transfer identity".to_owned(),
            ));
        }
        if cut <= self.current_commit {
            return Err(SnapshotInstallError::BehindCommit {
                cut,
                commit: self.current_commit,
            });
        }
        if manifest.hard_state.commit > cut {
            return Err(SnapshotInstallError::BeyondCut {
                cut,
                found: manifest.hard_state.commit,
            });
        }

        let conf_state = manifest.conf_state.clone().expect("validated");
        if !conf_state.contains_member(self.local_raft_id) {
            return Err(SnapshotInstallError::LocalIdMissingFromConfState {
                local_id: self.local_raft_id,
            });
        }

        let receipts = manifest.receipts.clone().expect("validated");
        let denies = manifest.denies.clone().expect("validated");
        let tombstones = manifest.tombstones.clone().expect("validated");
        let org_epochs = manifest.org_epochs.clone().expect("validated");
        let reservation_snapshot = manifest.reservation_snapshot.clone();

        // Enforce no metadata table entry exceeds `cut` (`D7.1-28`).
        if let Some(rs) = &reservation_snapshot {
            for rec in &rs.consumed {
                if rec.index > cut {
                    return Err(SnapshotInstallError::BeyondCut {
                        cut,
                        found: rec.index,
                    });
                }
            }
            for rec in &rs.cancelled {
                if rec.fence_index > cut {
                    return Err(SnapshotInstallError::BeyondCut {
                        cut,
                        found: rec.fence_index,
                    });
                }
            }
            for rec in &rs.barriers {
                if rec.barrier_index > cut {
                    return Err(SnapshotInstallError::BeyondCut {
                        cut,
                        found: rec.barrier_index,
                    });
                }
            }
        }
        for (_, r) in &receipts {
            if r.cursor.index > cut {
                return Err(SnapshotInstallError::BeyondCut {
                    cut,
                    found: r.cursor.index,
                });
            }
        }
        for (_, d) in &denies {
            if d.fence_index > cut {
                return Err(SnapshotInstallError::BeyondCut {
                    cut,
                    found: d.fence_index,
                });
            }
        }
        for (_, t) in &tombstones {
            if t.fence_index > cut {
                return Err(SnapshotInstallError::BeyondCut {
                    cut,
                    found: t.fence_index,
                });
            }
        }
        for (_, e) in &org_epochs {
            if e.fence_index > cut {
                return Err(SnapshotInstallError::BeyondCut {
                    cut,
                    found: e.fence_index,
                });
            }
        }

        // 4. Validate segment names and exact contiguous, non-overlapping chunk coverage BEFORE
        //    allocating any segment buffers (prevents forged-length OOM and overlapping-chunk smuggling).
        let mut seen_names = BTreeSet::new();
        for desc in &manifest.segments {
            validate_flat_segment_name(&desc.name)?;
            if !seen_names.insert(desc.name.clone()) {
                return Err(SnapshotInstallError::Corrupt(format!(
                    "duplicate segment name {:?}",
                    desc.name
                )));
            }
        }
        let mut seg_spans: Vec<Vec<(u64, u32)>> = vec![Vec::new(); manifest.segments.len()];
        for (&chunk_idx, ch) in &self.chunks {
            if let SnapshotChunkKind::SegmentData {
                segment_index,
                offset,
            } = ch.kind
            {
                let idx = segment_index as usize;
                let Some(desc) = manifest.segments.get(idx) else {
                    return Err(SnapshotInstallError::Corrupt(
                        "segment chunk index out of range".to_owned(),
                    ));
                };
                let end = offset.checked_add(ch.payload.len() as u64).ok_or_else(|| {
                    SnapshotInstallError::Corrupt("segment offset overflow".to_owned())
                })?;
                if end > desc.len {
                    return Err(SnapshotInstallError::Corrupt(
                        "segment chunk exceeds declared length".to_owned(),
                    ));
                }
                seg_spans[idx].push((offset, chunk_idx));
            }
        }
        let mut seg_buffers: Vec<Vec<u8>> = Vec::with_capacity(manifest.segments.len());
        for (i, desc) in manifest.segments.iter().enumerate() {
            seg_spans[i].sort_unstable_by_key(|&(off, _)| off);
            let mut cursor = 0u64;
            for &(off, chunk_idx) in &seg_spans[i] {
                if off != cursor {
                    return Err(SnapshotInstallError::Corrupt(format!(
                        "segment {} non-contiguous or overlapping chunk at offset {off} (expected {cursor})",
                        desc.name
                    )));
                }
                let len = self.chunks[&chunk_idx].payload.len() as u64;
                cursor = cursor.checked_add(len).ok_or_else(|| {
                    SnapshotInstallError::Corrupt("segment length overflow".to_owned())
                })?;
            }
            if cursor != desc.len {
                return Err(SnapshotInstallError::Corrupt(format!(
                    "segment {} byte count mismatch: got {cursor}, expected {}",
                    desc.name, desc.len
                )));
            }
            let alloc_len = usize::try_from(cursor).map_err(|_| {
                SnapshotInstallError::Corrupt("segment length exceeds address space".to_owned())
            })?;
            let mut buf = Vec::with_capacity(alloc_len);
            for &(_, chunk_idx) in &seg_spans[i] {
                buf.extend_from_slice(&self.chunks[&chunk_idx].payload);
            }
            seg_buffers.push(buf);
        }

        // 5. Allocate RECEIVER's own fresh generation & file generation (`C05-5`!).
        meta.ensure_store()?;
        meta.discard_unpublished()?;
        // Keep the receiver's manifest segment count below half capacity before committing so
        // `commit_snapshot_install` never fails with `ManifestFull` (ruling R-24).
        while meta.root.manifest_segments() > MAX_MANIFEST_SEGMENTS / 2 {
            match meta.root.merge_next(Some(meta.generation), true) {
                Ok(Some(merged)) => meta.generation = merged.generation,
                Ok(None) => break,
                Err(e) => return Err(SnapshotInstallError::Fault(root_fault(e))),
            }
        }
        let local_gen = meta
            .root
            .next_generation()
            .map_err(|e| meta.map_root_fault(e))?;
        let next_fg = meta.wal_generation.max(meta.meta_generation) + 1;
        let wal_dir = wal_child(next_fg);
        let meta_dir = meta_child(next_fg);
        let mut disk = meta.disk.clone();
        clear_child(&mut disk, &wal_dir)?;
        clear_child(&mut disk, &meta_dir)?;

        // Verify every segment's digest, decode into receiver's own `gen-<local_gen>/<name>`, and build
        // receiver's own `GenerationSnapshot` and `conf_state.spcs`.
        let mut opened_segments: Vec<Arc<Segment>> = Vec::with_capacity(manifest.segments.len());
        let mut snap_segments: Vec<SnapshotSegment> = Vec::with_capacity(manifest.segments.len());
        let mut staged_files: Vec<(String, Vec<u8>)> =
            Vec::with_capacity(manifest.segments.len() + 2);

        for (i, desc) in manifest.segments.iter().enumerate() {
            if sha256(&seg_buffers[i]) != desc.sha256 {
                return Err(SnapshotInstallError::DigestMismatch);
            }
            let local_path = sealed_path(local_gen, &desc.name);
            let seg = Segment::open(&local_path, &seg_buffers[i])?;
            if seg.header.rows != desc.rows
                || seg.header.first_index != desc.first_index
                || seg.header.last_index != desc.last_index
            {
                return Err(SnapshotInstallError::Corrupt(format!(
                    "segment {} descriptor metadata disagrees with segment header",
                    desc.name
                )));
            }
            if seg.header.last_index > cut {
                return Err(SnapshotInstallError::BeyondCut {
                    cut,
                    found: seg.header.last_index,
                });
            }
            snap_segments.push(SnapshotSegment {
                path: local_path,
                rows: seg.header.rows,
                first_index: seg.header.first_index,
                last_index: seg.header.last_index,
            });
            opened_segments.push(Arc::new(seg));
            staged_files.push((desc.name.clone(), std::mem::take(&mut seg_buffers[i])));
        }

        let new_term = self
            .current_term
            .max(manifest.hard_state.term)
            .max(cut_term)
            .max(tid.term);
        let hard_state = HardState {
            term: new_term,
            vote: if new_term > manifest.hard_state.term {
                0
            } else {
                manifest.hard_state.vote
            },
            commit: cut,
        };

        let gen_snapshot = GenerationSnapshot {
            group: self.local_group,
            file_generation: next_fg,
            base_index: cut,
            base_term: cut_term,
            hard_state,
            receipts,
            denies,
            tombstones,
            org_epochs,
            segments: snap_segments,
        };
        let snapshot_bytes = gen_snapshot.encode();
        let conf_bytes = conf_state.encode();
        staged_files.push((SNAPSHOT_FILE.to_owned(), snapshot_bytes));
        staged_files.push((CONF_STATE_FILE.to_owned(), conf_bytes));
        if let Some(rs) = &reservation_snapshot {
            staged_files.push((RESERVATION_SNAPSHOT_FILE.to_owned(), rs.encode()));
        }

        // 6. Stage every file into receiver's fresh `gen-<local_gen>/` and verify read-back (R-2).
        let stage_res: Result<(), Fault> = (|| {
            for (name, bytes) in &staged_files {
                meta.root
                    .stage_file(local_gen, name, bytes)
                    .map_err(|e| meta.map_root_fault(e))?;
            }
            let mut reader_disk = meta.disk.clone();
            let base = reader_disk.root();
            for (name, bytes) in &staged_files {
                let found = read_file(&mut reader_disk, &base.join(sealed_path(local_gen, name)))
                    .map_err(read_fault)?;
                if found != *bytes {
                    return Err(Fault::from(Cause::Corrupt));
                }
            }
            Ok(())
        })();
        if let Err(fault) = stage_res {
            let _ = meta.root.discard(local_gen);
            return Err(SnapshotInstallError::Fault(fault));
        }
        crash.hit("staged");

        // 7. Sync all staged files, create + sync new WAL seeded at `(cut, cut_term, hard_state)`,
        //    and create + sync new metadata store restored from `GenerationSnapshot`.
        let mut sync_disk = meta.disk.clone();
        let base = sync_disk.root();
        let stage_dir = base.join(format!("gen-{local_gen:020}"));
        for (name, _) in &staged_files {
            let path = stage_dir.join(name);
            let f = sync_disk.open(&path).map_err(read_fault)?;
            let sr = sync_disk.sync_data(f);
            sync_disk.close(f);
            if let Err(e) = sr {
                let _ = meta.root.discard(local_gen);
                return Err(SnapshotInstallError::Fault(write_fault(e)));
            }
        }

        let wal_cfg = GroupConfig {
            group: wal_group_of(&self.local_group),
            generation: next_fg,
            incarnation: meta.config.incarnation,
            segment_bytes: meta.config.segment_bytes,
        };
        let mut new_wal =
            WalIo::open_with_crash(meta.disk.clone(), &wal_dir, wal_cfg, crash.clone())
                .map_err(wal_fault)?;
        let proven = match new_wal.create(cut, cut_term, hard_state).map_err(wal_fault) {
            Ok(p) => p,
            Err(fault) => {
                drop(new_wal.into_disk());
                let _ = meta.root.discard(local_gen);
                let _ = clear_child(&mut meta.disk.clone(), &wal_dir);
                return Err(SnapshotInstallError::Fault(fault));
            }
        };
        let meta_reader = new_wal.reader().map_err(wal_fault)?;
        let source_reader = new_wal.reader().map_err(wal_fault)?;

        // Close old MetaStore (a write domain owns one active redb instance at a time);
        // `CURRENT` still points to the old generation so any crash before `selected` cleanly
        // reopens the untouched old `meta-<old>/meta.redb`!
        let old_store = meta
            .store
            .take()
            .ok_or_else(|| Fault::from(Cause::Closing))?;
        old_store.close()?;

        let new_store_res: Result<MetaStore<DomainDisk<X>, SharedCrash>, Fault> = (|| {
            let mut store = MetaStore::open_with_crash(meta.disk.clone(), &meta_dir, crash.clone())
                .map_err(meta_fault)?;
            gen_snapshot.restore(&mut store)?;
            if let Some(rs) = &reservation_snapshot {
                store.commit(|tx| {
                    for rec in &rs.consumed {
                        tx.put_consumed_reservation(rec)?;
                    }
                    for rec in &rs.cancelled {
                        tx.put_cancel_fence(rec)?;
                    }
                    for rec in &rs.barriers {
                        tx.put_slot_barrier(rec)?;
                    }
                    if rs.effect_cursor > 0 {
                        tx.set_effect_cursor(&self.local_group, rs.effect_cursor)?;
                    }
                    Ok(())
                })?;
            }
            Ok(store)
        })();
        let new_store = match new_store_res {
            Ok(s) => s,
            Err(fault) => {
                drop(new_wal.into_disk());
                let _ = meta.root.discard(local_gen);
                let _ = clear_child(&mut meta.disk.clone(), &wal_dir);
                let _ = clear_child(&mut meta.disk.clone(), &meta_dir);
                let _ = meta.ensure_store();
                return Err(SnapshotInstallError::Fault(fault));
            }
        };
        crash.hit("files_synced");

        // 8. Sync staging directory and domain root directory before offering to Raft `restore` / `select`.
        let dir_sync = sync_disk
            .sync_dir(&stage_dir)
            .and_then(|()| sync_disk.sync_dir(&base));
        if let Err(e) = dir_sync {
            let _ = new_store.close();
            drop(new_wal.into_disk());
            let _ = meta.root.discard(local_gen);
            let _ = clear_child(&mut meta.disk.clone(), &wal_dir);
            let _ = clear_child(&mut meta.disk.clone(), &meta_dir);
            let _ = meta.ensure_store();
            return Err(SnapshotInstallError::Fault(write_fault(e)));
        }
        crash.hit("dirs_synced");

        // Clear volatile staging buffer now that staged files are durably on disk.
        self.last_completed = Some((tid.term, tid.id));
        self.chunks.clear();
        self.active_tid = None;
        self.total_chunks = 0;

        Ok(StagedSnapshotInstall {
            transfer_id: tid,
            generation: local_gen,
            file_generation: next_fg,
            applied_cut: cut,
            wal_base_term: cut_term,
            deny_epoch: manifest.deny_epoch,
            hard_state,
            conf_state,
            gen_snapshot,
            reservation_snapshot,
            segments: opened_segments,
            wal: new_wal,
            proven,
            store: new_store,
            meta_reader,
            source_reader,
        })
    }
}

/// A fully verified, staged, and synced receiver-local snapshot generation awaiting atomic
/// `CURRENT` root compare-and-swap selection (`MetaSide::commit_snapshot_install`) or clean
/// abandonment (`MetaSide::abort_snapshot_install`).
pub struct StagedSnapshotInstall<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    pub transfer_id: SnapshotTransferId,
    pub generation: u64,
    pub file_generation: u64,
    pub applied_cut: u64,
    pub wal_base_term: u64,
    pub deny_epoch: u64,
    pub hard_state: HardState,
    pub conf_state: SnapshotConfState,
    pub(crate) gen_snapshot: GenerationSnapshot,
    pub(crate) reservation_snapshot: Option<ReservationSnapshot>,
    pub(crate) segments: Vec<Arc<Segment>>,
    pub(crate) wal: WalIo<DomainDisk<X>, SharedCrash>,
    pub(crate) proven: Proven,
    pub(crate) store: MetaStore<DomainDisk<X>, SharedCrash>,
    pub(crate) meta_reader: WalReader<DomainDisk<X>>,
    pub(crate) source_reader: WalReader<DomainDisk<X>>,
}

/// Result of atomically committing a staged snapshot generation (`CURRENT` CAS completed).
pub struct InstalledSnapshot<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    pub generation: u64,
    pub file_generation: u64,
    pub applied_cut: u64,
    pub wal_base_term: u64,
    pub deny_epoch: u64,
    pub hard_state: HardState,
    pub conf_state: SnapshotConfState,
    pub proven: Proven,
    pub segments: Arc<SegmentSet>,
    pub deny: Arc<DenySet>,
    /// Retired readers from the superseded file generation (for draining open read handles).
    pub retired: Retired<X>,
}

impl<X: DurableDisk + Send + 'static> InstalledSnapshot<X>
where
    X::File: Send + Sync + 'static,
{
    /// Returns the number of read handles still open on the retired generation replaced by this
    /// snapshot install.
    pub fn retired_open_handles(&self) -> usize {
        self.retired.held().len()
    }
}

impl<X: DurableDisk + Send + 'static> MetaSide<X>
where
    X::File: Send + Sync + 'static,
{
    /// Atomically commits a verified, synced [`StagedSnapshotInstall`] via one `GenerationRoot::commit`
    /// (`CURRENT` compare-and-swap + parent dir sync), hits `"selected"`, and installs the complete
    /// new tuple in memory (`D7.1-19`, `C05-5`).
    pub fn commit_snapshot_install(
        &mut self,
        staged: StagedSnapshotInstall<X>,
        wal: &mut WalIo<DomainDisk<X>, SharedCrash>,
        source: &StoreSource<X>,
        crash: &SharedCrash,
    ) -> Result<InstalledSnapshot<X>, Fault> {
        // Remove all prior generation's sealed files so ONLY the installed snapshot's files stay live.
        let removed_paths: Vec<String> = self
            .root
            .live_paths()
            .map(|lp| lp.sealed)
            .unwrap_or_default();
        let publication = Publication {
            cut: staged.applied_cut,
            deny_generation: staged.deny_epoch,
            mutable: mutable_files(&self.group, staged.file_generation),
            remove: removed_paths.clone(),
        };
        if let Err(e) = self
            .root
            .commit(staged.generation, Some(self.generation), &publication)
        {
            let fault = self.map_root_fault(e);
            self.abort_snapshot_install(staged);
            return Err(fault);
        }
        crash.hit("selected");

        // Rebuild in-memory ApplyState from the installed snapshot's denies/tombstones/org_epochs,
        // reservations/cancel-fences/slot-barriers (`C12-10`, `C12-14`), and sealed metric samples.
        let mut new_apply = ApplyState::new(self.group, staged.file_generation);
        new_apply.set_enforce_reservations(self.apply.enforce_reservations());
        new_apply.set_sealed_cut(staged.applied_cut);
        new_apply.load_deny(DenySet::from_stored(
            &staged.gen_snapshot.denies,
            &staged.gen_snapshot.tombstones,
            &staged.gen_snapshot.org_epochs,
        ));
        if let Some(rs) = &staged.reservation_snapshot {
            new_apply.load_reservation_snapshot(rs);
            if !rs.consumed.is_empty() {
                new_apply.set_enforce_reservations(true);
            }
        }
        let mut loader = self.disk.clone();
        let base = loader.root();
        for seg in &staged.segments {
            if seg.header.kind == Signal::Metric {
                let bytes = read_file(&mut loader, &base.join(&seg.path)).map_err(read_fault)?;
                let _ = Segment::open_with(&seg.path, &bytes, |header, row| {
                    if let Payload::Sample(value) = &row.record.payload {
                        let (key, sample) = ApplyState::sample_key(
                            &header.org,
                            &header.project,
                            &row.record.owner_key,
                            row.record.time_ns,
                            value.clone(),
                        );
                        new_apply.load_sample(key, sample);
                    }
                })?;
            }
        }
        let deny = new_apply.deny_set();

        let StagedSnapshotInstall {
            generation,
            file_generation,
            applied_cut,
            wal_base_term,
            deny_epoch,
            hard_state,
            conf_state,
            reservation_snapshot,
            segments,
            wal: new_wal,
            proven,
            store: new_store,
            meta_reader,
            source_reader,
            ..
        } = staged;

        if let Some(old_store) = self.store.replace(new_store) {
            let _ = old_store.close();
        }
        self.reader = meta_reader;
        self.apply = new_apply;
        self.generation = generation;
        self.wal_generation = file_generation;
        self.meta_generation = file_generation;
        self.snapshot_path = Some(sealed_path(generation, SNAPSHOT_FILE));
        self.reservation_snapshot_path =
            reservation_snapshot.map(|_| sealed_path(generation, RESERVATION_SNAPSHOT_FILE));
        self.conf_state_path = Some(sealed_path(generation, CONF_STATE_FILE));
        self.conf_state = Some(conf_state.clone());
        self.retained_path = None;
        self.retained = None;
        self.applied = applied_cut;
        self.admitted_high = 0;
        self.unsealed.clear();
        self.receipt_cursor = None;
        self.pass = None;

        // If this voter tracks local erasure state on disk, bump `install_counter`, withdraw any
        // standing ack, and record durable local erasure debt atomically (`O35-1`, `O35-2`).
        let mut erase_disk = self.disk.clone();
        if let Some(mut es) = crate::erase_voter::load_voter_erasure_state(&mut erase_disk)? {
            es.on_snapshot_installed(file_generation, deny_epoch);
            crate::erase_voter::save_voter_erasure_state(&mut erase_disk, &es)?;
        }

        let old_wal = std::mem::replace(wal, new_wal);
        drop(old_wal.into_disk());
        let retired = source.reinstall(source_reader, file_generation, &removed_paths);

        Ok(InstalledSnapshot {
            generation,
            file_generation,
            applied_cut,
            wal_base_term,
            deny_epoch,
            hard_state,
            conf_state,
            proven,
            segments: Arc::new(SegmentSet { segments }),
            deny,
            retired,
        })
    }

    /// Aborts a staged snapshot that Raft `restore` fast-forwarded or refused (never touching
    /// `CURRENT`), discarding staged files and reopening the untouched old metadata store.
    pub fn abort_snapshot_install(&mut self, staged: StagedSnapshotInstall<X>) {
        let generation = staged.generation;
        let fg = staged.file_generation;
        let _ = staged.store.close();
        drop(staged.wal.into_disk());
        let _ = self.root.discard(generation);
        let mut disk = self.disk.clone();
        let _ = clear_child(&mut disk, &wal_child(fg));
        let _ = clear_child(&mut disk, &meta_child(fg));
        let _ = self.ensure_store();
    }
}
