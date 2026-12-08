//! The filtered snapshot of an erasure generation (design section 12, decision D110; rows `D12-6`, `I-meta-16`).
//!
//! An erasure starts a new file generation: a new WAL that begins after the cut the erasure chose, a new metadata
//! database and a new generation of sealed segments that hold the rows the erasure kept. The snapshot is the sealed file
//! that says what the generation starts from: the cut (index and term), the hard state at the cut, the tables of the
//! metadata that outlive the rows they refer to (the receipts with their deadlines, the deny fences, the tombstones and
//! the organizations' policy epochs) and the segments that hold the retained rows. It is the authority the metadata
//! database is rebuilt from when that is damaged and the WAL no longer starts at index 0 (ruling R-22): the snapshot plus
//! the certified WAL suffix are the complete source.
//!
//! The file is one of the sealed files of the generation (the root records its length and SHA-256 and the open verifies
//! them) and carries a checksum of its own. It holds **no record payload**: every table value is made of identifiers,
//! hashes and integers (the metadata store's tables, by construction), and the retained rows are in the segment files it
//! names.
//!
//! ```text
//!   0  4  magic "SPSN"          4  4  format version, 1
//!   8 16  group                24  8  file generation (of the WAL and the metadata the snapshot starts)
//!  32  8  base index           40  8  base term (the entry the new WAL starts after)
//!  48 24  hard state at the cut (term, vote, commit)
//!  72  4  receipts   76  4  denies   80  4  tombstones   84  4  organization epochs   88  4  segments   92  4  zero
//!  96 ..  the receipts (key and value), the denies, the tombstones, the epochs, each as the metadata store holds it,
//!         then the segments: path length (2), the path, rows (8), first entry (8), last entry (8)
//!  ..  4  CRC-32C of everything before it
//! ```
//!
//! A decode checks every length against the bytes left, every count against the bound a file of this size allows, every
//! key and value with the metadata store's own decoders, that each table is strictly ascending by key (the segments by
//! path), as the store writes it, and the checksum, and refuses a trailing byte: what decodes encodes back to the same
//! bytes.

use sp_model::{Cause, Fault, Id};

use crate::entry::{Reader, Writer};
use crate::meta::{
    Applied, DENY_KEY_LEN, DENY_LEN, Deny, DenyKey, MetaStore, ORG_EPOCH_KEY_LEN, ORG_EPOCH_LEN,
    OrgEpoch, RECEIPT_KEY_LEN, RECEIPT_LEN, Receipt, ReceiptKey, TOMBSTONE_KEY_LEN, TOMBSTONE_LEN,
    Tombstone, TombstoneKey,
};
use crate::wal::frame::crc32c;
use crate::wal::{HARD_STATE_LEN, HardState};

/// The name of the snapshot file in its generation directory.
pub const SNAPSHOT_FILE: &str = "snapshot.spsn";

/// The format version of the snapshot file.
pub const SNAPSHOT_VERSION: u32 = 1;

/// The name of the Raft configuration state file sealed alongside a generation snapshot.
pub const CONF_STATE_FILE: &str = "conf_state.spcs";

/// The format version of `conf_state.spcs`.
pub const CONF_STATE_VERSION: u32 = 1;

const MAGIC: [u8; 4] = *b"SPSN";
const CONF_MAGIC: [u8; 4] = *b"SPCS";
const FIXED_LEN: usize = 96;
/// The longest path of a segment a snapshot names.
const MAX_PATH: usize = 4096;
/// Maximum number of Raft member IDs per list in a serialized `SnapshotConfState`.
const MAX_CONF_MEMBERS: usize = 4096;

/// Canonical Raft membership configuration (`ConfState`) carried in snapshot transfers and sealed
/// into `gen-<n>/conf_state.spcs` as part of the single atomic generation tuple (`D7.1-19`,
/// `D7.1-26`). Kept independent of `raft-rs` so `sp-storage` stays free of consensus crate edges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapshotConfState {
    pub voters: Vec<u64>,
    pub learners: Vec<u64>,
    pub voters_outgoing: Vec<u64>,
    pub learners_next: Vec<u64>,
    pub auto_leave: bool,
}

impl SnapshotConfState {
    /// Returns true iff `raft_id` appears in `voters`, `learners`, or `voters_outgoing` (matching
    /// `raft-rs`'s `Raft::restore` local-membership guard).
    pub fn contains_member(&self, raft_id: u64) -> bool {
        self.voters.contains(&raft_id)
            || self.learners.contains(&raft_id)
            || self.voters_outgoing.contains(&raft_id)
    }

    /// Returns true iff no voting members exist in this configuration.
    pub fn is_empty(&self) -> bool {
        self.voters.is_empty() && self.voters_outgoing.is_empty()
    }

    /// Encodes `SnapshotConfState` canonically (`"SPCS"` v1 + trailing CRC-32C).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&CONF_MAGIC);
        w.u32(CONF_STATE_VERSION);
        w.u8(u8::from(self.auto_leave));
        w.raw(&[0u8; 3]);
        for list in [
            &self.voters,
            &self.learners,
            &self.voters_outgoing,
            &self.learners_next,
        ] {
            w.u32(count(list.len()));
            for &id in list {
                w.u64(id);
            }
        }
        let crc = crc32c(&w.0);
        w.u32(crc);
        w.0
    }

    /// Decodes `"SPCS"` v1 with strict bounds, nonzero member IDs, reserved-zero and CRC-32C checks.
    pub fn decode(bytes: &[u8]) -> Result<SnapshotConfState, Fault> {
        // Header (12) + 4 counts (16) + CRC (4) = 32 bytes minimum.
        if bytes.len() < 32 {
            return Err(corrupt());
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want_crc = u32::from_le_bytes(tail.try_into().map_err(|_| corrupt())?);
        if crc32c(body) != want_crc {
            return Err(corrupt());
        }
        let mut r = Reader::new(body);
        if r.array::<4>()? != CONF_MAGIC || r.u32()? != CONF_STATE_VERSION {
            return Err(corrupt());
        }
        let auto_leave = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(corrupt()),
        };
        if r.array::<3>()? != [0u8; 3] {
            return Err(corrupt());
        }
        let mut read_list = || -> Result<Vec<u64>, Fault> {
            let n = r.u32()? as usize;
            if n > MAX_CONF_MEMBERS || n.saturating_mul(8) > r.left() {
                return Err(corrupt());
            }
            let mut out = Vec::with_capacity(n);
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..n {
                let id = r.u64()?;
                if id == 0 || !seen.insert(id) {
                    return Err(corrupt());
                }
                out.push(id);
            }
            Ok(out)
        };
        let voters = read_list()?;
        let learners = read_list()?;
        let voters_outgoing = read_list()?;
        let learners_next = read_list()?;
        if r.left() != 0 {
            return Err(corrupt());
        }
        Ok(SnapshotConfState {
            voters,
            learners,
            voters_outgoing,
            learners_next,
            auto_leave,
        })
    }
}

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// The entries of a table come in strictly ascending key order, as the store writes them (the format says the tables
/// are sorted): a file that repeats a key or lists one out of order is not one this store wrote.
fn ascending<K: Ord + Copy>(last: &mut Option<K>, key: K) -> Result<(), Fault> {
    if last.is_some_and(|before| before >= key) {
        return Err(corrupt());
    }
    *last = Some(key);
    Ok(())
}

/// A retained segment the snapshot names: where it is and what it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotSegment {
    /// The path relative to the domain directory (`gen-<n>/<file>`).
    pub path: String,
    pub rows: u64,
    pub first_index: u64,
    pub last_index: u64,
}

/// The state a file generation starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationSnapshot {
    pub group: Id,
    /// The file generation of the WAL and the metadata database the snapshot starts.
    pub file_generation: u64,
    /// The entry the new WAL starts after, and its term.
    pub base_index: u64,
    pub base_term: u64,
    /// The hard state at the cut, carried into the new WAL's frontier.
    pub hard_state: HardState,
    pub receipts: Vec<(ReceiptKey, Receipt)>,
    pub denies: Vec<(DenyKey, Deny)>,
    pub tombstones: Vec<(TombstoneKey, Tombstone)>,
    pub org_epochs: Vec<(Id, OrgEpoch)>,
    pub segments: Vec<SnapshotSegment>,
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl GenerationSnapshot {
    /// The bytes of the snapshot file (format version 1). The tables are written in key order, so the same state is
    /// the same bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut receipts: Vec<_> = self
            .receipts
            .iter()
            .map(|(key, value)| (key.encode(), value.encode()))
            .collect();
        receipts.sort_unstable();
        let mut denies: Vec<_> = self
            .denies
            .iter()
            .map(|(key, value)| (key.encode(), value.encode()))
            .collect();
        denies.sort_unstable();
        let mut tombstones: Vec<_> = self
            .tombstones
            .iter()
            .map(|(key, value)| (key.encode(), value.encode()))
            .collect();
        tombstones.sort_unstable();
        let mut epochs: Vec<_> = self
            .org_epochs
            .iter()
            .map(|(org, value)| (*org.as_bytes(), value.encode()))
            .collect();
        epochs.sort_unstable();
        let mut segments = self.segments.clone();
        segments.sort_unstable_by(|a, b| a.path.cmp(&b.path));

        let mut w = Writer::default();
        w.raw(&MAGIC);
        w.u32(SNAPSHOT_VERSION);
        w.id(&self.group);
        w.u64(self.file_generation);
        w.u64(self.base_index);
        w.u64(self.base_term);
        w.raw(&self.hard_state.encode());
        w.u32(count(receipts.len()));
        w.u32(count(denies.len()));
        w.u32(count(tombstones.len()));
        w.u32(count(epochs.len()));
        w.u32(count(segments.len()));
        w.u32(0);
        debug_assert_eq!(w.0.len(), FIXED_LEN);
        for (key, value) in &receipts {
            w.raw(key);
            w.raw(value);
        }
        for (key, value) in &denies {
            w.raw(key);
            w.raw(value);
        }
        for (key, value) in &tombstones {
            w.raw(key);
            w.raw(value);
        }
        for (key, value) in &epochs {
            w.raw(key);
            w.raw(value);
        }
        for segment in &segments {
            w.u16(u16::try_from(segment.path.len()).unwrap_or(u16::MAX));
            w.raw(segment.path.as_bytes());
            w.u64(segment.rows);
            w.u64(segment.first_index);
            w.u64(segment.last_index);
        }
        let checksum = crc32c(&w.0);
        w.u32(checksum);
        w.0
    }

    /// The snapshot a file holds; `corrupt` for anything that is not exactly one snapshot of this format.
    pub fn decode(bytes: &[u8]) -> Result<GenerationSnapshot, Fault> {
        if bytes.len() < FIXED_LEN + 4 {
            return Err(corrupt());
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        if crc32c(body) != u32::from_le_bytes(tail.try_into().map_err(|_| corrupt())?) {
            return Err(corrupt());
        }
        let mut r = Reader::new(body);
        if r.array::<4>()? != MAGIC || r.u32()? != SNAPSHOT_VERSION {
            return Err(corrupt());
        }
        let group = r.id()?;
        let file_generation = r.u64()?;
        let base_index = r.u64()?;
        let base_term = r.u64()?;
        let hard_state = HardState::decode(r.raw(HARD_STATE_LEN)?).ok_or_else(corrupt)?;
        let counts = [r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?];
        if r.u32()? != 0 {
            return Err(corrupt());
        }
        // each count is bounded by the bytes the file has left before anything is allocated for it
        let widths = [
            RECEIPT_KEY_LEN + RECEIPT_LEN,
            DENY_KEY_LEN + DENY_LEN,
            TOMBSTONE_KEY_LEN + TOMBSTONE_LEN,
            ORG_EPOCH_KEY_LEN + ORG_EPOCH_LEN,
            2 + 24,
        ];
        let mut needed = 0usize;
        for (n, width) in counts.iter().zip(widths) {
            needed = needed
                .checked_add((*n as usize).checked_mul(width).ok_or_else(corrupt)?)
                .ok_or_else(corrupt)?;
        }
        if needed > r.left() {
            return Err(corrupt());
        }
        let mut receipts = Vec::with_capacity(counts[0] as usize);
        let mut last = None;
        for _ in 0..counts[0] {
            let raw = r.array::<RECEIPT_KEY_LEN>()?;
            ascending(&mut last, raw)?;
            let key = ReceiptKey::decode(&raw).map_err(|_| corrupt())?;
            let value = Receipt::decode(&r.array::<RECEIPT_LEN>()?).map_err(|_| corrupt())?;
            receipts.push((key, value));
        }
        let mut denies = Vec::with_capacity(counts[1] as usize);
        let mut last = None;
        for _ in 0..counts[1] {
            let raw = r.array::<DENY_KEY_LEN>()?;
            ascending(&mut last, raw)?;
            let key = DenyKey::decode(&raw).map_err(|_| corrupt())?;
            denies.push((key, Deny::decode(&r.array::<DENY_LEN>()?)));
        }
        let mut tombstones = Vec::with_capacity(counts[2] as usize);
        let mut last = None;
        for _ in 0..counts[2] {
            let raw = r.array::<TOMBSTONE_KEY_LEN>()?;
            ascending(&mut last, raw)?;
            let key = TombstoneKey::decode(&raw).map_err(|_| corrupt())?;
            tombstones.push((key, Tombstone::decode(&r.array::<TOMBSTONE_LEN>()?)));
        }
        let mut org_epochs = Vec::with_capacity(counts[3] as usize);
        let mut last = None;
        for _ in 0..counts[3] {
            let org = r.id()?;
            ascending(&mut last, *org.as_bytes())?;
            org_epochs.push((org, OrgEpoch::decode(&r.array::<ORG_EPOCH_LEN>()?)));
        }
        let mut segments = Vec::with_capacity(counts[4] as usize);
        for _ in 0..counts[4] {
            let len = usize::from(r.u16()?);
            if len > MAX_PATH {
                return Err(corrupt());
            }
            let path = String::from_utf8(r.raw(len)?.to_vec()).map_err(|_| corrupt())?;
            if segments
                .last()
                .is_some_and(|before: &SnapshotSegment| before.path >= path)
            {
                return Err(corrupt());
            }
            segments.push(SnapshotSegment {
                path,
                rows: r.u64()?,
                first_index: r.u64()?,
                last_index: r.u64()?,
            });
        }
        if r.left() != 0 {
            return Err(corrupt());
        }
        Ok(GenerationSnapshot {
            group,
            file_generation,
            base_index,
            base_term,
            hard_state,
            receipts,
            denies,
            tombstones,
            org_epochs,
            segments,
        })
    }

    /// Writes the metadata this snapshot stands for into the empty database `store`, in one transaction: the receipts,
    /// the deny fences, the tombstones, the organizations' epochs and the applied cut (the base). The new database of an
    /// erasure and the metadata an open rebuilds from the snapshot (ruling R-22) are made by this one function.
    pub fn restore<M, C>(&self, store: &mut MetaStore<M, C>) -> Result<(), Fault>
    where
        M: sp_durablefs::Member + Send + 'static,
        M::File: Send + 'static,
        C: sp_durablefs::CrashPoints,
    {
        store.commit(|tx| {
            for (key, value) in &self.receipts {
                tx.put_receipt(key, value)?;
            }
            for (key, value) in &self.denies {
                tx.put_deny(key, value)?;
            }
            for (key, value) in &self.tombstones {
                tx.put_tombstone(key, value)?;
            }
            for (org, value) in &self.org_epochs {
                tx.put_org_epoch(org, value)?;
            }
            tx.set_applied(
                &self.group,
                Applied {
                    index: self.base_index,
                    term: self.base_term,
                    generation: self.file_generation,
                },
            )?;
            Ok(())
        })
    }
}
