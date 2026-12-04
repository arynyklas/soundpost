//! Off-owner-loop snapshot pinning, derivation, and chunk streaming (Task 2.13; obligations
//! `D7.1-28`, `C05-5`, `D7.1-26`).
//!
//! # Off-owner derivation (`D7.1-28`)
//!
//! 1. [`MetaSide::capture_snapshot_pin`] runs briefly on the owner: it verifies
//!    `cut <= self.applied`, captures an MVCC read-only [`crate::meta::Snapshot`] (which never
//!    blocks subsequent writes, cuts, or reads), records the live sealed `.seg` paths and any
//!    unsealed window rows up to `cut`, and acquires a [`SnapshotPinGuard`] in
//!    [`SnapshotPinTracker`].
//! 2. [`CapturedCut::build_plan`] runs completely **off the owner loop**: it reads metadata tables
//!    from the pinned MVCC snapshot, reads and verifies sealed segment files (plus seals any
//!    unsealed rows `<= cut` in memory), verifies no derived receipt, fence, or segment row
//!    exceeds `cut`, and produces a [`PinnedSnapshotPlan`] whose [`SnapshotPinGuard`] releases
//!    automatically on drop, cancellation, or error.
//! 3. [`PinnedSnapshotPlan::into_chunks`] slices the canonical manifest and every sealed segment
//!    into bounded, CRC-32C-verified [`SnapshotChunk`] frames for out-of-band streaming over
//!    `peer-v1` `ChannelLane::Snapshot`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use sp_durablefs::{DomainDisk, DurableDisk, Member, read_file};
use sp_model::{Cause, Fault, Id, sha256};

use crate::cut;
use crate::deny::DenySet;
use crate::entry::decode_batch;
use crate::erase::ErasePredicate;
use crate::erase_guard::EraseGuard;
use crate::meta::Snapshot as MetaSnapshot;
use crate::reservation::ReservationSnapshot;
use crate::residual::FileClass;
use crate::segment::{self, Segment, SegmentKey, day_of};
use crate::snapshot::SnapshotConfState;
use crate::snapshot_install::{
    MAX_SNAPSHOT_CHUNK_PAYLOAD, REQUIRED_TABLES_MASK, SnapshotChunk, SnapshotChunkKind,
    SnapshotManifestPayload, SnapshotSegmentDescriptor, SnapshotTransferId, TABLE_DENY_EPOCH,
    TABLE_RESERVATIONS,
};
use crate::store::{MetaSide, read_fault, wal_child, wal_fault};
use crate::wal::{HardState, WalReader};
use crate::window::Row;

/// Default payload chunk size for out-of-band snapshot transfers (256 KiB).
pub const DEFAULT_SNAPSHOT_CHUNK_SIZE: usize = 256 * 1024;

#[derive(Default)]
struct PinState {
    next_id: u64,
    active: BTreeMap<u64, BTreeSet<String>>,
}

/// Shared tracker of live snapshot file pins on a group or node (`D7.1-28`).
#[derive(Clone, Default)]
pub struct SnapshotPinTracker {
    inner: Arc<Mutex<PinState>>,
}

impl SnapshotPinTracker {
    pub fn new() -> SnapshotPinTracker {
        SnapshotPinTracker::default()
    }

    /// Registers a pin over `paths`; dropping the returned [`SnapshotPinGuard`] releases it.
    pub fn pin(&self, paths: BTreeSet<String>) -> SnapshotPinGuard {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        st.next_id = st.next_id.saturating_add(1);
        let id = st.next_id;
        st.active.insert(id, paths);
        SnapshotPinGuard {
            id,
            tracker: self.clone(),
        }
    }

    /// Number of currently active snapshot pins.
    pub fn active_pins(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active
            .len()
    }

    /// Returns true if `path` is currently pinned by any active snapshot derivation/transfer.
    pub fn is_pinned(&self, path: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active
            .values()
            .any(|set| set.contains(path))
    }

    fn release(&self, id: u64) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        st.active.remove(&id);
    }
}

impl EraseGuard for SnapshotPinTracker {
    fn veto(&self, path: &str, _class: FileClass) -> Option<String> {
        if self.is_pinned(path) {
            Some("snapshot-pin".to_owned())
        } else {
            None
        }
    }
}

/// RAII guard releasing a snapshot pin when dropped (on completion, cancellation, or error).
pub struct SnapshotPinGuard {
    id: u64,
    tracker: SnapshotPinTracker,
}

impl Drop for SnapshotPinGuard {
    fn drop(&mut self) {
        self.tracker.release(self.id);
    }
}

/// Errors returned while capturing a snapshot pin or deriving/chunking a snapshot plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotBuildError {
    /// Requested cut or derived record exceeds the captured applied cut (`D7.1-28`).
    BeyondCapturedCut { captured: u64, found: u64 },
    /// Empty or invalid `ConfState`.
    InvalidConfState,
    /// Invalid chunk size (must be `1..=MAX_SNAPSHOT_CHUNK_PAYLOAD`).
    InvalidChunkSize(usize),
    /// Injected fault during off-owner derivation (tests pin release on failure).
    InjectedFault,
    /// Underlying storage fault.
    Fault(Fault),
}

impl fmt::Display for SnapshotBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeyondCapturedCut { captured, found } => {
                write!(
                    f,
                    "derived state at index {found} exceeds captured applied cut {captured}"
                )
            }
            Self::InvalidConfState => write!(f, "snapshot ConfState must not be empty"),
            Self::InvalidChunkSize(n) => {
                write!(
                    f,
                    "invalid snapshot chunk size {n} (must be 1..={MAX_SNAPSHOT_CHUNK_PAYLOAD})"
                )
            }
            Self::InjectedFault => write!(f, "injected snapshot derivation failure"),
            Self::Fault(fault) => write!(f, "storage fault during snapshot build: {fault:?}"),
        }
    }
}

impl std::error::Error for SnapshotBuildError {}

impl From<Fault> for SnapshotBuildError {
    fn from(fault: Fault) -> Self {
        SnapshotBuildError::Fault(fault)
    }
}

/// Captured immutable snapshot inputs pinned briefly on the owner so [`CapturedCut::build_plan`]
/// runs completely off the owner loop (`D7.1-28`).
pub struct CapturedCut<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    group: Id,
    cut: u64,
    cut_term: u64,
    leader_term: u64,
    deny_epoch: u64,
    filter: Option<ErasePredicate>,
    hard_state: HardState,
    conf_state: SnapshotConfState,
    meta_snapshot: MetaSnapshot<DomainDisk<X>>,
    disk: DomainDisk<X>,
    reader: WalReader<DomainDisk<X>>,
    sealed_segment_paths: Vec<String>,
    unsealed_rows: Vec<Row>,
    pin: SnapshotPinGuard,
}

/// One materialized sealed segment ready for chunking.
#[derive(Clone, Debug)]
pub struct PinnedSegment {
    pub descriptor: SnapshotSegmentDescriptor,
    pub bytes: Vec<u8>,
}

/// Verified, pinned snapshot plan ready for out-of-band chunked transfer.
pub struct PinnedSnapshotPlan {
    pub transfer_id: SnapshotTransferId,
    pub manifest: SnapshotManifestPayload,
    pub manifest_bytes: Vec<u8>,
    pub segments: Vec<PinnedSegment>,
    _pin: SnapshotPinGuard,
}

/// Disambiguates flat `.seg` filenames across multiple sender generations so the receiver gets
/// strictly unique flat filenames without any sender directory prefix (`C05-5`).
fn unique_flat_name(base: &str, used: &mut BTreeSet<String>) -> String {
    let flat = base.rsplit('/').next().unwrap_or(base);
    if used.insert(flat.to_owned()) {
        return flat.to_owned();
    }
    let stem = flat.strip_suffix(".seg").unwrap_or(flat);
    for seq in 1u64.. {
        let candidate = format!("{stem}-s{seq}.seg");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!("unbounded sequence")
}

impl<X: DurableDisk + Send + 'static> CapturedCut<X>
where
    X::File: Send + Sync + 'static,
{
    /// Derives the complete [`PinnedSnapshotPlan`] off the owner loop, verifying every metadata
    /// table and sealed segment stays at or below the captured applied cut (`D7.1-28`).
    pub fn build_plan(self, transfer_id: u64) -> Result<PinnedSnapshotPlan, SnapshotBuildError> {
        self.build_plan_with_fault(transfer_id, false)
    }

    /// Same as [`Self::build_plan`], with an optional deterministic failure injection after pin
    /// acquisition to verify pin release on failure (`D7.1-28`).
    pub fn build_plan_with_fault(
        self,
        transfer_id: u64,
        inject_failure: bool,
    ) -> Result<PinnedSnapshotPlan, SnapshotBuildError> {
        let CapturedCut {
            group,
            cut,
            cut_term,
            leader_term,
            deny_epoch,
            filter,
            hard_state,
            conf_state,
            meta_snapshot,
            mut disk,
            reader,
            sealed_segment_paths,
            unsealed_rows,
            pin,
        } = self;

        if inject_failure {
            // `pin` drops here, immediately releasing all pinned files!
            drop(pin);
            return Err(SnapshotBuildError::InjectedFault);
        }
        if transfer_id == 0 {
            drop(pin);
            return Err(SnapshotBuildError::Fault(Fault::from(Cause::Invalid(
                sp_model::InvalidReason::Batch,
            ))));
        }

        // 1. Read all required metadata tables from the pinned MVCC snapshot and enforce `<= cut`.
        let mut receipts = Vec::new();
        meta_snapshot.each_receipt(|k, v| receipts.push((k, v)))?;
        for (_, r) in &receipts {
            if r.cursor.index > cut {
                return Err(SnapshotBuildError::BeyondCapturedCut {
                    captured: cut,
                    found: r.cursor.index,
                });
            }
        }
        let mut denies = Vec::new();
        meta_snapshot.each_deny(|k, v| denies.push((k, v)))?;
        for (_, d) in &denies {
            if d.fence_index > cut {
                return Err(SnapshotBuildError::BeyondCapturedCut {
                    captured: cut,
                    found: d.fence_index,
                });
            }
        }
        let mut tombstones = Vec::new();
        meta_snapshot.each_tombstone(|k, v| tombstones.push((k, v)))?;
        for (_, t) in &tombstones {
            if t.fence_index > cut {
                return Err(SnapshotBuildError::BeyondCapturedCut {
                    captured: cut,
                    found: t.fence_index,
                });
            }
        }
        let mut org_epochs = Vec::new();
        meta_snapshot.each_org_epoch(|org, v| org_epochs.push((org, v)))?;
        for (_, e) in &org_epochs {
            if e.fence_index > cut {
                return Err(SnapshotBuildError::BeyondCapturedCut {
                    captured: cut,
                    found: e.fence_index,
                });
            }
        }

        let mut consumed = Vec::new();
        meta_snapshot.each_consumed_reservation(|r| consumed.push(r))?;
        for r in &consumed {
            if r.index > cut {
                return Err(SnapshotBuildError::BeyondCapturedCut {
                    captured: cut,
                    found: r.index,
                });
            }
        }
        let mut cancelled = Vec::new();
        meta_snapshot.each_cancel_fence(|r| cancelled.push(r))?;
        for r in &cancelled {
            if r.fence_index > cut {
                return Err(SnapshotBuildError::BeyondCapturedCut {
                    captured: cut,
                    found: r.fence_index,
                });
            }
        }
        let mut barriers = Vec::new();
        meta_snapshot.each_slot_barrier(|r| barriers.push(r))?;
        for r in &barriers {
            if r.barrier_index > cut {
                return Err(SnapshotBuildError::BeyondCapturedCut {
                    captured: cut,
                    found: r.barrier_index,
                });
            }
        }
        let effect_cursor = meta_snapshot.effect_cursor(&group)?;
        let (mut present_tables, reservation_snapshot) = if consumed.is_empty()
            && cancelled.is_empty()
            && barriers.is_empty()
            && effect_cursor == 0
        {
            (REQUIRED_TABLES_MASK, None)
        } else {
            (
                REQUIRED_TABLES_MASK | TABLE_RESERVATIONS,
                Some(ReservationSnapshot {
                    group,
                    cut,
                    effect_cursor,
                    consumed,
                    cancelled,
                    barriers,
                }),
            )
        };
        if deny_epoch > 0 {
            present_tables |= TABLE_DENY_EPOCH;
        }
        let active_deny = if deny_epoch > 0 || filter.is_some() {
            Some(DenySet::from_stored(&denies, &tombstones, &org_epochs))
        } else {
            None
        };
        let row_is_erased = |org: Id,
                             project: Id,
                             kind: sp_model::Signal,
                             time_ns: i64,
                             retain_until_ns: u64|
         -> bool {
            filter
                .as_ref()
                .is_some_and(|p| p.removes(org, project, kind, time_ns, retain_until_ns))
                || active_deny
                    .as_ref()
                    .is_some_and(|d| d.hides(org, project, kind, time_ns))
        };

        // 2. Read and validate every pinned sealed `.seg` file from disk (off owner loop).
        //    When in an erasure era (`deny_epoch > 0` or `filter.is_some()`), filter out matching
        //    rows so no post-erasure snapshot ever carries erased bytes (`O110-19`).
        let base = disk.root();
        let mut used_names = BTreeSet::new();
        let mut segments: Vec<PinnedSegment> = Vec::new();
        for rel_path in &sealed_segment_paths {
            let mut bytes = read_file(&mut disk, &base.join(rel_path)).map_err(read_fault)?;
            let mut seg = Segment::open(rel_path, &bytes)?;
            if seg.header.last_index > cut {
                return Err(SnapshotBuildError::BeyondCapturedCut {
                    captured: cut,
                    found: seg.header.last_index,
                });
            }
            if deny_epoch > 0 || filter.is_some() {
                let header = &seg.header;
                let may_touch = filter.as_ref().is_some_and(|p| {
                    header.org == p.org
                        && (p.expired_through_ns.is_some()
                            || p.deny.as_ref().is_some_and(|d| {
                                d.may_hide(
                                    header.org,
                                    header.project,
                                    header.kind,
                                    header.min_time_ns,
                                    header.max_time_ns,
                                )
                            }))
                }) || active_deny.as_ref().is_some_and(|d| {
                    d.may_hide(
                        header.org,
                        header.project,
                        header.kind,
                        header.min_time_ns,
                        header.max_time_ns,
                    )
                });
                if may_touch {
                    let (_, seg_rows) = segment::decode(&bytes)?;
                    let orig_len = seg_rows.len();
                    let kept: Vec<_> = seg_rows
                        .into_iter()
                        .filter(|row| {
                            !row_is_erased(
                                header.org,
                                header.project,
                                row.record.kind,
                                row.record.time_ns,
                                row.record.retain_until_ns,
                            )
                        })
                        .collect();
                    if kept.is_empty() {
                        continue;
                    }
                    if kept.len() != orig_len {
                        let key = SegmentKey {
                            org: header.org,
                            project: header.project,
                            kind: header.kind,
                            source_class: header.source_class,
                            policy_epoch: header.policy_epoch,
                            day: day_of(header.min_time_ns),
                        };
                        let encoding = segment::SegmentEncoding::from_code(header.encoding)
                            .unwrap_or(segment::SegmentEncoding::RowsV1);
                        bytes = segment::encode_with_encoding(&key, &kept, encoding)?;
                        seg = Segment::open(rel_path, &bytes)?;
                    }
                }
            }
            let flat_name = unique_flat_name(rel_path, &mut used_names);
            let digest = sha256(&bytes);
            segments.push(PinnedSegment {
                descriptor: SnapshotSegmentDescriptor {
                    name: flat_name,
                    len: bytes.len() as u64,
                    sha256: digest,
                    rows: seg.header.rows,
                    first_index: seg.header.first_index,
                    last_index: seg.header.last_index,
                },
                bytes,
            });
        }

        // 3. Seal any unsealed window rows `<= cut` in memory (filtering matching rows when in an
        //    erasure era, without mutating sender's live generation).
        if !unsealed_rows.is_empty() {
            let built = if deny_epoch > 0 || filter.is_some() {
                cut::build_kept(
                    0,
                    &unsealed_rows,
                    &mut |locator| {
                        let frame = reader.read_frame(locator).map_err(wal_fault)?;
                        decode_batch(&frame.payload)
                    },
                    &mut |row, record| {
                        !row_is_erased(
                            row.org,
                            row.project,
                            record.kind,
                            record.time_ns,
                            record.retain_until_ns,
                        )
                    },
                )?
            } else {
                cut::build(0, &unsealed_rows, &mut |locator| {
                    let frame = reader.read_frame(locator).map_err(wal_fault)?;
                    decode_batch(&frame.payload)
                })?
            };
            for file in built {
                if file.segment.header.last_index > cut {
                    return Err(SnapshotBuildError::BeyondCapturedCut {
                        captured: cut,
                        found: file.segment.header.last_index,
                    });
                }
                let flat_name = unique_flat_name(&file.name, &mut used_names);
                let digest = sha256(&file.bytes);
                segments.push(PinnedSegment {
                    descriptor: SnapshotSegmentDescriptor {
                        name: flat_name,
                        len: file.bytes.len() as u64,
                        sha256: digest,
                        rows: file.segment.header.rows,
                        first_index: file.segment.header.first_index,
                        last_index: file.segment.header.last_index,
                    },
                    bytes: file.bytes,
                });
            }
        }

        // Canonical deterministic ordering by flat segment name.
        segments.sort_by(|a, b| a.descriptor.name.cmp(&b.descriptor.name));

        let manifest = SnapshotManifestPayload {
            group,
            present_tables,
            applied_cut: Some((cut, cut_term)),
            hard_state,
            receipts: Some(receipts),
            denies: Some(denies),
            tombstones: Some(tombstones),
            org_epochs: Some(org_epochs),
            conf_state: Some(conf_state),
            reservation_snapshot,
            deny_epoch,
            segments: segments.iter().map(|s| s.descriptor.clone()).collect(),
        };
        let manifest_bytes = manifest.encode_raw();
        let digest = sha256(&manifest_bytes);

        Ok(PinnedSnapshotPlan {
            transfer_id: SnapshotTransferId {
                group,
                cut,
                term: leader_term,
                digest,
                id: transfer_id,
            },
            manifest,
            manifest_bytes,
            segments,
            _pin: pin,
        })
    }
}

impl PinnedSnapshotPlan {
    /// Total uncompressed bytes of manifest + all sealed segments.
    pub fn total_bytes(&self) -> u64 {
        let segs: u64 = self.segments.iter().map(|s| s.bytes.len() as u64).sum();
        segs.saturating_add(self.manifest_bytes.len() as u64)
    }

    /// Slices the manifest and every sealed segment into bounded, CRC-32C-verified
    /// [`SnapshotChunk`]s targeting `target_incarnation`.
    pub fn into_chunks(
        &self,
        chunk_size: usize,
        target_incarnation: u64,
    ) -> Result<Vec<SnapshotChunk>, SnapshotBuildError> {
        if chunk_size == 0 || chunk_size > MAX_SNAPSHOT_CHUNK_PAYLOAD {
            return Err(SnapshotBuildError::InvalidChunkSize(chunk_size));
        }
        let mut raw_parts: Vec<(SnapshotChunkKind, Vec<u8>)> = Vec::new();
        for slice in self.manifest_bytes.chunks(chunk_size) {
            raw_parts.push((SnapshotChunkKind::Manifest, slice.to_vec()));
        }
        for (seg_idx, seg) in self.segments.iter().enumerate() {
            let mut offset = 0u64;
            for slice in seg.bytes.chunks(chunk_size) {
                raw_parts.push((
                    SnapshotChunkKind::SegmentData {
                        segment_index: seg_idx as u32,
                        offset,
                    },
                    slice.to_vec(),
                ));
                offset = offset.saturating_add(slice.len() as u64);
            }
        }
        let total_chunks = u32::try_from(raw_parts.len())
            .map_err(|_| SnapshotBuildError::Fault(Fault::from(Cause::TooLarge)))?;
        let chunks = raw_parts
            .into_iter()
            .enumerate()
            .map(|(i, (kind, payload))| SnapshotChunk {
                transfer_id: self.transfer_id,
                target_incarnation,
                chunk_index: i as u32,
                total_chunks,
                kind,
                payload,
            })
            .collect();
        Ok(chunks)
    }
}

impl<X: DurableDisk + Send + 'static> MetaSide<X>
where
    X::File: Send + Sync + 'static,
{
    /// Briefly pins the applied cut `cut` and its immutable sealed files on the owner loop,
    /// returning a [`CapturedCut`] that derives the snapshot completely off the owner loop
    /// (`D7.1-28`). Refuses any `cut` that disagrees with `self.applied` without leaking a pin,
    /// clamps `hard_state.commit` to `cut` so the receiver WAL never seeds a commit beyond its
    /// base index, and pins both sealed `.seg` files and WAL segments referenced by unsealed rows.
    pub fn capture_snapshot_pin(
        &mut self,
        cut: u64,
        leader_term: u64,
        hard_state: HardState,
        conf_state: SnapshotConfState,
        pins: SnapshotPinTracker,
    ) -> Result<CapturedCut<X>, SnapshotBuildError> {
        self.capture_snapshot_pin_filtered(cut, leader_term, hard_state, conf_state, pins, 0, None)
    }

    /// Like [`Self::capture_snapshot_pin`], stamping `deny_epoch` into the snapshot manifest and
    /// filtering out any rows matching `filter` or the active deny set so no post-erasure snapshot
    /// ever carries erased bytes (`O110-19`, `NoReintroductionAfterAck`).
    #[allow(clippy::too_many_arguments)]
    pub fn capture_snapshot_pin_filtered(
        &mut self,
        cut: u64,
        leader_term: u64,
        mut hard_state: HardState,
        conf_state: SnapshotConfState,
        pins: SnapshotPinTracker,
        deny_epoch: u64,
        filter: Option<ErasePredicate>,
    ) -> Result<CapturedCut<X>, SnapshotBuildError> {
        if cut > self.applied {
            return Err(SnapshotBuildError::BeyondCapturedCut {
                captured: self.applied,
                found: cut,
            });
        }
        if cut < self.applied {
            return Err(SnapshotBuildError::BeyondCapturedCut {
                captured: cut,
                found: self.applied,
            });
        }
        if conf_state.is_empty() {
            return Err(SnapshotBuildError::InvalidConfState);
        }
        self.ensure_store()?;
        let meta_snapshot = self
            .store
            .as_ref()
            .ok_or_else(|| Fault::from(Cause::Closing))?
            .snapshot()?;
        let cut_term = if cut == 0 {
            0
        } else {
            meta_snapshot
                .applied(&self.group)?
                .map_or(leader_term, |a| a.term)
        };
        let target_term = hard_state.term.max(cut_term).max(leader_term);
        if target_term > hard_state.term {
            hard_state.term = target_term;
            hard_state.vote = 0;
        }
        hard_state.commit = cut;

        let sealed_segment_paths: Vec<String> = self
            .root
            .live_paths()
            .map(|lp| {
                lp.sealed
                    .into_iter()
                    .filter(|p| p.ends_with(".seg"))
                    .collect()
            })
            .unwrap_or_default();
        let unsealed_rows: Vec<Row> = self
            .unsealed
            .iter()
            .filter(|r| r.index <= cut)
            .cloned()
            .collect();
        let mut pinned_set: BTreeSet<String> = sealed_segment_paths.iter().cloned().collect();
        for row in &unsealed_rows {
            let wal_dir = wal_child(row.locator.generation);
            pinned_set.insert(format!("{wal_dir}/seg-{:020}", row.locator.segment));
        }
        let pin = pins.pin(pinned_set);

        Ok(CapturedCut {
            group: self.group,
            cut,
            cut_term,
            leader_term,
            deny_epoch,
            filter,
            hard_state,
            conf_state,
            meta_snapshot,
            disk: self.disk.clone(),
            reader: self.reader.fork(),
            sealed_segment_paths,
            unsealed_rows,
            pin,
        })
    }
}
