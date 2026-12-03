//! Erasure by file generations (design section 12, contract C12, decision D110; Task 1.8; rows `O110-1` to `O110-4`,
//! `D12-5`, `D12-6`, `D12-12`, `D7.1-11`, `I-meta-16`, `O42-1`).
//!
//! A deny (a committed fence, [`crate::deny`]) makes the erased rows invisible at once. **Physical removal** works on
//! whole files, never in place (a replicated entry is not rewritten): the group builds the next **file generation**
//! (a new WAL that starts after a cut, a new metadata database, new sealed segments that hold the rows that stay and a
//! snapshot that says what the generation starts from), publishes it by one compare-and-swap of the generation root and
//! then removes the files it superseded once nothing holds them.
//!
//! # The steps of an erasure (one group, [`MetaSide::erase`])
//!
//! The owner of the group has **stopped admission** and waited until nothing is in flight (every proposed entry is
//! released, no cohort is being applied, no cut is running, the WAL has nothing queued): the group is *quiet*, so the
//! applied cut `L` is the certified last entry and covers every payload-bearing entry of the WAL, rejected ones
//! included.
//!
//! 1. The tables of the metadata that outlive the rows (the receipts with their deadlines, the deny fences, the
//!    tombstones and the organizations' epochs) are read from the metadata database.
//! 2. The rows of the window (applied since the last cut: still only in the WAL) are written into segments, **minus
//!    the rows the predicate removes**; every sealed segment that holds a row the predicate removes is rewritten
//!    without it (or dropped when nothing is left); the others stay as they are.
//! 3. The snapshot (cut, hard state, the tables above, the segments of the generation) and the new segments are staged
//!    in the next generation directory and read back (`snapshot_sealed`).
//! 4. The new WAL is created empty in its own directory, its frontier seeded with the cut and the hard state the old
//!    WAL certified; the old metadata database is closed (a write domain has one) and the new one is made from the
//!    snapshot ([`crate::snapshot::GenerationSnapshot::restore`]) (`generation_staged`).
//! 5. The generation root is committed by compare-and-swap against the live generation, naming the new WAL and the new
//!    database as its mutable files and removing the superseded sealed files (`root_committed`). Nothing before this
//!    step changed what an open serves: a crash earlier leaves the old generation live and the staged files unpublished
//!    (the next erasure discards them); a crash later leaves the new one, with the old files still on disk.
//! 6. The sealed files of the new generation are verified against the digests the root recorded (a mismatch latches the
//!    domain; a read refused for want of a descriptor is repeated after a doubling pause for as long as the caller's
//!    context allows, and when it ends first the committed erasure is kept and the answer is the retryable refusal,
//!    ruling R-39; the owner of the group then finishes it itself, with no caller: its background retry repeats the
//!    read-back after a pause that doubles up to a bound and resumes admission when it passes, so a caller that never
//!    asks again cannot leave the group stopped), the new files are installed in the group and the readers of the old
//!    generation are retired.
//!
//! Admission resumes (the owner publishes the new view), and then the **reclamation** ([`MetaSide::reclaim`]) removes
//! every superseded file of the domain: after the readers of the old generation closed their handles (cancellable,
//! bounded leases; a read that still holds one keeps the file, and the report says so) and unless a guard vetoed it.
//! What is superseded comes from the domain's own inventory, so a rerun after any crash finishes the removal.
//!
//! # What an erasure does not guarantee (row `O42-1`)
//!
//! Removing a file frees its blocks; their content may stay on the medium until the file system reuses them, a
//! remapped sector can keep a copy, and a backup or snapshot taken before the deletion holds the data until it
//! expires. The report names both limits ([`NOT_GUARANTEED`]) and never claims those copies are erased.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use sp_durablefs::{
    CURRENT_FILE, CrashPoints, DomainDisk, DurableDisk, Error as RootError, MANIFEST_FILE, Member,
    Publication, UNCERTAIN_FILE, VERIFIED_FILE, read_file, sealed_path,
};
use sp_model::{Cause, Fault, Id, Payload, RouteSlot, Signal};
use sp_sim::{Disk, DiskError};

use crate::cut::{self, Built};
use crate::deny::DenySet;
use crate::entry::{ErasureModePredicate, decode_batch};
use crate::erase_guard::EraseGuard;
use crate::meta::MetaStore;
use crate::reservation::{RESERVATION_SNAPSHOT_FILE, ReservationSnapshot};
use crate::residual::{FileClass, HeldReason, ResidualFile};
use crate::segment::{self, Segment, SegmentKey, SegmentSet, day_of, file_name, index_key};
use crate::snapshot::{CONF_STATE_FILE, GenerationSnapshot, SNAPSHOT_FILE, SnapshotSegment};
use crate::store::{
    MetaSide, Retired, SharedCrash, StoreSource, TERM, clear_child, disk_fault, meta_child,
    meta_fault, mutable_files, read_fault, root_fault, wal_child, wal_fault, wal_group_of,
    write_fault,
};
use crate::wal::{GroupConfig, HardState, Proven, RETAINED_FILE, WalIo, WalReader};

/// What the report says an erasure cannot guarantee (row `O42-1`).
pub const NOT_GUARANTEED: &[&str] = &[
    "the freed blocks of the files that were rewritten or removed keep their content on the medium until the file system reuses them, and a remapped sector may keep a copy",
    "backups and snapshots taken before the deletion hold the data until they expire",
];

/// The healthy cleanup target (decision D110): superseded files are gone within 24 hours.
pub const CLEANUP_TARGET_NS: u64 = 24 * 3600 * 1_000_000_000;

/// What an erasure removes: rows of one organization.
#[derive(Clone, Debug)]
pub struct ErasePredicate {
    /// The organization whose rows go (the capability's).
    pub org: Id,
    /// The rows a published deny set hides (a retired project, a denied range).
    pub deny: Option<Arc<DenySet>>,
    /// The rows whose retention deadline is at or before this wall time, in nanoseconds.
    pub expired_through_ns: Option<u64>,
}

impl ErasePredicate {
    /// Builds a Phase 2 [`ErasePredicate`] from an explicit deletion mode (`retire_org`,
    /// `retire_project`, or `historical_range`). Entity-mode predicates (Phase 5, row `O110-20`)
    /// are refused with typed non-retryable [`Cause::Unsupported`] (D112 PR-12, `D6-18`).
    pub fn from_mode(mode: &ErasureModePredicate) -> Result<ErasePredicate, Fault> {
        let deny = DenySet::from_phase2_mode(mode)?;
        Ok(ErasePredicate {
            org: mode.org(),
            deny: Some(Arc::new(deny)),
            expired_through_ns: None,
        })
    }

    /// Whether the record of `kind` at `time_ns` of `project` with this retention deadline is removed.
    pub fn removes(
        &self,
        org: Id,
        project: Id,
        kind: Signal,
        time_ns: i64,
        retain_until_ns: u64,
    ) -> bool {
        org == self.org
            && (self
                .expired_through_ns
                .is_some_and(|now| retain_until_ns <= now)
                || self
                    .deny
                    .as_ref()
                    .is_some_and(|deny| deny.hides(org, project, kind, time_ns)))
    }
}

/// What one group's erasure did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotErasure {
    pub slot: RouteSlot,
    /// The file generations before and after (the WAL and the metadata database of each).
    pub from_file_generation: u64,
    pub to_file_generation: u64,
    /// The root generation that published the new files.
    pub generation: u64,
    /// The cut the new WAL starts after: every entry up to it is in the segments or erased.
    pub cut: u64,
    /// The rows removed (from the window and from the sealed segments).
    pub rows_erased: u64,
    /// Sealed segments left as they were, rewritten without a removed row, dropped (nothing left) and written from the
    /// window.
    pub segments_kept: usize,
    pub segments_rewritten: usize,
    pub segments_dropped: usize,
    pub segments_written: usize,
}

/// What an erasure reports (design section 12; rows `O110-4`, `O42-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EraseReport {
    pub slots: Vec<SlotErasure>,
    pub rows_erased: u64,
    /// The superseded files removed by this call.
    pub files_removed: usize,
    /// The superseded files still there, each with why (a lease, a guard).
    pub held: Vec<ResidualFile>,
    /// Physical cleanup is complete: no superseded file is held and none is left.
    pub complete: bool,
    /// How long the reclamation took on the injected clock (the cleanup target is [`CLEANUP_TARGET_NS`]).
    pub cleanup_ns: u64,
    /// What the report does not claim: always [`NOT_GUARANTEED`].
    pub not_guaranteed: &'static [&'static str],
}

impl EraseReport {
    pub(crate) fn new(
        slots: Vec<SlotErasure>,
        removed: usize,
        held: Vec<ResidualFile>,
        cleanup_ns: u64,
    ) -> EraseReport {
        EraseReport {
            rows_erased: slots.iter().map(|s| s.rows_erased).sum(),
            slots,
            files_removed: removed,
            complete: held.is_empty(),
            held,
            cleanup_ns,
            not_guaranteed: NOT_GUARANTEED,
        }
    }

    /// Whether the cleanup took no longer than the healthy target.
    pub fn within_cleanup_target(&self) -> bool {
        self.cleanup_ns <= CLEANUP_TARGET_NS
    }
}

/// What a reclamation did to the superseded files of one domain.
#[derive(Debug, Default)]
pub struct Reclaimed {
    pub removed: Vec<ResidualFile>,
    pub held: Vec<ResidualFile>,
}

/// What an erasure installed: the new files of a group, for its owner to take over.
pub struct Installed<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    /// The proven state of the new, empty WAL (its base is the cut).
    pub proven: Proven,
    /// The sealed segments of the new generation.
    pub segments: Arc<SegmentSet>,
    pub era: u64,
    /// The readers of the generation that was replaced.
    pub(crate) retired: Retired<X>,
    /// This is the erasure an earlier call committed and could not read back (see [`MetaSide::erase`]), finished now
    /// instead of the one this call asked for: the caller asks again.
    pub resumed: bool,
    pub erased: SlotErasure,
}

/// The files of the next generation, staged and not yet published.
struct Staged<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    wal: WalIo<DomainDisk<X>, SharedCrash>,
    proven: Proven,
    store: MetaStore<DomainDisk<X>, SharedCrash>,
    meta_reader: WalReader<DomainDisk<X>>,
    source_reader: WalReader<DomainDisk<X>>,
}

/// An erasure whose generation the root published (the commit stands) and that is not installed yet: its read-back of
/// the live generation was refused for resources until the caller's context ended. Everything the installation needs is
/// here, so the owner's own retry, or the next erasure of the group, finishes it (see [`MetaSide::finish_pending`]).
pub(crate) struct PendingInstall<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    /// The root generation the commit published, and the sealed files it must name and must no longer name.
    generation: u64,
    expected: BTreeSet<String>,
    removed_paths: Vec<String>,
    /// The file generation of the new WAL and metadata database, and the cut the new WAL starts after.
    file_generation: u64,
    cut: u64,
    snapshot_path: String,
    reservation_snapshot_path: Option<String>,
    /// The keys of the metric samples the erasure dropped from the apply state.
    dropped_samples: Vec<Vec<u8>>,
    /// The sealed segments of the new generation.
    segments: Vec<Arc<Segment>>,
    staged: Staged<X>,
    erased: SlotErasure,
}

impl<X: DurableDisk + Send + 'static> PendingInstall<X>
where
    X::File: Send + Sync + 'static,
{
    pub(crate) fn close(self) -> Result<(), Fault> {
        drop(self.staged.wal.into_disk());
        self.staged.store.close()
    }
}

/// The number in a name of the form `<prefix><n>`.
fn number_of(name: &str, prefix: &str) -> Option<u64> {
    name.strip_prefix(prefix)?.parse().ok()
}

/// The file generation a child directory of the WAL or the metadata database names (`wal`, `wal-<n>`).
fn child_generation(name: &str, base: &str) -> Option<u64> {
    if name == base {
        return Some(1);
    }
    let n = number_of(name, &format!("{base}-"))?;
    (n > 1).then_some(n)
}

/// The length of the file at `path`, as far as it can be told: a file that cannot be opened for another reason than
/// resources has none (it is reported with length 0); a refusal for resources is the retryable refusal, never a length.
fn file_len<X: DurableDisk + Send + 'static>(
    disk: &mut DomainDisk<X>,
    path: &Path,
) -> Result<u64, Fault> {
    match disk.open(path) {
        Ok(file) => {
            let len = disk.len(file).unwrap_or(0);
            disk.close(file);
            Ok(len)
        }
        Err(e @ DiskError::Exhausted) => Err(read_fault(e)),
        Err(_) => Ok(0),
    }
}

impl<X> MetaSide<X>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    /// Removes what an unfinished cut or erasure staged for a generation that was never published (a `gen-<n>`
    /// directory and a `root-<n>` newer than the live generation): the files are unreferenced, and a stage of the same
    /// number would collide with them.
    pub(crate) fn discard_unpublished(&mut self) -> Result<(), Fault> {
        let disk = self.disk.clone();
        let base = disk.root();
        let mut numbers = BTreeSet::new();
        for name in disk.list(&base).map_err(disk_fault)? {
            numbers.extend(number_of(&name, "root-"));
        }
        for name in disk.list_other(&base).map_err(disk_fault)? {
            numbers.extend(number_of(&name, "gen-"));
        }
        for n in numbers.into_iter().filter(|n| *n > self.generation) {
            self.root.discard(n).map_err(root_fault)?;
        }
        Ok(())
    }

    /// Finishes the erasure a call committed and could not read back (see [`MetaSide::pending`]): the read-back is
    /// made again, and when it passes the generation is installed. The result says it is not the erasure asked for
    /// (`resumed`), whoever asked: the next erasure of the group, or the owner of the group itself when no caller is
    /// left (the engine's background retry). Answers the retryable refusal while the descriptor table is still full
    /// (the state stays pending), and latches only on a real mismatch.
    pub(crate) fn finish_pending(
        &mut self,
        wal: &mut WalIo<DomainDisk<X>, SharedCrash>,
        source: &StoreSource<X>,
        retry: &dyn Fn(u32) -> Result<(), Fault>,
    ) -> Result<Installed<X>, Fault> {
        let Some(pending) = self.pending.take() else {
            return Err(Fault::from(Cause::Untyped));
        };
        let mut installed = self.install(pending, wal, source, retry)?;
        installed.resumed = true;
        Ok(installed)
    }

    /// Erases, in a quiet group, what `predicate` names: builds the next file generation, publishes it and installs it
    /// (see the module documentation). `live` is the segment set of the published view, `hard_state` the hard state the
    /// old WAL certified and `certified` its last entry, which must be the applied cut. `check` is asked before each
    /// stage that can still be given up (the context of the caller); after the commit nothing can be, and `retry` is
    /// how long the read-back of the committed generation is repeated when it is refused for resources (see
    /// `install`).
    #[allow(clippy::too_many_arguments)]
    pub fn erase(
        &mut self,
        wal: &mut WalIo<DomainDisk<X>, SharedCrash>,
        source: &StoreSource<X>,
        live: &SegmentSet,
        hard_state: HardState,
        certified: u64,
        predicate: &ErasePredicate,
        check: &dyn Fn() -> Result<(), Fault>,
        retry: &dyn Fn(u32) -> Result<(), Fault>,
    ) -> Result<Installed<X>, Fault> {
        // an erasure that committed and could not read its generation back is finished first (see `install`)
        if self.pending.is_some() {
            return self.finish_pending(wal, source, retry);
        }
        self.ensure_store()?;
        if self.applied != certified {
            return Err(Fault::from(Cause::Untyped));
        }
        check()?;
        let cut = certified;
        let from_file_generation = self.wal_generation.max(self.meta_generation);
        let next = from_file_generation + 1;
        let (wal_dir, meta_dir) = (wal_child(next), meta_child(next));
        let mut disk = self.disk.clone();
        let base = disk.root();

        // what an unfinished attempt left was never published: it goes first
        self.discard_unpublished()?;
        clear_child(&mut disk, &wal_dir)?;
        clear_child(&mut disk, &meta_dir)?;
        let generation = self.root.next_generation().map_err(root_fault)?;

        // 1. what outlives the rows
        let (mut receipts, mut denies, mut tombstones, mut org_epochs) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut consumed, mut cancelled, mut barriers) = (Vec::new(), Vec::new(), Vec::new());
        let (applied_term, effect_cursor) = {
            let snapshot = self
                .store
                .as_ref()
                .ok_or_else(|| Fault::from(Cause::Closing))?
                .snapshot()?;
            snapshot.each_receipt(|key, value| receipts.push((key, value)))?;
            snapshot.each_deny(|key, value| denies.push((key, value)))?;
            snapshot.each_tombstone(|key, value| tombstones.push((key, value)))?;
            snapshot.each_org_epoch(|org, value| org_epochs.push((org, value)))?;
            snapshot.each_consumed_reservation(|rec| consumed.push(rec))?;
            snapshot.each_cancel_fence(|rec| cancelled.push(rec))?;
            snapshot.each_slot_barrier(|rec| barriers.push(rec))?;
            let term = snapshot.applied(&self.group)?.map_or(0, |a| a.term);
            let eff_cursor = snapshot.effect_cursor(&self.group)?;
            (term, eff_cursor)
        };
        let reservation_snapshot = if consumed.is_empty()
            && cancelled.is_empty()
            && barriers.is_empty()
            && effect_cursor == 0
        {
            None
        } else {
            Some(ReservationSnapshot {
                group: self.group,
                cut,
                effect_cursor,
                consumed,
                cancelled,
                barriers,
            })
        };
        let base_term = if cut == 0 {
            0
        } else if applied_term > 0 {
            applied_term
        } else {
            TERM
        };

        // 2a. the rows of the window, minus the erased ones (they are read from the WAL frames that carry them)
        let rows = self.unsealed.clone();
        let mut erased = 0u64;
        let mut dropped_samples: Vec<Vec<u8>> = Vec::new();
        let reader = &self.reader;
        let built = cut::build_kept(
            generation,
            &rows,
            &mut |locator| {
                let frame = reader.read_frame(locator).map_err(wal_fault)?;
                decode_batch(&frame.payload)
            },
            &mut |row, record| {
                if !predicate.removes(
                    row.org,
                    row.project,
                    record.kind,
                    record.time_ns,
                    record.retain_until_ns,
                ) {
                    return true;
                }
                erased += 1;
                if matches!(record.payload, Payload::Sample(_)) {
                    dropped_samples.push(index_key(
                        &row.org,
                        &row.project,
                        Signal::Metric,
                        &record.owner_key,
                        record.time_ns,
                    ));
                }
                false
            },
        )?;
        let segments_written = built.len();
        let mut names: BTreeSet<String> = built.iter().map(|file| file.name.clone()).collect();

        // 2b. the sealed segments: left alone, rewritten without the erased rows, or dropped
        let mut files: Vec<Built> = built;
        let mut kept: Vec<Arc<Segment>> = Vec::new();
        let mut removed_paths: Vec<String> = Vec::new();
        let (mut rewritten, mut dropped) = (0usize, 0usize);
        let mut loader = disk.clone();
        for segment in &live.segments {
            let header = &segment.header;
            let touched = header.org == predicate.org
                && (predicate.expired_through_ns.is_some()
                    || predicate.deny.as_ref().is_some_and(|deny| {
                        deny.may_hide(
                            header.org,
                            header.project,
                            header.kind,
                            header.min_time_ns,
                            header.max_time_ns,
                        )
                    }));
            if !touched {
                kept.push(segment.clone());
                continue;
            }
            check()?;
            let bytes = read_file(&mut loader, &base.join(&segment.path)).map_err(read_fault)?;
            let (_, rows) = segment::decode(&bytes)?;
            let (keep, gone): (Vec<_>, Vec<_>) = rows.into_iter().partition(|row| {
                !predicate.removes(
                    header.org,
                    header.project,
                    row.record.kind,
                    row.record.time_ns,
                    row.record.retain_until_ns,
                )
            });
            if gone.is_empty() {
                kept.push(segment.clone());
                continue;
            }
            erased += gone.len() as u64;
            for row in &gone {
                if matches!(row.record.payload, Payload::Sample(_)) {
                    dropped_samples.push(index_key(
                        &header.org,
                        &header.project,
                        Signal::Metric,
                        &row.record.owner_key,
                        row.record.time_ns,
                    ));
                }
            }
            removed_paths.push(segment.path.clone());
            if keep.is_empty() {
                dropped += 1;
                continue;
            }
            rewritten += 1;
            let key = SegmentKey {
                org: header.org,
                project: header.project,
                kind: header.kind,
                source_class: header.source_class,
                policy_epoch: header.policy_epoch,
                day: day_of(header.min_time_ns),
            };
            // a name no file of this generation has (the window's segments hold ordinal 0)
            let mut ordinal = 1;
            let name = loop {
                let name = file_name(&key, ordinal);
                if !names.contains(&name) {
                    break name;
                }
                ordinal += 1;
            };
            names.insert(name.clone());
            let encoding = segment::SegmentEncoding::from_code(header.encoding)
                .unwrap_or(segment::SegmentEncoding::RowsV1);
            let bytes = segment::encode_with_encoding(&key, &keep, encoding)?;
            let segment = Segment::open(&sealed_path(generation, &name), &bytes)?;
            files.push(Built {
                name,
                bytes,
                segment: Arc::new(segment),
            });
        }
        let segments_kept = kept.len();
        let mut segments = kept;
        segments.extend(files.iter().map(|file| file.segment.clone()));

        // 3. the snapshot of the generation
        let snapshot = GenerationSnapshot {
            group: self.group,
            file_generation: next,
            base_index: cut,
            base_term,
            hard_state,
            receipts,
            denies,
            tombstones,
            org_epochs,
            segments: segments
                .iter()
                .map(|segment| SnapshotSegment {
                    path: segment.path.clone(),
                    rows: segment.header.rows,
                    first_index: segment.header.first_index,
                    last_index: segment.header.last_index,
                })
                .collect(),
        };
        let snapshot_bytes = snapshot.encode();
        let reservation_snapshot_bytes = reservation_snapshot
            .as_ref()
            .map(ReservationSnapshot::encode);
        if let Some(old) = &self.snapshot_path {
            removed_paths.push(old.clone());
        }
        if let Some(old_res) = &self.reservation_snapshot_path {
            removed_paths.push(old_res.clone());
        }
        // Erasure MUST drop all payload-bearing retained read-only WAL segments and their manifest (PR-7, D7.1-24).
        if let Some(old_retained_path) = &self.retained_path {
            removed_paths.push(old_retained_path.clone());
        }
        if let Some(retained) = &self.retained {
            for seg in &retained.segments {
                removed_paths.push(seg.path.clone());
            }
        }
        check()?;

        let config = GroupConfig {
            group: wal_group_of(&self.group),
            generation: next,
            incarnation: self.config.incarnation,
            segment_bytes: self.config.segment_bytes,
        };
        let staged = match self.stage_generation(
            generation,
            &files,
            &snapshot_bytes,
            &snapshot,
            reservation_snapshot_bytes.as_deref(),
            reservation_snapshot.as_ref(),
            config,
            hard_state,
            check,
        ) {
            Ok(staged) => staged,
            Err(e) => {
                self.abandon(generation);
                return Err(e);
            }
        };

        // 5. the commit: compare-and-swap against the live generation
        let publication = Publication {
            cut,
            deny_generation: 0,
            mutable: mutable_files(&self.group, next),
            remove: removed_paths.clone(),
        };
        if let Err(e) = check().and_then(|()| {
            self.root
                .commit(generation, Some(self.generation), &publication)
                .map_err(|e| self.map_root_fault(e))
        }) {
            drop(staged);
            self.abandon(generation);
            return Err(e);
        }
        self.crash.hit("root_committed");

        // 6. verify what the root recorded against the files, then install: from here nothing can be given up
        let mut expected: BTreeSet<String> = segments.iter().map(|s| s.path.clone()).collect();
        let snapshot_path = sealed_path(generation, SNAPSHOT_FILE);
        expected.insert(snapshot_path.clone());
        let reservation_snapshot_path = reservation_snapshot.as_ref().map(|_| {
            let p = sealed_path(generation, RESERVATION_SNAPSHOT_FILE);
            expected.insert(p.clone());
            p
        });
        if let Some(conf_path) = &self.conf_state_path {
            expected.insert(conf_path.clone());
        }
        let pending = Box::new(PendingInstall {
            generation,
            file_generation: next,
            cut,
            expected,
            removed_paths,
            snapshot_path,
            reservation_snapshot_path,
            dropped_samples,
            segments,
            staged,
            erased: SlotErasure {
                slot: self.config.slot,
                from_file_generation,
                to_file_generation: next,
                generation,
                cut,
                rows_erased: erased,
                segments_kept,
                segments_rewritten: rewritten,
                segments_dropped: dropped,
                segments_written,
            },
        });
        self.install(pending, wal, source, retry)
    }

    /// Step 6 of an erasure: reads the live generation back and installs what the commit published. The root object
    /// is unusable until a read of the live generation succeeds, and the commit cannot be given up, so a refusal for
    /// resources while it reads (the descriptor table is full) is met again, as long as `retry` allows: it is called
    /// before the `n`-th repeat (`n` from 1), waits as the driver sees fit (a pause that grows with `n`: the core has no
    /// clock) and answers `Err` when the caller's context ended. Then the committed-but-unchecked state is kept in
    /// [`MetaSide::pending`] and the fault is the retryable refusal: nothing latches (ruling R-34), and the committed
    /// erasure is finished by the next erasure of the group, by the owner's own background retry
    /// ([`MetaSide::finish_pending`]) or by an open (which finds the published generation as after a crash at
    /// `root_committed`). Only a root that does not say what was published, or any other failure, latches the domain.
    fn install(
        &mut self,
        pending: Box<PendingInstall<X>>,
        wal: &mut WalIo<DomainDisk<X>, SharedCrash>,
        source: &StoreSource<X>,
        retry: &dyn Fn(u32) -> Result<(), Fault>,
    ) -> Result<Installed<X>, Fault> {
        match self.read_back(&pending, retry) {
            Ok(true) => {}
            Ok(false) => {
                self.disk.latch_domain(
                    "the sealed files of an erasure do not match the root that published them",
                );
                return Err(Fault::from(Cause::Latched));
            }
            Err(fault) => {
                self.pending = Some(pending);
                return Err(fault);
            }
        }
        let PendingInstall {
            generation,
            file_generation: next,
            cut,
            removed_paths,
            snapshot_path,
            reservation_snapshot_path,
            dropped_samples,
            segments,
            staged,
            erased,
            ..
        } = *pending;
        let Staged {
            wal: new_wal,
            proven,
            store,
            meta_reader,
            source_reader,
        } = staged;
        self.store = Some(store);
        self.reader = meta_reader;
        self.generation = generation;
        self.wal_generation = next;
        self.meta_generation = next;
        self.snapshot_path = Some(snapshot_path);
        self.reservation_snapshot_path = reservation_snapshot_path;
        self.retained_path = None;
        self.retained = None;
        self.apply.set_sealed_cut(cut);
        self.apply.generation = next;
        self.apply.forget(&dropped_samples);
        self.unsealed.clear();
        self.receipt_cursor = None;
        let old_wal = std::mem::replace(wal, new_wal);
        drop(old_wal.into_disk());
        let retired = source.reinstall(source_reader, next, &removed_paths);
        Ok(Installed {
            proven,
            segments: Arc::new(SegmentSet { segments }),
            era: next,
            retired,
            resumed: false,
            erased,
        })
    }

    /// Whether the live generation the root names is the one the commit published, with the sealed files it recorded:
    /// `Ok(false)` for any other answer, `Err` (the retryable refusal) when the context ended while the descriptor table
    /// stayed full.
    fn read_back(
        &mut self,
        pending: &PendingInstall<X>,
        retry: &dyn Fn(u32) -> Result<(), Fault>,
    ) -> Result<bool, Fault> {
        let mut attempt = 0u32;
        loop {
            match self.root.current() {
                Ok(Some(opened)) => {
                    let live: BTreeSet<&str> = opened
                        .generation
                        .sealed
                        .iter()
                        .map(|file| file.path.as_str())
                        .collect();
                    return Ok(opened.generation.generation == pending.generation
                        && pending
                            .expected
                            .iter()
                            .all(|path| live.contains(path.as_str()))
                        && pending
                            .removed_paths
                            .iter()
                            .all(|path| !live.contains(path.as_str())));
                }
                Err(RootError::Disk(DiskError::Exhausted)) => {
                    // the driver waits (it owns the clock) and says whether the caller still wants the answer
                    attempt = attempt.saturating_add(1);
                    if retry(attempt).is_err() {
                        return Err(read_fault(DiskError::Exhausted));
                    }
                }
                _ => return Ok(false),
            }
        }
    }

    /// Stages the new generation: its sealed files (read back), the empty WAL and the new metadata database.
    #[allow(clippy::too_many_arguments)]
    fn stage_generation(
        &mut self,
        generation: u64,
        files: &[Built],
        snapshot_bytes: &[u8],
        snapshot: &GenerationSnapshot,
        reservation_snapshot_bytes: Option<&[u8]>,
        reservation_snapshot: Option<&ReservationSnapshot>,
        wal_config: GroupConfig,
        hard_state: HardState,
        check: &dyn Fn() -> Result<(), Fault>,
    ) -> Result<Staged<X>, Fault> {
        let next = snapshot.file_generation;
        let mut staged_files: Vec<(&str, &[u8])> = files
            .iter()
            .map(|file| (file.name.as_str(), file.bytes.as_slice()))
            .collect();
        staged_files.push((SNAPSHOT_FILE, snapshot_bytes));
        if let Some(rs_bytes) = reservation_snapshot_bytes {
            staged_files.push((RESERVATION_SNAPSHOT_FILE, rs_bytes));
        }
        for (name, bytes) in &staged_files {
            self.root
                .stage_file(generation, name, bytes)
                .map_err(|e| self.map_root_fault(e))?;
        }
        // the snapshot is sealed when its files read back as they were built
        let mut disk = self.disk.clone();
        let base = disk.root();
        for (name, bytes) in &staged_files {
            let found = read_file(&mut disk, &base.join(sealed_path(generation, name)))
                .map_err(read_fault)?;
            if found != *bytes {
                return Err(Fault::from(Cause::Corrupt));
            }
        }
        self.crash.hit("snapshot_sealed");
        check()?;

        // the new WAL: empty, its frontier seeded with the cut and the hard state the old one certified
        let mut wal = WalIo::open_with_crash(
            self.disk.clone(),
            &wal_child(next),
            wal_config,
            self.crash.clone(),
        )
        .map_err(wal_fault)?;
        let proven = wal
            .create(snapshot.base_index, snapshot.base_term, hard_state)
            .map_err(wal_fault)?;
        let meta_reader = wal.reader().map_err(wal_fault)?;
        let source_reader = wal.reader().map_err(wal_fault)?;

        // the new metadata database, from the snapshot: the old one is closed first (a write domain has one)
        let old = self
            .store
            .take()
            .ok_or_else(|| Fault::from(Cause::Closing))?;
        old.close()?;
        let mut store =
            MetaStore::open_with_crash(self.disk.clone(), &meta_child(next), self.crash.clone())
                .map_err(meta_fault)?;
        snapshot.restore(&mut store)?;
        if let Some(rs) = reservation_snapshot {
            let group = self.group;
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
                    tx.set_effect_cursor(&group, rs.effect_cursor)?;
                }
                Ok(())
            })?;
        }
        self.crash.hit("generation_staged");
        Ok(Staged {
            wal,
            proven,
            store,
            meta_reader,
            source_reader,
        })
    }

    /// Gives up an erasure that did not publish: the old metadata database is opened again (it was closed to make the
    /// new one), and what was staged is removed. Best effort: a latched domain refuses everything, and the next open
    /// serves the old generation either way.
    fn abandon(&mut self, generation: u64) {
        let _ = self.ensure_store();
        let _ = self.root.discard(generation);
        let mut disk = self.disk.clone();
        let next = self.wal_generation.max(self.meta_generation) + 1;
        let _ = clear_child(&mut disk, &wal_child(next));
        let _ = clear_child(&mut disk, &meta_child(next));
    }

    /// Every file of the write domain, classified against the live generation: live (the live root's files, the
    /// manifest and the sealed files, the live file generation's WAL and metadata database, the pointer and the records)
    /// or superseded. The inventory is the domain's own listing, never a memory of what was deleted.
    pub fn inventory(&mut self, slot: RouteSlot) -> Result<Vec<ResidualFile>, Fault> {
        let live = self
            .root
            .live_paths()
            .ok_or_else(|| Fault::from(Cause::Closing))?;
        let mut disk = self.disk.clone();
        let base = disk.root();
        let mut out = Vec::new();
        let mut add = |disk: &mut DomainDisk<X>,
                       path: String,
                       generation: u64,
                       class: FileClass,
                       is_live: bool|
         -> Result<(), Fault> {
            let len = file_len(disk, &base.join(&path))?;
            // a file this build does not write, in the directory of a superseded generation, is residue of the erased
            // generation and not live state: it is reported as superseded and held back from every reclamation
            let held = if !is_live && class == FileClass::Other {
                vec![HeldReason::Unknown]
            } else {
                Vec::new()
            };
            out.push(ResidualFile {
                slot,
                path,
                generation,
                class,
                live: is_live,
                len,
                held,
            });
            Ok(())
        };
        for name in disk.list(&base).map_err(disk_fault)? {
            if let Some(n) = number_of(&name, "root-") {
                let is_live = name == live.root;
                add(&mut disk, name, n, FileClass::Root, is_live)?;
            } else if name == CURRENT_FILE
                || name == VERIFIED_FILE
                || name == UNCERTAIN_FILE
                || name == "LOCK"
                || name == "DOMAIN"
                || name == "CREATED"
                || name == crate::erase_voter::ERASE_STATE_FILE
                || name.starts_with("BURNED-")
            {
                add(&mut disk, name, live.generation, FileClass::Pointer, true)?;
            } else {
                add(&mut disk, name, live.generation, FileClass::Other, true)?;
            }
        }
        let pending_file_gen = self.pending.as_ref().map(|p| p.file_generation);
        for dir in disk.list_other(&base).map_err(disk_fault)? {
            let names = disk.list(&base.join(&dir)).map_err(disk_fault)?;
            for name in names {
                let path = format!("{dir}/{name}");
                if let Some(n) = number_of(&dir, "gen-") {
                    let in_live = live.sealed.contains(&path) || live.manifest.contains(&path);
                    let class = if name == MANIFEST_FILE || name == RETAINED_FILE {
                        FileClass::Manifest
                    } else if name == SNAPSHOT_FILE
                        || name == CONF_STATE_FILE
                        || name == RESERVATION_SNAPSHOT_FILE
                    {
                        FileClass::Snapshot
                    } else if name.ends_with(".seg") {
                        FileClass::Segment
                    } else {
                        FileClass::Other
                    };
                    let is_live = if class == FileClass::Other {
                        n == live.generation
                    } else {
                        in_live
                    };
                    add(&mut disk, path, n, class, is_live)?;
                } else if let Some(g) = child_generation(&dir, "wal") {
                    let class = if name == "frontier" {
                        FileClass::Frontier
                    } else if name.starts_with("seg-") {
                        FileClass::Wal
                    } else {
                        FileClass::Other
                    };
                    let is_live = g == self.wal_generation
                        || pending_file_gen == Some(g)
                        || live.sealed.contains(&path);
                    add(&mut disk, path, g, class, is_live)?;
                } else if let Some(g) = child_generation(&dir, "meta") {
                    let class = if name.starts_with("meta.redb") {
                        FileClass::Metadata
                    } else {
                        FileClass::Other
                    };
                    let is_live = g == self.meta_generation || pending_file_gen == Some(g);
                    add(&mut disk, path, g, class, is_live)?;
                } else if dir.starts_with(crate::erase_voter::STAGED_SNAPSHOT_DIR_PREFIX) {
                    // Uncommitted staged incoming snapshot directory (may hold pre-erasure bytes):
                    // always superseded so reclamation removes it (`O110-19`, `O110-8`).
                    let class = if name.ends_with(".seg") {
                        FileClass::Segment
                    } else {
                        FileClass::Snapshot
                    };
                    add(&mut disk, path, live.generation, class, false)?;
                } else {
                    add(&mut disk, path, live.generation, FileClass::Other, true)?;
                }
            }
            // a file below a subdirectory of a member directory is not one the store wrote: it is listed, as an unknown file
            // that is never reclaimed, so that nothing under the domain is outside the report (row `O110-4`)
            let (sub_gen, sub_live) = if let Some(n) = number_of(&dir, "gen-") {
                (n, n == live.generation)
            } else if let Some(g) = child_generation(&dir, "wal") {
                (g, g == self.wal_generation || pending_file_gen == Some(g))
            } else if let Some(g) = child_generation(&dir, "meta") {
                (g, g == self.meta_generation || pending_file_gen == Some(g))
            } else {
                (live.generation, true)
            };
            let mut below: Vec<String> = disk
                .list_other(&base.join(&dir))
                .map_err(disk_fault)?
                .into_iter()
                .map(|sub| format!("{dir}/{sub}"))
                .collect();
            while let Some(sub) = below.pop() {
                for name in disk.list(&base.join(&sub)).map_err(disk_fault)? {
                    add(
                        &mut disk,
                        format!("{sub}/{name}"),
                        sub_gen,
                        FileClass::Other,
                        sub_live,
                    )?;
                }
                for deeper in disk.list_other(&base.join(&sub)).map_err(disk_fault)? {
                    below.push(format!("{sub}/{deeper}"));
                }
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// Removes the superseded files of the domain that nothing holds: not those a read still has a handle on
    /// (`leases`, the paths the handles were leased under), not those the guard vetoes. The removals are made durable
    /// (every directory synced) before this returns. Held files are reported with why.
    pub fn reclaim(
        &mut self,
        slot: RouteSlot,
        leases: &BTreeSet<String>,
        guard: &dyn EraseGuard,
    ) -> Result<Reclaimed, Fault> {
        // Do not reclaim while a committed erasure is waiting for read-back/install: the live root already names the
        // new generation whose WAL and metadata database have not yet been installed into `self.file_generation`.
        if self.pending.is_some() {
            return Err(read_fault(DiskError::Exhausted));
        }
        let inventory = self.inventory(slot)?;
        let mut disk = self.disk.clone();
        let base = disk.root();
        let mut reclaimed = Reclaimed::default();
        let mut dirs: BTreeSet<std::path::PathBuf> = BTreeSet::new();
        for mut file in inventory.into_iter().filter(|file| !file.live) {
            if leases
                .iter()
                .any(|held| *held == file.path || held.ends_with(&format!("/{}", file.path)))
            {
                file.held.push(HeldReason::Lease);
            }
            if let Some(reason) = guard.veto(&file.path, file.class) {
                file.held.push(HeldReason::Guard(reason));
            }
            if !file.held.is_empty() {
                reclaimed.held.push(file);
                continue;
            }
            let path = base.join(&file.path);
            disk.remove_if_exists(&path).map_err(write_fault)?;
            if let Some(parent) = path.parent() {
                dirs.insert(parent.to_path_buf());
            }
            reclaimed.removed.push(file);
        }
        for dir in &dirs {
            disk.sync_dir(dir).map_err(write_fault)?;
        }
        self.crash.hit("reclaimed");
        Ok(reclaimed)
    }
}

impl<X> MetaSide<X>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    /// Opens the metadata database again when an erasure that gave up could not (it closes the old one to make the new
    /// one, and a refusal for resources while it reopens leaves the store without one): every operation that needs the
    /// store calls it first, so the group recovers once the resource is back (ruling R-34). While an erasure is
    /// published and not installed it refuses, retryably; the owner's background retry finishes it meanwhile.
    pub(crate) fn ensure_store(&mut self) -> Result<(), Fault> {
        // the old generation is no longer what the root names: nothing may be applied or cut on it until the erasure
        // that published the new one is installed
        if self.pending.is_some() {
            return Err(read_fault(DiskError::Exhausted));
        }
        if self.store.is_none() {
            let store = MetaStore::open_with_crash(
                self.disk.clone(),
                &meta_child(self.meta_generation),
                self.crash.clone(),
            )
            .map_err(meta_fault)?;
            self.store = Some(store);
        }
        Ok(())
    }

    /// Whether an erasure published its generation and is not installed yet (see [`MetaSide::pending`]): the group
    /// stays stopped until the owner's background retry or the next erasure finishes it.
    pub(crate) fn install_pending(&self) -> bool {
        self.pending.is_some()
    }
}
