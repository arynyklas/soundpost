//! Coordinated local erasure cut selection, pinned-header suffix proof, and live-generation
//! switch carrying proven-free WAL suffixes without stopping admission (Task 2.21; design §12,
//! D110, D112 PR-12; obligations `O110-8`, `O110-21`, `D12-6`, `O110-3`).
//!
//! Unlike Task 1.8's single-voter quiet-group erasure, a replicated voter cannot stop admission
//! to force an empty WAL suffix `(cut, last]`. Instead:
//!
//! 1. [`select_local_cut`] picks `cut = applied` (`cut >= deny_fence_index`, `cut >= wal_base`,
//!    `cut <= wal_last`) and verifies every entry in `(cut, wal_last]` strictly via Task 2.9's
//!    pinned header probe ([`crate::entry::decode_probe`], zero payload decode).
//! 2. Entity-mode predicates (`ErasureModePredicate::Entity`) are refused in Phase 2 with typed
//!    non-retryable [`Cause::Unsupported`] (D112 PR-12, `O110-20`).
//! 3. If any suffix entry matches or cannot be proven free from its pinned header, the switch is
//!    deferred (`LocalCutDecision::Deferred`) — the voter NEVER crosses or truncates committed
//!    suffix entries (`SwitchOnlyWithProvenFreeSuffix`, `ErasureNeverTruncatesCommitted`).
//! 4. When proven free, [`MetaSide::erase_coordinated`] builds a filtered generation snapshot at
//!    `cut` (preserving receipts, denies, tombstones, org epochs, Task 2.18 reservation/barrier
//!    metadata, `conf_state.spcs`, hard state, and Task 2.20 paged/zstd segments), drops all
//!    superseded retained read-only WAL segments, creates `wal-<next>/` seeded at `cut` and
//!    carries `(cut, wal_last]` re-bound to `generation = next`, restores `meta-<next>/`, and
//!    atomically swaps `CURRENT`.

use std::collections::BTreeSet;
use std::sync::Arc;

use sp_durablefs::{
    CrashPoints, DomainDisk, DurableDisk, MAX_MANIFEST_SEGMENTS, Member, Publication, read_file,
    sealed_path,
};
use sp_model::{Cause, Fault, Payload, Signal};

use crate::apply::is_raft_internal;
use crate::cut::{self, Built};
use crate::entry::{ErasureModePredicate, decode_batch, decode_probe};
use crate::erase::{ErasePredicate, SlotErasure};
use crate::fence_entry::{decode_epoch_barrier, decode_recording_intent};
use crate::meta::MetaStore;
use crate::reservation::{RESERVATION_SNAPSHOT_FILE, ReservationSnapshot};
use crate::segment::{self, Segment, SegmentKey, SegmentSet, day_of, file_name, index_key};
use crate::snapshot::{CONF_STATE_FILE, GenerationSnapshot, SNAPSHOT_FILE, SnapshotSegment};
use crate::store::{
    MetaSide, Retired, SharedCrash, StoreSource, TERM, clear_child, meta_child, meta_fault,
    mutable_files, read_fault, root_fault, wal_child, wal_fault, wal_group_of,
};
use crate::wal::core::{Actions, CoreConfig, Input, WalCore};
use crate::wal::{
    GroupConfig, HardState, Locator, LogIndex, Proven, WalIo, WalReader, WalSegmentSummary,
};

/// Named crash / `SIGKILL` points of a coordinated multi-voter erasure (`O110-8`).
pub const ERASE_CUT_POINTS: [&str; 5] = [
    "snapshot_sealed",
    "wal_suffix_carried",
    "generation_staged",
    "root_committed",
    "reclaimed",
];

/// One WAL suffix entry `(cut, wal_last]` inspected via its pinned header before switching
/// generations and carried into `wal-<next>/` when proven free.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuffixEntry {
    pub index: u64,
    pub term: u64,
    pub payload: Vec<u8>,
}

/// Why a suffix entry prevented an immediate generation switch (`O110-21`, PR-12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuffixBlockReason {
    /// Pinned header probe matched the deletion predicate (`may_match == true`).
    HeaderMatched,
    /// Entry payload could not be proven free from its pinned header (fail closed).
    UnprovableHeader,
}

/// Result of inspecting every entry in `(cut, wal_last]` using pinned header probes only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuffixProof {
    /// Every suffix entry is proven free of the predicate without decoding payloads.
    ProvenFree { checked: usize },
    /// At least one suffix entry may match or cannot be proven free; switch MUST wait.
    MayMatch {
        blocking_index: u64,
        blocking_term: u64,
        reason: SuffixBlockReason,
    },
}

/// Inputs to [`select_local_cut`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalCutInput {
    pub wal_base: u64,
    pub wal_last: u64,
    pub applied: u64,
    pub deny_fence_index: u64,
    pub predicate: ErasureModePredicate,
}

/// Outcome of coordinated local cut selection (`O110-8`, `O110-21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalCutDecision {
    /// Cut `cut` is valid and every entry in `(cut, wal_last]` is proven free by its pinned header.
    Ready { cut: u64, suffix_len: usize },
    /// Cut `cut` has a suffix entry that may match (or cannot be proven free); switch MUST wait
    /// (`erase_pending` -> `erase_held`) without blocking admission or truncating the suffix.
    Deferred {
        cut: u64,
        blocking_index: u64,
        reason: SuffixBlockReason,
    },
    /// Voter has not yet durably applied up to the deny fence or WAL base.
    NotReady { reason: &'static str },
}

/// Inspects every entry in `suffix` strictly via its pinned header ([`decode_probe`], zero payload
/// decode) against `predicate` (`O110-21`, PR-12). Refuses Phase 5 entity-mode predicates with
/// typed non-retryable [`Cause::Unsupported`].
pub fn prove_suffix_free(
    predicate: &ErasureModePredicate,
    suffix: &[SuffixEntry],
) -> Result<SuffixProof, Fault> {
    predicate.validate_phase2()?;
    for entry in suffix {
        if is_raft_internal(&entry.payload)
            || decode_epoch_barrier(&entry.payload).is_ok()
            || decode_recording_intent(&entry.payload).is_ok()
        {
            continue;
        }
        let Ok(probe) = decode_probe(&entry.payload) else {
            return Ok(SuffixProof::MayMatch {
                blocking_index: entry.index,
                blocking_term: entry.term,
                reason: SuffixBlockReason::UnprovableHeader,
            });
        };
        if probe.may_match(predicate)? {
            return Ok(SuffixProof::MayMatch {
                blocking_index: entry.index,
                blocking_term: entry.term,
                reason: SuffixBlockReason::HeaderMatched,
            });
        }
    }
    Ok(SuffixProof::ProvenFree {
        checked: suffix.len(),
    })
}

/// Selects a voter-local erasure cut `c = applied` (`c >= deny_fence_index`, `c >= wal_base`,
/// `c <= wal_last`) and verifies the retained suffix `(c, wal_last]` via pinned header probes.
pub fn select_local_cut(
    input: &LocalCutInput,
    suffix: &[SuffixEntry],
) -> Result<LocalCutDecision, Fault> {
    input.predicate.validate_phase2()?;
    if input.deny_fence_index == 0 {
        return Ok(LocalCutDecision::NotReady {
            reason: "deny fence index is zero",
        });
    }
    if input.applied < input.deny_fence_index {
        return Ok(LocalCutDecision::NotReady {
            reason: "applied cut has not yet reached deny fence",
        });
    }
    if input.applied < input.wal_base {
        return Ok(LocalCutDecision::NotReady {
            reason: "applied cut is behind WAL base",
        });
    }
    if input.applied > input.wal_last {
        return Ok(LocalCutDecision::NotReady {
            reason: "applied cut exceeds WAL last index",
        });
    }
    let cut = input.applied;
    let expected_suffix =
        usize::try_from(input.wal_last - cut).map_err(|_| Fault::from(Cause::Corrupt))?;
    if suffix.len() != expected_suffix {
        return Ok(LocalCutDecision::NotReady {
            reason: "suffix slice does not cover (cut, wal_last]",
        });
    }
    for (offset, entry) in suffix.iter().enumerate() {
        let want_index = cut + 1 + (offset as u64);
        if entry.index != want_index {
            return Ok(LocalCutDecision::NotReady {
                reason: "suffix entries are not contiguous after cut",
            });
        }
    }
    match prove_suffix_free(&input.predicate, suffix)? {
        SuffixProof::ProvenFree { checked } => Ok(LocalCutDecision::Ready {
            cut,
            suffix_len: checked,
        }),
        SuffixProof::MayMatch {
            blocking_index,
            reason,
            ..
        } => Ok(LocalCutDecision::Deferred {
            cut,
            blocking_index,
            reason,
        }),
    }
}

/// Result of a coordinated voter-local erasure generation switch carrying its proven-free suffix.
pub struct CoordinatedInstalled<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    /// Proven state of the new WAL generation (`base_index == cut`, `last_index == wal_last`).
    pub proven: Proven,
    /// Log index of the new WAL generation (anchor at `cut`, plus all carried suffix locators).
    pub log_index: LogIndex,
    /// Segment summaries of the new WAL generation.
    pub segment_summaries: Vec<WalSegmentSummary>,
    /// Carried suffix entries re-bound to the new WAL generation `(index, term, locator, payload)`.
    pub carried_suffix: Vec<(u64, u64, Locator, Vec<u8>)>,
    /// Sealed segments of the new generation.
    pub segments: Arc<SegmentSet>,
    /// New file generation (`wal-<era>` / `meta-<era>`).
    pub era: u64,
    /// Readers of the replaced file generation awaiting handle closure before reclamation.
    pub retired: Retired<X>,
    /// Summary of what this slot's coordinated erasure did.
    pub erased: SlotErasure,
}

impl<X: DurableDisk + Send + 'static> CoordinatedInstalled<X>
where
    X::File: Send + Sync + 'static,
{
    /// Paths still held open by readers of the generation replaced by this switch.
    pub fn retired_open_paths(&self) -> Vec<String> {
        self.retired.held()
    }
}

struct StagedCoordinated<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    wal: WalIo<DomainDisk<X>, SharedCrash>,
    proven: Proven,
    log_index: LogIndex,
    segment_summaries: Vec<WalSegmentSummary>,
    carried_suffix: Vec<(u64, u64, Locator, Vec<u8>)>,
    store: MetaStore<DomainDisk<X>, SharedCrash>,
    meta_reader: WalReader<DomainDisk<X>>,
    source_reader: WalReader<DomainDisk<X>>,
}

struct CarriedWal<X: DurableDisk + Send + 'static>
where
    X::File: Send + Sync + 'static,
{
    wal: WalIo<DomainDisk<X>, SharedCrash>,
    proven: Proven,
    log_index: LogIndex,
    segment_summaries: Vec<WalSegmentSummary>,
    carried_suffix: Vec<(u64, u64, Locator, Vec<u8>)>,
}

/// Appends every proven-free suffix entry plus `final_hard_state` into a freshly created `wal`
/// (re-binding all carried frames to `generation = wal_config.generation`), then re-opens and
/// recovers it to verify crash consistency and obtain its canonical [`Proven`].
#[allow(clippy::too_many_arguments)]
fn carry_suffix_into_new_wal<X>(
    mut wal: WalIo<DomainDisk<X>, SharedCrash>,
    wal_dir: &str,
    wal_cfg: GroupConfig,
    crash: SharedCrash,
    base_proven: &Proven,
    incarnation: u64,
    segment_bytes: u64,
    suffix: &[SuffixEntry],
    final_hard_state: HardState,
) -> Result<CarriedWal<X>, Fault>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    let mut core = WalCore::new(
        CoreConfig {
            incarnation,
            segment_bytes,
        },
        base_proven,
    );
    if suffix.is_empty() && final_hard_state == base_proven.hard_state {
        let log_index = core.log_index().clone();
        let segment_summaries = core.segment_summaries().to_vec();
        return Ok(CarriedWal {
            wal,
            proven: *base_proven,
            log_index,
            segment_summaries,
            carried_suffix: Vec::new(),
        });
    }
    let mut inputs = Vec::with_capacity(suffix.len() + 1);
    for entry in suffix {
        inputs.push(Input::Entry {
            index: entry.index,
            term: entry.term,
            payload: entry.payload.clone(),
        });
    }
    inputs.push(Input::HardState(final_hard_state));
    let (_, mut pending) = core
        .append(inputs)
        .map_err(|_| Fault::from(Cause::Corrupt))?;
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = wal.execute(action).map_err(wal_fault)?;
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
    // Re-open and recover the newly staged WAL to obtain its canonical `Proven` and prove that
    // the carried suffix + hard state are 100% crash-consistent on disk before publishing `CURRENT`.
    let disk = wal.into_disk();
    let mut reopened = WalIo::open_with_crash(disk, wal_dir, wal_cfg, crash).map_err(wal_fault)?;
    let recovered = reopened.recover().map_err(wal_fault)?;
    let log_index = recovered.index;
    let segment_summaries = recovered.segment_summaries;
    let mut carried_suffix = Vec::with_capacity(suffix.len());
    for entry in suffix {
        let loc = log_index
            .locator_of(entry.index)
            .ok_or_else(|| Fault::from(Cause::Corrupt))?;
        carried_suffix.push((entry.index, entry.term, loc, entry.payload.clone()));
    }
    Ok(CarriedWal {
        wal: reopened,
        proven: recovered.proven,
        log_index,
        segment_summaries,
        carried_suffix,
    })
}

impl<X> MetaSide<X>
where
    X: DurableDisk + Send + 'static,
    X::File: Send + Sync + 'static,
{
    /// Executes a coordinated multi-voter physical erasure switch at `cut == self.applied` without
    /// stopping admission (`O110-8`, `O110-21`, `D12-6`, `O110-3`):
    ///
    /// * Refuses Phase 5 entity-mode predicates with typed non-retryable [`Cause::Unsupported`].
    /// * Re-verifies every suffix entry in `(cut, wal_last]` via [`prove_suffix_free`]; refuses
    ///   with retryable [`Cause::ReadBehind`] if any suffix entry may match (never crosses or
    ///   truncates the suffix).
    /// * Seals a filtered generation snapshot at `cut` keeping retained rows, historical receipts,
    ///   denies, tombstones, org epochs, Task 2.18 reservation/cancel/barrier/effect-cursor tables,
    ///   `conf_state.spcs`, and Task 2.20 paged/zstd segment encodings.
    /// * Drops all retained read-only WAL segments of superseded generations (since they hold
    ///   erased bytes; lagging followers catch up via filtered snapshot).
    /// * Carries the proven-free suffix `(cut, wal_last]` re-bound to `generation = next` into the
    ///   new WAL generation, restores the new metadata store, and commits `GenerationRoot`
    ///   atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn erase_coordinated(
        &mut self,
        wal: &mut WalIo<DomainDisk<X>, SharedCrash>,
        source: &StoreSource<X>,
        live: &SegmentSet,
        hard_state: HardState,
        cut: u64,
        deny_fence_index: u64,
        deny_generation: u64,
        suffix: &[SuffixEntry],
        mode: &ErasureModePredicate,
        check: &dyn Fn() -> Result<(), Fault>,
        retry: &dyn Fn(u32) -> Result<(), Fault>,
    ) -> Result<CoordinatedInstalled<X>, Fault> {
        // Phase 2 mode validation (entity mode -> typed Cause::Unsupported) + suffix proof gate.
        let predicate = ErasePredicate::from_mode(mode)?;
        match prove_suffix_free(mode, suffix)? {
            SuffixProof::ProvenFree { .. } => {}
            SuffixProof::MayMatch { .. } => {
                // Never cross an unproven/matching suffix and never truncate committed entries.
                return Err(Fault::from(Cause::ReadBehind));
            }
        }
        self.ensure_store()?;
        if cut != self.applied || cut < deny_fence_index {
            return Err(Fault::from(Cause::ReadBehind));
        }
        for (offset, entry) in suffix.iter().enumerate() {
            if entry.index != cut + 1 + (offset as u64) {
                return Err(Fault::from(Cause::Corrupt));
            }
        }
        let max_index = suffix.last().map_or(cut, |e| e.index);
        if hard_state.commit > max_index {
            return Err(Fault::from(Cause::Corrupt));
        }
        check()?;

        // Keep manifest segments bounded before committing (ruling R-24).
        while self.root.manifest_segments() > MAX_MANIFEST_SEGMENTS / 2 {
            match self.root.merge_next(Some(self.generation), true) {
                Ok(Some(merged)) => self.generation = merged.generation,
                Ok(None) => break,
                Err(e) => return Err(self.map_root_fault(e)),
            }
        }

        let from_file_generation = self.wal_generation.max(self.meta_generation);
        let next = from_file_generation + 1;
        let (wal_dir, meta_dir) = (wal_child(next), meta_child(next));
        let mut disk = self.disk.clone();
        let base = disk.root();

        self.discard_unpublished()?;
        clear_child(&mut disk, &wal_dir)?;
        clear_child(&mut disk, &meta_dir)?;
        let generation = self.root.next_generation().map_err(root_fault)?;

        // 1. Capture all metadata tables that outlive the erased rows (Task 1.8 + Task 2.18).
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

        // 2a. Seal unsealed window rows <= cut, stripping erased rows.
        let rows: Vec<_> = self
            .unsealed
            .iter()
            .filter(|r| r.index <= cut)
            .cloned()
            .collect();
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
        let mut names: BTreeSet<String> = built.iter().map(|f| f.name.clone()).collect();

        // 2b. Filter sealed segments (preserving Task 2.20 paged/zstd SegmentEncoding!).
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
            let (_, seg_rows) = segment::decode(&bytes)?;
            let (keep, gone): (Vec<_>, Vec<_>) = seg_rows.into_iter().partition(|row| {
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
            let mut ordinal = 1;
            let name = loop {
                let candidate = file_name(&key, ordinal);
                if !names.contains(&candidate) {
                    break candidate;
                }
                ordinal += 1;
            };
            names.insert(name.clone());
            let encoding = segment::SegmentEncoding::from_code(header.encoding)
                .unwrap_or(segment::SegmentEncoding::RowsV1);
            let bytes = segment::encode_with_encoding(&key, &keep, encoding)?;
            let new_seg = Segment::open(&sealed_path(generation, &name), &bytes)?;
            files.push(Built {
                name,
                bytes,
                segment: Arc::new(new_seg),
            });
        }
        let segments_kept = kept.len();
        let mut segments = kept;
        segments.extend(files.iter().map(|f| f.segment.clone()));

        // 3. Build GenerationSnapshot at `cut` (hard_state at cut has commit <= cut).
        let hs_at_cut = HardState {
            term: hard_state.term,
            vote: hard_state.vote,
            commit: hard_state.commit.min(cut),
        };
        let snapshot = GenerationSnapshot {
            group: self.group,
            file_generation: next,
            base_index: cut,
            base_term,
            hard_state: hs_at_cut,
            receipts,
            denies,
            tombstones,
            org_epochs,
            segments: segments
                .iter()
                .map(|s| SnapshotSegment {
                    path: s.path.clone(),
                    rows: s.header.rows,
                    first_index: s.header.first_index,
                    last_index: s.header.last_index,
                })
                .collect(),
        };
        let snapshot_bytes = snapshot.encode();
        let reservation_snapshot_bytes = reservation_snapshot
            .as_ref()
            .map(ReservationSnapshot::encode);
        let conf_state_bytes = self.conf_state.as_ref().map(|cs| cs.encode());
        if let Some(old) = &self.snapshot_path {
            removed_paths.push(old.clone());
        }
        if let Some(old_res) = &self.reservation_snapshot_path {
            removed_paths.push(old_res.clone());
        }
        if let Some(old_cs) = &self.conf_state_path {
            removed_paths.push(old_cs.clone());
        }
        // Drop ALL retained read-only WAL segments of superseded generations (they hold erased bytes!).
        if let Some(old_retained_path) = &self.retained_path {
            removed_paths.push(old_retained_path.clone());
        }
        if let Some(retained) = &self.retained {
            for seg in &retained.segments {
                removed_paths.push(seg.path.clone());
            }
        }
        check()?;

        // 4. Stage sealed files, new WAL + carried proven-free suffix, and new MetaStore.
        let staged = match self.stage_coordinated_generation(
            generation,
            &files,
            &snapshot_bytes,
            &snapshot,
            reservation_snapshot_bytes.as_deref(),
            reservation_snapshot.as_ref(),
            conf_state_bytes.as_deref(),
            GroupConfig {
                group: wal_group_of(&self.group),
                generation: next,
                incarnation: self.config.incarnation,
                segment_bytes: self.config.segment_bytes,
            },
            hs_at_cut,
            hard_state,
            suffix,
            check,
        ) {
            Ok(staged) => staged,
            Err(e) => {
                self.abandon_coordinated(generation, next);
                return Err(e);
            }
        };

        // 5. Commit GenerationRoot atomically via CAS on CURRENT.
        let publication = Publication {
            cut,
            deny_generation,
            mutable: mutable_files(&self.group, next),
            remove: removed_paths.clone(),
        };
        if let Err(e) = check().and_then(|()| {
            self.root
                .commit(generation, Some(self.generation), &publication)
                .map_err(|e| self.map_root_fault(e))
        }) {
            drop(staged);
            self.abandon_coordinated(generation, next);
            return Err(e);
        }
        self.crash.hit("root_committed");

        // 6. Verify committed root read-back before installing in memory.
        let mut expected: BTreeSet<String> = segments.iter().map(|s| s.path.clone()).collect();
        let snapshot_path = sealed_path(generation, SNAPSHOT_FILE);
        expected.insert(snapshot_path.clone());
        let reservation_snapshot_path = reservation_snapshot.as_ref().map(|_| {
            let p = sealed_path(generation, RESERVATION_SNAPSHOT_FILE);
            expected.insert(p.clone());
            p
        });
        let conf_state_path = conf_state_bytes.as_ref().map(|_| {
            let p = sealed_path(generation, CONF_STATE_FILE);
            expected.insert(p.clone());
            p
        });
        let mut attempt = 0u32;
        loop {
            match self.root.current() {
                Ok(Some(opened)) => {
                    let live_paths: BTreeSet<&str> = opened
                        .generation
                        .sealed
                        .iter()
                        .map(|f| f.path.as_str())
                        .collect();
                    let ok = opened.generation.generation == generation
                        && expected.iter().all(|p| live_paths.contains(p.as_str()))
                        && removed_paths
                            .iter()
                            .all(|p| !live_paths.contains(p.as_str()));
                    if !ok {
                        self.disk.latch_domain(
                            "coordinated erasure sealed files do not match published root",
                        );
                        return Err(Fault::from(Cause::Latched));
                    }
                    break;
                }
                Err(sp_durablefs::Error::Disk(sp_sim::DiskError::Exhausted)) => {
                    attempt = attempt.saturating_add(1);
                    if retry(attempt).is_err() {
                        return Err(read_fault(sp_sim::DiskError::Exhausted));
                    }
                }
                _ => {
                    self.disk.latch_domain(
                        "coordinated erasure could not read back published generation root",
                    );
                    return Err(Fault::from(Cause::Latched));
                }
            }
        }

        let StagedCoordinated {
            wal: new_wal,
            proven,
            log_index,
            segment_summaries,
            carried_suffix,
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
        self.conf_state_path = conf_state_path;
        self.retained_path = None;
        self.retained = None;
        self.apply.set_sealed_cut(cut);
        self.apply.generation = next;
        self.apply.forget(&dropped_samples);
        self.unsealed.retain(|r| r.index > cut);
        self.receipt_cursor = None;

        let old_wal = std::mem::replace(wal, new_wal);
        drop(old_wal.into_disk());
        let retired = source.reinstall(source_reader, next, &removed_paths);

        Ok(CoordinatedInstalled {
            proven,
            log_index,
            segment_summaries,
            carried_suffix,
            segments: Arc::new(SegmentSet { segments }),
            era: next,
            retired,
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
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn stage_coordinated_generation(
        &mut self,
        generation: u64,
        files: &[Built],
        snapshot_bytes: &[u8],
        snapshot: &GenerationSnapshot,
        reservation_snapshot_bytes: Option<&[u8]>,
        reservation_snapshot: Option<&ReservationSnapshot>,
        conf_state_bytes: Option<&[u8]>,
        wal_config: GroupConfig,
        hs_at_cut: HardState,
        final_hard_state: HardState,
        suffix: &[SuffixEntry],
        check: &dyn Fn() -> Result<(), Fault>,
    ) -> Result<StagedCoordinated<X>, Fault> {
        let next = snapshot.file_generation;
        let mut staged_files: Vec<(&str, &[u8])> = files
            .iter()
            .map(|f| (f.name.as_str(), f.bytes.as_slice()))
            .collect();
        staged_files.push((SNAPSHOT_FILE, snapshot_bytes));
        if let Some(rs_bytes) = reservation_snapshot_bytes {
            staged_files.push((RESERVATION_SNAPSHOT_FILE, rs_bytes));
        }
        if let Some(cs_bytes) = conf_state_bytes {
            staged_files.push((CONF_STATE_FILE, cs_bytes));
        }
        for (name, bytes) in &staged_files {
            self.root
                .stage_file(generation, name, bytes)
                .map_err(|e| self.map_root_fault(e))?;
        }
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

        // Create fresh WAL at `(cut, base_term, hs_at_cut)`, then carry proven-free suffix `(cut, last]`
        // re-bound to `generation = next` into `wal-<next>/`.
        let wal_dir = wal_child(next);
        let mut new_wal =
            WalIo::open_with_crash(self.disk.clone(), &wal_dir, wal_config, self.crash.clone())
                .map_err(wal_fault)?;
        let base_proven = new_wal
            .create(snapshot.base_index, snapshot.base_term, hs_at_cut)
            .map_err(wal_fault)?;
        let CarriedWal {
            wal: new_wal,
            proven,
            log_index,
            segment_summaries,
            carried_suffix,
        } = carry_suffix_into_new_wal(
            new_wal,
            &wal_dir,
            wal_config,
            self.crash.clone(),
            &base_proven,
            self.config.incarnation,
            self.config.segment_bytes,
            suffix,
            final_hard_state,
        )?;
        let meta_reader = new_wal.reader().map_err(wal_fault)?;
        let source_reader = new_wal.reader().map_err(wal_fault)?;
        self.crash.hit("wal_suffix_carried");
        check()?;

        // Close old MetaStore (single active redb per write domain) and restore new MetaStore at `cut`.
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
        Ok(StagedCoordinated {
            wal: new_wal,
            proven,
            log_index,
            segment_summaries,
            carried_suffix,
            store,
            meta_reader,
            source_reader,
        })
    }

    fn abandon_coordinated(&mut self, generation: u64, next: u64) {
        let _ = self.ensure_store();
        let _ = self.root.discard(generation);
        let mut disk = self.disk.clone();
        let _ = clear_child(&mut disk, &wal_child(next));
        let _ = clear_child(&mut disk, &meta_child(next));
    }
}
