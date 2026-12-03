//! Local sealed-segment compaction (`design` section 7.3; `plan2` Task 2.20).
//!
//! Compaction merges sealed segments of a single node into a new file generation without any
//! leader term or quorum read (`C05-5`). It runs in two phases so heavy segment reads, merge/sort,
//! page encoding, and optional zstd compression execute completely off the group owner loop and
//! outside the metadata lock without blocking appends, cuts, or scans (`D7.3-10`):
//!
//! 1. **Plan & build off-owner** ([`plan_compaction`], [`build_compaction_off_owner`]): snapshots
//!    the current immutable [`View`] and published [`DenySet`], selects eligible segments by
//!    [`SegmentKey`], reads each input segment via the bounded positional-reader lease table,
//!    deduplicates ONLY by batch identity `(batch, record_no)` and replication identity
//!    `(index, record_no)`, keeps all legitimate duplicate logs, out-of-order samples, counter
//!    resets, native histogram flavors/bounds/spans/counts/stale distinctions, and replay
//!    checkpoints verbatim (`D7.3-2`, `D7.3-5`), filters out any row hidden by the deny set, and
//!    encodes the compacted sealed pages (`ENCODING_PAGES_V1` or `ENCODING_PAGES_ZSTD_V1`).
//! 2. **Atomic generation publish** ([`MetaSide::publish_compaction`]): verifies the group's file
//!    generation (`era`) and input segment set are still live (returning [`CompactionOutcome::Superseded`]
//!    if a concurrent erasure or compaction replaced them), re-checks the latest `ApplyState` deny
//!    set so compaction NEVER writes an already-denied byte, stages and reads back the new
//!    segments (`O110-15`), commits the new generation root via compare-and-swap (preserving WAL,
//!    metadata database, receipts, reservations, cancel fences, slot barriers, effect cursor,
//!    snapshots, conf_state, and retained WAL manifests), and returns the superseded segments
//!    tracked by [`Weak`] references for deferred reclamation ([`MetaSide::reclaim_compacted`])
//!    once active scans finish.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Weak};

use sp_durablefs::{
    CrashPoints, DurableDisk, MAX_MANIFEST_SEGMENTS, Member, Publication, read_file, sealed_path,
};
use sp_model::{Cause, Fault, Id};
use sp_sim::{Disk, DiskError};

use crate::cut::Built;
use crate::deny::DenySet;
use crate::erase_guard::EraseGuard;
use crate::residual::FileClass;
use crate::segment::{
    self, SegRow, Segment, SegmentEncoding, SegmentKey, day_of, encode_with_encoding, file_name,
};
use crate::store::{MetaSide, StoreSource, mutable_files_pair, read_fault, write_fault};
use crate::view::View;

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

fn record_fault(error: &DiskError) -> Fault {
    write_fault(error.clone())
}

/// Policy controlling which sealed segments a local compaction pass merges and how it encodes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactionPolicy {
    /// Minimum number of segments sharing one [`SegmentKey`] before a pass merges them.
    pub min_segments_per_key: usize,
    /// Maximum number of input segments processed in a single pass.
    pub max_segments_per_pass: usize,
    /// Target sealed segment encoding for compacted output segments.
    pub encoding: SegmentEncoding,
    /// When `true`, even a single segment whose on-disk encoding differs from `encoding` is
    /// eligible to be re-encoded into `encoding`.
    pub reencode_single: bool,
}

impl Default for CompactionPolicy {
    fn default() -> CompactionPolicy {
        CompactionPolicy {
            min_segments_per_key: 2,
            max_segments_per_pass: 64,
            encoding: SegmentEncoding::default_pages_zstd(),
            reencode_single: false,
        }
    }
}

impl CompactionPolicy {
    /// Policy that compacts every key with at least one segment into `encoding` in a single pass
    /// (merging multi-segment keys and re-encoding legacy segments).
    pub const fn compact_all(encoding: SegmentEncoding) -> CompactionPolicy {
        CompactionPolicy {
            min_segments_per_key: 1,
            max_segments_per_pass: usize::MAX,
            encoding,
            reencode_single: true,
        }
    }
}

/// Accounting of one compaction pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompactionStats {
    pub input_segments: usize,
    pub output_segments: usize,
    pub input_rows: u64,
    pub output_rows: u64,
    pub deduped_rows: u64,
    pub denied_rows: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
}

/// Report returned after a compaction pass publishes a new generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactionReport {
    pub generation: u64,
    pub stats: CompactionStats,
    pub removed_paths: Vec<String>,
    pub added_paths: Vec<String>,
    pub bytes_written: u64,
    pub manifest_segments: usize,
    pub merge_generation: Option<u64>,
    pub forced_merges: u32,
    pub merge_error: Option<Fault>,
    pub record_error: Option<Fault>,
}

/// A sealed segment file replaced by compaction, tracked by a [`Weak`] reference so it is never
/// unlinked while an active scan on the same `era` still holds a pinned [`View`] referencing it.
#[derive(Clone, Debug)]
pub struct SupersededSegment {
    pub era: u64,
    pub path: String,
    pub segment: Weak<Segment>,
}

impl SupersededSegment {
    /// Whether an active reader on `current_era` still holds a strong reference to this segment.
    pub fn is_pinned(&self, current_era: u64) -> bool {
        self.era == current_era && self.segment.strong_count() > 0
    }
}

/// One [`SegmentKey`] selected for compaction along with its ordered input segments.
#[derive(Clone, Debug)]
pub struct PlannedKey {
    pub key: SegmentKey,
    pub inputs: Vec<Arc<Segment>>,
}

/// Deterministic input plan built from an immutable [`View`] snapshot.
#[derive(Clone, Debug)]
pub struct CompactionPlan {
    pub era: u64,
    pub encoding: SegmentEncoding,
    pub groups: Vec<PlannedKey>,
    pub deny: Arc<DenySet>,
}

impl CompactionPlan {
    /// Whether no input segments were selected.
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// All input segment paths selected by this plan, in deterministic order.
    pub fn input_paths(&self) -> Vec<String> {
        self.groups
            .iter()
            .flat_map(|g| g.inputs.iter().map(|s| s.path.clone()))
            .collect()
    }
}

/// Pre-merged, pre-encoded output for one [`SegmentKey`] produced off-owner in Phase 1.
#[derive(Clone, Debug)]
pub struct PreparedKey {
    pub key: SegmentKey,
    pub input_paths: Vec<String>,
    pub input_segments: Vec<Arc<Segment>>,
    /// Deduplicated, canonically sorted, deny-filtered rows (retained until Phase 2 completes so
    /// a concurrent deny fence can re-filter before staging without ever writing an erased byte).
    pub rows: Vec<SegRow>,
    /// Pre-encoded segment bytes (`None` if all rows were dropped by the deny fence).
    pub encoded: Option<Vec<u8>>,
    pub input_rows: u64,
    pub deduped_rows: u64,
    pub denied_rows: u64,
    pub input_bytes: u64,
}

/// Complete off-owner Phase 1 compaction output ready for atomic Phase 2 publication.
#[derive(Clone, Debug)]
pub struct PreparedCompaction {
    pub era: u64,
    pub encoding: SegmentEncoding,
    pub keys: Vec<PreparedKey>,
}

impl PreparedCompaction {
    /// All input segment paths replaced by this prepared compaction.
    pub fn input_paths(&self) -> Vec<String> {
        self.keys
            .iter()
            .flat_map(|k| k.input_paths.iter().cloned())
            .collect()
    }
}

/// What a published compaction hands back to the owner loop to install into its [`View`].
#[derive(Clone, Debug)]
pub struct CompactionDone {
    pub report: CompactionReport,
    pub removed: BTreeSet<String>,
    pub added: Vec<Arc<Segment>>,
    pub superseded: Vec<SupersededSegment>,
}

/// Outcome of [`MetaSide::publish_compaction`].
#[derive(Clone, Debug)]
pub enum CompactionOutcome {
    /// New compacted generation committed durably.
    Done(Box<CompactionDone>),
    /// The group's `era` or live sealed segment set changed before Phase 2 acquired `MetaSide`;
    /// nothing was modified and the caller may plan again cleanly.
    Superseded,
}

/// Result of [`merge_rows`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergedRows {
    pub rows: Vec<SegRow>,
    pub deduped: u64,
    pub denied: u64,
}

/// Deterministically merges `input_rows` belonging to `key` (`D7.3-2`, `D7.3-5`).
///
/// Rules:
/// - Deduplicates ONLY by batch identity `(batch, record_no)` and replication identity
///   `(index, record_no)`. If two rows share either identity with differing `source` or bit-exact
///   `record` contents (or differing `batch` for the same replication identity), returns
///   [`Cause::Corrupt`].
/// - Keeps ALL legitimate duplicate logs (same timestamp, owner_key, body, etc.) that carry
///   distinct record identities (`(batch, record_no)` and `(index, record_no)`).
/// - Preserves out-of-order samples, counter resets, native histogram flavor/schema/bounds/spans/
///   counts/stale distinctions, IEEE-754 float bit patterns (including NaN payloads, `-0.0`, stale
///   markers), and replay dependency checkpoints verbatim.
/// - Drops any row hidden by `deny`.
/// - Emits rows in canonical deterministic order `(owner_key, time_ns, index, record_no, batch)`
///   so any compaction schedule yields identical logical rows and identical compacted segment bytes.
pub fn merge_rows(
    key: &SegmentKey,
    mut input_rows: Vec<SegRow>,
    deny: &DenySet,
) -> Result<MergedRows, Fault> {
    // Step 1: Canonical identity order so duplicate resolution is independent of input segment order.
    input_rows.sort_by(|a, b| {
        a.index
            .cmp(&b.index)
            .then_with(|| a.record_no.cmp(&b.record_no))
            .then_with(|| a.batch.cmp(&b.batch))
            .then_with(|| a.source.cmp(&b.source))
    });

    // Step 2: Deduplicate ONLY by replication identity `(index, record_no)` and batch identity
    // `(source, batch, record_no)` (`D6-5`, `D7.3-5`), failing closed if identical identities carry
    // divergent content. Distinct sources sharing a `batch` ID stay distinct.
    let mut unique: Vec<SegRow> = Vec::with_capacity(input_rows.len());
    let mut by_batch: BTreeMap<(Id, Id, u16), usize> = BTreeMap::new();
    let mut by_repl: BTreeMap<(u64, u16), usize> = BTreeMap::new();
    let mut deduped = 0u64;

    for row in input_rows {
        if row.record.kind != key.kind {
            return Err(corrupt());
        }
        let batch_id = (row.source, row.batch, row.record_no);
        let repl_id = (row.index, row.record_no);

        if let Some(&prev_ix) = by_repl.get(&repl_id) {
            let prev = &unique[prev_ix];
            if prev.batch != row.batch || prev.source != row.source || prev.record != row.record {
                return Err(corrupt());
            }
            deduped += 1;
            continue;
        }
        if let Some(&prev_ix) = by_batch.get(&batch_id) {
            let prev = &unique[prev_ix];
            if prev.record != row.record {
                return Err(corrupt());
            }
            deduped += 1;
            continue;
        }

        let ix = unique.len();
        by_batch.insert(batch_id, ix);
        by_repl.insert(repl_id, ix);
        unique.push(row);
    }

    // Step 3: Filter out rows hidden by the deny fence (`D12` / erasure invariant).
    let mut rows = Vec::with_capacity(unique.len());
    let mut denied = 0u64;
    for row in unique {
        if deny.hides(key.org, key.project, row.record.kind, row.record.time_ns) {
            denied += 1;
            continue;
        }
        rows.push(row);
    }

    // Step 4: Canonical series-and-time order for deterministic output and optimal delta/dict
    // page compression. Preserves every out-of-order sample, duplicate log, reset, and checkpoint.
    rows.sort_by(|a, b| {
        a.record
            .owner_key
            .cmp(&b.record.owner_key)
            .then_with(|| a.record.time_ns.cmp(&b.record.time_ns))
            .then_with(|| a.index.cmp(&b.index))
            .then_with(|| a.record_no.cmp(&b.record_no))
            .then_with(|| a.batch.cmp(&b.batch))
    });

    Ok(MergedRows {
        rows,
        deduped,
        denied,
    })
}

/// Plans a deterministic local compaction pass from the current immutable [`View`] and published
/// [`DenySet`], without holding any owner or metadata lock.
pub fn plan_compaction(
    view: &View,
    deny: Arc<DenySet>,
    policy: CompactionPolicy,
) -> Option<CompactionPlan> {
    let min_segs = policy.min_segments_per_key.max(1);
    let max_segs = policy.max_segments_per_pass.max(1);
    let mut grouped: BTreeMap<SegmentKey, Vec<Arc<Segment>>> = BTreeMap::new();
    for seg in &view.segments.segments {
        let h = &seg.header;
        let key = SegmentKey {
            org: h.org,
            project: h.project,
            kind: h.kind,
            source_class: h.source_class,
            policy_epoch: h.policy_epoch,
            day: day_of(h.min_time_ns),
        };
        grouped.entry(key).or_default().push(seg.clone());
    }

    let mut groups = Vec::new();
    let mut total_inputs = 0usize;
    for (key, mut segs) in grouped {
        segs.sort_by(|a, b| a.path.cmp(&b.path));
        let has_denied = segs.iter().any(|s| {
            deny.may_hide(
                s.header.org,
                s.header.project,
                s.header.kind,
                s.header.min_time_ns,
                s.header.max_time_ns,
            )
        });
        let needs_reencode = policy.reencode_single
            && segs
                .iter()
                .any(|s| s.header.encoding != policy.encoding.code());
        let eligible = segs.len() >= min_segs || needs_reencode || has_denied;
        if !eligible {
            continue;
        }
        let remaining = max_segs.saturating_sub(total_inputs);
        if remaining == 0 {
            break;
        }
        if segs.len() > remaining {
            if !groups.is_empty() {
                break;
            }
            // Single key exceeds the pass budget: compact a deterministic prefix only if the
            // truncated slice still satisfies eligibility (never churn 1 already-encoded segment).
            segs.truncate(remaining);
            let still_denied = segs.iter().any(|s| {
                deny.may_hide(
                    s.header.org,
                    s.header.project,
                    s.header.kind,
                    s.header.min_time_ns,
                    s.header.max_time_ns,
                )
            });
            let still_reencode = policy.reencode_single
                && segs
                    .iter()
                    .any(|s| s.header.encoding != policy.encoding.code());
            if segs.len() < min_segs && !still_reencode && !still_denied {
                continue;
            }
        }
        total_inputs += segs.len();
        groups.push(PlannedKey { key, inputs: segs });
    }

    if groups.is_empty() {
        return None;
    }
    Some(CompactionPlan {
        era: view.era,
        encoding: policy.encoding,
        groups,
        deny,
    })
}

/// Phase 1 (off-owner): reads all input segments in `plan`, verifies headers/CRCs, merges and
/// deduplicates rows deterministically, filters denied rows, and encodes sealed pages.
///
/// Runs completely outside the group owner loop and without acquiring `MetaSide`.
pub fn build_compaction_off_owner<F>(
    plan: CompactionPlan,
    mut read_segment: F,
) -> Result<PreparedCompaction, Fault>
where
    F: FnMut(&str) -> Result<Vec<u8>, Fault>,
{
    let mut keys = Vec::with_capacity(plan.groups.len());
    for group in plan.groups {
        let mut all_rows: Vec<SegRow> = Vec::new();
        let mut input_paths = Vec::with_capacity(group.inputs.len());
        let mut input_bytes = 0u64;
        for seg in &group.inputs {
            let bytes = read_segment(&seg.path)?;
            input_bytes = input_bytes.saturating_add(bytes.len() as u64);
            let (header, rows) = segment::decode(&bytes)?;
            if header.org != group.key.org
                || header.project != group.key.project
                || header.kind != group.key.kind
                || header.source_class != group.key.source_class
                || header.policy_epoch != group.key.policy_epoch
            {
                return Err(corrupt());
            }
            all_rows.extend(rows);
            input_paths.push(seg.path.clone());
        }
        let input_rows = all_rows.len() as u64;
        let merged = merge_rows(&group.key, all_rows, &plan.deny)?;
        let encoded = if merged.rows.is_empty() {
            None
        } else {
            Some(encode_with_encoding(
                &group.key,
                &merged.rows,
                plan.encoding,
            )?)
        };
        keys.push(PreparedKey {
            key: group.key,
            input_paths,
            input_segments: group.inputs,
            rows: merged.rows,
            encoded,
            input_rows,
            deduped_rows: merged.deduped,
            denied_rows: merged.denied,
            input_bytes,
        });
    }
    Ok(PreparedCompaction {
        era: plan.era,
        encoding: plan.encoding,
        keys,
    })
}

impl<X: DurableDisk + Send + 'static> MetaSide<X>
where
    X::File: Send + Sync + 'static,
{
    /// Phase 2 (atomic generation publication): verifies `prepared` against the live generation,
    /// re-filters against the current `ApplyState` deny set so compaction never writes an erased
    /// byte, stages and reads back compacted segments, commits the new generation via CAS, and
    /// returns the new segments and superseded segment handles.
    pub fn publish_compaction(
        &mut self,
        prepared: PreparedCompaction,
    ) -> Result<CompactionOutcome, Fault> {
        self.ensure_store()?;
        if prepared.era != self.wal_generation {
            return Ok(CompactionOutcome::Superseded);
        }
        let Some(live) = self.root.live_paths() else {
            return Err(Fault::from(Cause::Closing));
        };
        for pk in &prepared.keys {
            for path in &pk.input_paths {
                if !live.sealed.contains(path) {
                    return Ok(CompactionOutcome::Superseded);
                }
            }
        }

        // Forced manifest merges before staging so the root stays within capacity (ruling R-24).
        let mut forced_merges = 0u32;
        while self.root.manifest_segments() > MAX_MANIFEST_SEGMENTS / 2 {
            match self.root.merge_next(Some(self.generation), true) {
                Ok(Some(merged)) => {
                    self.generation = merged.generation;
                    forced_merges += 1;
                }
                Ok(None) => break,
                Err(e) => return Err(self.map_root_fault(e)),
            }
        }

        // Clean up any unpublished staging directories left behind by an earlier crashed compaction
        // or cut before allocating the next generation number.
        self.discard_unpublished()?;
        let generation = self
            .root
            .next_generation()
            .map_err(|e| self.map_root_fault(e))?;
        let before = Disk::bytes_submitted(&self.disk);

        // Re-check against the latest authoritative DenySet before staging ANY byte to disk so
        // a deny fence committed while Phase 1 ran is strictly respected (`D12` / erasure safety).
        let current_deny = self.apply.deny_set();
        let mut built: Vec<Built> = Vec::with_capacity(prepared.keys.len());
        let mut removed_paths: Vec<String> = Vec::new();
        let mut superseded: Vec<SupersededSegment> = Vec::new();
        let mut stats = CompactionStats::default();

        for pk in prepared.keys {
            stats.input_segments += pk.input_paths.len();
            stats.input_rows = stats.input_rows.saturating_add(pk.input_rows);
            stats.deduped_rows = stats.deduped_rows.saturating_add(pk.deduped_rows);
            stats.denied_rows = stats.denied_rows.saturating_add(pk.denied_rows);
            stats.input_bytes = stats.input_bytes.saturating_add(pk.input_bytes);
            removed_paths.extend(pk.input_paths.iter().cloned());
            for seg in &pk.input_segments {
                superseded.push(SupersededSegment {
                    era: self.wal_generation,
                    path: seg.path.clone(),
                    segment: Arc::downgrade(seg),
                });
            }

            let mut needs_refilter = false;
            for row in &pk.rows {
                if current_deny.hides(
                    pk.key.org,
                    pk.key.project,
                    row.record.kind,
                    row.record.time_ns,
                ) {
                    needs_refilter = true;
                    break;
                }
            }

            let (final_rows_len, final_bytes) = if needs_refilter {
                let mut filtered = Vec::with_capacity(pk.rows.len());
                for row in pk.rows {
                    if current_deny.hides(
                        pk.key.org,
                        pk.key.project,
                        row.record.kind,
                        row.record.time_ns,
                    ) {
                        stats.denied_rows = stats.denied_rows.saturating_add(1);
                    } else {
                        filtered.push(row);
                    }
                }
                if filtered.is_empty() {
                    (0u64, None)
                } else {
                    let bytes = encode_with_encoding(&pk.key, &filtered, prepared.encoding)?;
                    (filtered.len() as u64, Some(bytes))
                }
            } else {
                (pk.rows.len() as u64, pk.encoded)
            };

            if let Some(bytes) = final_bytes {
                let name = file_name(&pk.key, 0);
                let path = sealed_path(generation, &name);
                let segment = Segment::open(&path, &bytes)?;
                stats.output_segments += 1;
                stats.output_rows = stats.output_rows.saturating_add(final_rows_len);
                stats.output_bytes = stats.output_bytes.saturating_add(bytes.len() as u64);
                built.push(Built {
                    name,
                    bytes,
                    segment: Arc::new(segment),
                });
            }
        }

        // Stage every new sealed segment and verify read-back before publishing (`O110-15`).
        let staged = (|| {
            for file in &built {
                self.root
                    .stage_file(generation, &file.name, &file.bytes)
                    .map_err(|e| self.map_root_fault(e))?;
            }
            let mut disk = self.disk.clone();
            let base = disk.root();
            for file in &built {
                let found = read_file(&mut disk, &base.join(sealed_path(generation, &file.name)))
                    .map_err(read_fault)?;
                if found != file.bytes {
                    return Err(corrupt());
                }
            }
            Ok(())
        })();
        if let Err(fault) = staged {
            let _ = self.root.discard(generation);
            return Err(fault);
        }
        self.crash.hit("compact_staged");

        // Atomic CAS commit of the new generation root: preserves WAL, metadata database (and all
        // Task 2.18 metadata tables), sealed cut, uncompacted segments, snapshots, conf_state, and
        // retained WAL manifests; removes ONLY the compacted input segment paths.
        let publication = Publication {
            cut: self.apply.sealed_cut(),
            deny_generation: 0,
            mutable: mutable_files_pair(&self.group, self.wal_generation, self.meta_generation),
            remove: removed_paths.clone(),
        };
        let committed = match self
            .root
            .commit(generation, Some(self.generation), &publication)
        {
            Ok(committed) => committed,
            Err(e) => {
                let fault = self.map_root_fault(e);
                if fault.retryable() {
                    let _ = self.root.discard(generation);
                }
                return Err(fault);
            }
        };
        self.generation = generation;
        self.crash.hit("compact_committed");
        let bytes_written = Disk::bytes_submitted(&self.disk) - before;

        // Optional bounded post-commit manifest merge (failure does not undo the published compaction).
        let mut manifest_segments = committed.segments;
        let mut record_error = committed.record_error.as_ref().map(record_fault);
        let (merge_generation, merge_error) = match self.root.merge_next(Some(generation), false) {
            Ok(Some(merged)) => {
                self.generation = merged.generation;
                manifest_segments = merged.segments;
                record_error = record_error.or(merged.record_error.as_ref().map(record_fault));
                (Some(merged.generation), None)
            }
            Ok(None) => (None, None),
            Err(e) => (None, Some(self.map_root_fault(e))),
        };

        let added: Vec<Arc<Segment>> = built.into_iter().map(|b| b.segment).collect();
        let added_paths: Vec<String> = added.iter().map(|s| s.path.clone()).collect();
        let removed: BTreeSet<String> = removed_paths.iter().cloned().collect();
        let report = CompactionReport {
            generation,
            stats,
            removed_paths,
            added_paths,
            bytes_written,
            manifest_segments,
            merge_generation,
            forced_merges,
            merge_error,
            record_error,
        };
        Ok(CompactionOutcome::Done(Box::new(CompactionDone {
            report,
            removed,
            added,
            superseded,
        })))
    }

    /// Reclaims superseded segment files left behind by compaction once no active scan on the
    /// current `era` pins them, no open read handle holds them, and `guard` permits removal.
    pub fn reclaim_compacted(
        &mut self,
        source: &StoreSource<X>,
        superseded: &mut Vec<SupersededSegment>,
        guard: &dyn EraseGuard,
    ) -> Result<usize, Fault> {
        if self.pending.is_some() {
            return Ok(0);
        }
        let Some(live) = self.root.live_paths() else {
            return Err(Fault::from(Cause::Closing));
        };
        let mut disk = self.disk.clone();
        let base = disk.root();
        let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
        let mut iter = std::mem::take(superseded).into_iter();
        let mut kept = Vec::new();
        let mut removed = 0usize;
        let mut err: Option<Fault> = None;

        while let Some(entry) = iter.next() {
            if live.sealed.contains(&entry.path) {
                continue;
            }
            if entry.is_pinned(self.wal_generation) {
                kept.push(entry);
                continue;
            }
            if guard.veto(&entry.path, FileClass::Segment).is_some() {
                kept.push(entry);
                continue;
            }
            if !source.try_close_idle_segment(&entry.path) {
                kept.push(entry);
                continue;
            }
            let path = base.join(&entry.path);
            if let Err(e) = disk.remove_if_exists(&path) {
                kept.push(entry);
                kept.extend(iter);
                err = Some(write_fault(e));
                break;
            }
            if let Some(parent) = path.parent() {
                dirs.insert(parent.to_path_buf());
            }
            removed += 1;
        }
        *superseded = kept;
        if let Some(fault) = err {
            return Err(fault);
        }
        for dir in &dirs {
            disk.sync_dir(dir).map_err(write_fault)?;
        }
        Ok(removed)
    }
}
