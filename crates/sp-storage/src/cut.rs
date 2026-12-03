//! Cuts: sealing the window into segments of a new generation (decision D110: "segments are built at apply" and
//! "sealing it writes segments in a new generation"; Task 1.6, Task 1.6b).
//!
//! A cut reads the WAL frames of the commands applied since the last cut (and no others), groups their records by
//! project, kind, day, source class and policy revision, writes one segment file per group into the staged directory of
//! the next generation and publishes that generation through the generation root (compare-and-swap against the
//! current one). The files of the earlier generations stay live (a commit keeps every sealed file of the current
//! generation) and are not read or written again, and the root references them through a bounded number of manifest
//! segments, so the bytes a cut writes are proportional to the new commands, not to the window or to history. A window
//! that made no row (replays, rejections) is sealed all the same, by a generation without segment files. A manifest
//! merge, when one is due, follows as a generation of its own and is accounted apart.
//! Readers hold the view they started with; the owner moves them to the new one by publishing it (an atomic swap).

use std::collections::BTreeMap;
use std::sync::Arc;

use sp_durablefs::sealed_path;
use sp_model::{Cause, Fault, NormalizedBatch, Record};

use crate::segment::{
    SegRow, Segment, SegmentEncoding, SegmentKey, day_of, encode_with_encoding, file_name,
};
use crate::wal::Locator;
use crate::window::Row;

/// What a cut did, for the tests and the owner's accounting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutReport {
    /// The entry the new generation's cut is: every entry up to it is sealed.
    pub cut: u64,
    /// The generation the cut published.
    pub generation: u64,
    /// The WAL frames read to build the segments: exactly the commands since the last cut.
    pub frames_read: u64,
    pub bytes_read: u64,
    /// The names of the segment files written, in their generation directory.
    pub files: Vec<String>,
    /// The bytes handed to the disk by the whole cut (segments, the manifest segment, the root, `CURRENT`, the
    /// verified-set record and the metadata transaction that removes the sealed outcomes), not by the merge that may
    /// follow it.
    pub bytes_written: u64,
    /// The manifest segments the root references after the cut (and the merge, if one ran).
    pub manifest_segments: usize,
    /// The generation of the manifest merge that followed the cut, if one was due.
    pub merge_generation: Option<u64>,
    /// The bytes handed to the disk by that merge (a manifest segment, the root, `CURRENT`, the record): at most the
    /// merge budget, whatever the history.
    pub merge_bytes_written: u64,
    /// Merges that ran before this cut because the root was at capacity (ruling R-24): their bytes are in
    /// `merge_bytes_written` and may exceed the budget; the bound is amortized over the cuts.
    pub forced_merges: u32,
    /// Why the merge failed (the cut is published all the same; the next cut tries again).
    pub merge_error: Option<Fault>,
    /// Why the verified-set record could not be advanced by the cut or the merge (a failed sync latched the domain; the
    /// generation is published all the same).
    pub record_error: Option<Fault>,
    /// The clamped `first_index` after a WAL-rotating retained-tail cut (`None` for a window-only cut).
    pub retain_from: Option<u64>,
    /// Number of read-only retained WAL segments carried in the live generation after this cut.
    pub retained_segments: usize,
    /// The live WAL file generation after this cut.
    pub wal_generation: u64,
}

/// What a cut hands to the owner: the report, and the new sealed segments to add to the view.
#[derive(Clone, Debug)]
pub struct CutDone {
    pub report: CutReport,
    pub segments: Vec<Arc<Segment>>,
}

/// One segment file a cut built: its name, its bytes and its reader-side index.
#[derive(Clone, Debug)]
pub struct Built {
    pub name: String,
    pub bytes: Vec<u8>,
    pub segment: Arc<Segment>,
}

/// Builds the segment files of `rows` (the unsealed rows, in entry order) for generation `generation`. `batch` returns
/// the decoded batch of the frame at a locator; it is called once per distinct locator.
pub fn build(
    generation: u64,
    rows: &[Row],
    batch: &mut dyn FnMut(&Locator) -> Result<NormalizedBatch, Fault>,
) -> Result<Vec<Built>, Fault> {
    build_kept_with_encoding(
        generation,
        rows,
        SegmentEncoding::RowsV1,
        batch,
        &mut |_, _| true,
    )
}

/// Like [`build`], encoding sealed segments with the requested [`SegmentEncoding`]
/// (`RowsV1`, `PagesV1`, or `PagesZstdV1`).
pub fn build_with_encoding(
    generation: u64,
    rows: &[Row],
    encoding: SegmentEncoding,
    batch: &mut dyn FnMut(&Locator) -> Result<NormalizedBatch, Fault>,
) -> Result<Vec<Built>, Fault> {
    build_kept_with_encoding(generation, rows, encoding, batch, &mut |_, _| true)
}

/// [`build`] for the rows `keep` says to keep: it is asked, for each row and the record the row names, whether the record
/// goes into a segment (an erasure drops the rows its predicate matches and keeps the others, row by row).
pub fn build_kept(
    generation: u64,
    rows: &[Row],
    batch: &mut dyn FnMut(&Locator) -> Result<NormalizedBatch, Fault>,
    keep: &mut dyn FnMut(&Row, &Record) -> bool,
) -> Result<Vec<Built>, Fault> {
    build_kept_with_encoding(generation, rows, SegmentEncoding::RowsV1, batch, keep)
}

/// [`build_kept`] with an explicit [`SegmentEncoding`].
pub fn build_kept_with_encoding(
    generation: u64,
    rows: &[Row],
    encoding: SegmentEncoding,
    batch: &mut dyn FnMut(&Locator) -> Result<NormalizedBatch, Fault>,
    keep: &mut dyn FnMut(&Row, &Record) -> bool,
) -> Result<Vec<Built>, Fault> {
    let mut batches: BTreeMap<Locator, NormalizedBatch> = BTreeMap::new();
    let mut groups: BTreeMap<SegmentKey, Vec<SegRow>> = BTreeMap::new();
    for row in rows {
        if let std::collections::btree_map::Entry::Vacant(slot) = batches.entry(row.locator) {
            slot.insert(batch(&row.locator)?);
        }
        let source = &batches[&row.locator];
        let record = source
            .records
            .get(usize::from(row.record))
            .ok_or_else(|| Fault::from(Cause::Corrupt))?
            .clone();
        if !keep(row, &record) {
            continue;
        }
        let key = SegmentKey {
            org: row.org,
            project: row.project,
            kind: row.kind,
            source_class: source.source_class,
            policy_epoch: source.policy_epoch,
            day: day_of(record.time_ns),
        };
        groups.entry(key).or_default().push(SegRow {
            index: row.index,
            batch: row.batch,
            source: source.source,
            record_no: row.record,
            record,
        });
    }
    let mut built = Vec::with_capacity(groups.len());
    for (key, segment_rows) in groups {
        // one file per key in a cut: the key is in the name
        let name = file_name(&key, 0);
        let bytes = encode_with_encoding(&key, &segment_rows, encoding)?;
        let segment = Segment::open(&sealed_path(generation, &name), &bytes)?;
        built.push(Built {
            name,
            bytes,
            segment: Arc::new(segment),
        });
    }
    Ok(built)
}
