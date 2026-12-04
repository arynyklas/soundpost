//! PR-7 bounded retained WAL tail: canonical manifest provenance, retention policy, replay across superseded WAL
//! generations, and fail-closed hole detection (Task 2.8, row `D7.1-24`).
//!
//! At a WAL-rotating cut the superseded generation's WAL segments that hold entries from
//! `retain_from = min(apply_cut, slowest_connected_voter_match + 1)` stay on disk read-only and are adopted into the
//! generation root's manifest (verified under R-2 incremental and background-pass rules) without rewriting a single
//! frame. Their canonical provenance lives in the sealed file `gen-<n>/retained.sprt` (`SPRT` v1, CRC-32C):
//! generation, segment number, certified frontier & length, bounded `{first, last}` index/term ranges, predecessor
//! anchor, truncation ancestry, and immutable SHA-256 digest. A segment carried across repeated cuts is never rehashed
//! on the write path; it is dropped on the first cut after nothing needs it, when `retain_cap` is exceeded, and
//! unconditionally on erasure.

use std::collections::BTreeSet;

use sp_durablefs::Member;
use sp_model::{Cause, Fault, Id};

use crate::entry::{Reader, Writer};

use super::frame::{Kind, Position, crc32c, decode_truncate, frame_len};
use super::frontier::valid_unit;
use super::index::LogIndex;
use super::segment::{Locator, read_frame_at};

/// The name of the retained-tail provenance file inside a generation directory (`gen-<n>/retained.sprt`).
pub const RETAINED_FILE: &str = "retained.sprt";
/// Format version of `retained.sprt`.
pub const RETAINED_VERSION: u32 = 1;
/// Default maximum number of retained read-only WAL segments across superseded generations (`format-v1.md`).
pub const DEFAULT_RETAIN_CAP_SEGMENTS: usize = 16;
/// Default maximum total bytes of retained read-only WAL segments across superseded generations (`format-v1.md`).
pub const DEFAULT_RETAIN_CAP_BYTES: u64 = 256 * 1024 * 1024;

const MAGIC: [u8; 4] = *b"SPRT";
const MAX_PATH: usize = 4096;
const MAX_TRUNCATIONS_PER_SEG: usize = 4096;

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// Retention bounds and slowest-voter watermark consulted at a WAL-rotating cut (PR-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainPolicy {
    /// Slowest connected voter's match index (`None` when no connected voter needs retained entries below `apply_cut`).
    pub slowest_voter_match: Option<u64>,
    /// Maximum number of retained read-only WAL segments.
    pub max_segments: usize,
    /// Maximum total byte length of retained read-only WAL segments.
    pub max_bytes: u64,
}

impl Default for RetainPolicy {
    fn default() -> RetainPolicy {
        RetainPolicy {
            slowest_voter_match: None,
            max_segments: DEFAULT_RETAIN_CAP_SEGMENTS,
            max_bytes: DEFAULT_RETAIN_CAP_BYTES,
        }
    }
}

impl RetainPolicy {
    /// Desired retention floor before applying segment/byte caps:
    /// `min(apply_cut, slowest_voter_match + 1)` when a connected voter trails `apply_cut`, else `apply_cut + 1`.
    pub fn desired_retain_from(&self, apply_cut: u64) -> u64 {
        match self.slowest_voter_match {
            Some(m) if m < apply_cut => m.saturating_add(1).min(apply_cut).max(1),
            _ => apply_cut.saturating_add(1),
        }
    }
}

/// Per-segment certified summary maintained by [`super::WalCore`] and rebuilt by [`super::recover`], so a cut builds
/// [`RetainedSegmentMeta`] without rescanning segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalSegmentSummary {
    pub segment: u64,
    pub certified_len: u64,
    pub certified_frontier_offset: u64,
    pub certified_frontier_ordinal: u64,
    pub certified_frontier_checksum: u32,
    pub has_frames: bool,
    pub has_entries: bool,
    pub first_index: u64,
    pub first_term: u64,
    pub last_index: u64,
    pub last_term: u64,
    pub predecessor_index: u64,
    pub predecessor_term: u64,
    /// Ordered `from_index` values of every `Kind::Truncate` frame certified inside this segment.
    pub truncations: Vec<u64>,
}

/// Canonical provenance of one read-only retained WAL segment recorded in `retained.sprt`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedSegmentMeta {
    /// Relative path under the domain root (e.g. `wal/seg-00000000000000000000`).
    pub path: String,
    pub wal_generation: u64,
    pub segment: u64,
    /// Frame alignment unit of the WAL generation that wrote this segment.
    pub unit: u32,
    /// Exact certified byte length of the segment file (equals `SealedFile::len`).
    pub certified_len: u64,
    pub certified_frontier_offset: u64,
    pub certified_frontier_ordinal: u64,
    pub certified_frontier_checksum: u32,
    pub has_entries: bool,
    pub first_index: u64,
    pub first_term: u64,
    pub last_index: u64,
    pub last_term: u64,
    pub predecessor_index: u64,
    pub predecessor_term: u64,
    /// Ordered `from_index` values of `Kind::Truncate` frames in this segment (truncation ancestry).
    pub truncations: Vec<u64>,
    /// Pinned immutable SHA-256 digest of the segment file (equals `SealedFile::digest`).
    pub sha256: [u8; 32],
}

/// Canonical manifest of the retained WAL segments preceding the live WAL generation (`gen-<n>/retained.sprt`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetainedManifest {
    pub group: Id,
    /// The live WAL file generation that follows `segments`.
    pub live_wal_generation: u64,
    /// The clamped `first_index` after the cut (`>= 1`).
    pub retain_from: u64,
    /// Preserved `term(retain_from - 1)`.
    pub predecessor_term: u64,
    pub max_segments: u32,
    pub max_bytes: u64,
    /// Retained WAL segments in strictly ascending `(wal_generation, segment)` order.
    pub segments: Vec<RetainedSegmentMeta>,
}

impl RetainedManifest {
    /// Encodes this manifest as `SPRT` version 1 with trailing CRC-32C.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&MAGIC);
        w.u32(RETAINED_VERSION);
        w.id(&self.group);
        w.u64(self.live_wal_generation);
        w.u64(self.retain_from);
        w.u64(self.predecessor_term);
        w.u32(self.max_segments);
        w.u64(self.max_bytes);
        w.u32(u32::try_from(self.segments.len()).unwrap_or(u32::MAX));
        for seg in &self.segments {
            w.u16(u16::try_from(seg.path.len()).unwrap_or(u16::MAX));
            w.raw(seg.path.as_bytes());
            w.u64(seg.wal_generation);
            w.u64(seg.segment);
            w.u32(seg.unit);
            w.u64(seg.certified_len);
            w.u64(seg.certified_frontier_offset);
            w.u64(seg.certified_frontier_ordinal);
            w.u32(seg.certified_frontier_checksum);
            w.u8(u8::from(seg.has_entries));
            w.u64(seg.first_index);
            w.u64(seg.first_term);
            w.u64(seg.last_index);
            w.u64(seg.last_term);
            w.u64(seg.predecessor_index);
            w.u64(seg.predecessor_term);
            w.u32(u32::try_from(seg.truncations.len()).unwrap_or(u32::MAX));
            for &from in &seg.truncations {
                w.u64(from);
            }
            w.raw(&seg.sha256);
        }
        let crc = crc32c(&w.0);
        w.u32(crc);
        w.0
    }

    /// Decodes `SPRT` version 1, verifying checksum, bounds, strict ordering and no duplicate paths.
    pub fn decode(bytes: &[u8]) -> Result<RetainedManifest, Fault> {
        if bytes.len() < 4 + 4 + 16 + 8 + 8 + 8 + 4 + 8 + 4 + 4 {
            return Err(corrupt());
        }
        let (body, tail) = bytes.split_at(bytes.len() - 4);
        let want_crc = u32::from_le_bytes(tail.try_into().map_err(|_| corrupt())?);
        if crc32c(body) != want_crc {
            return Err(corrupt());
        }
        let mut r = Reader::new(body);
        if r.array::<4>()? != MAGIC || r.u32()? != RETAINED_VERSION {
            return Err(corrupt());
        }
        let group = r.id()?;
        let live_wal_generation = r.u64()?;
        let retain_from = r.u64()?;
        let predecessor_term = r.u64()?;
        let max_segments = r.u32()?;
        let max_bytes = r.u64()?;
        let seg_count = r.u32()? as usize;
        if retain_from == 0 || live_wal_generation == 0 {
            return Err(corrupt());
        }
        // Bound allocation by remaining bytes (each segment is at least 120 bytes).
        if seg_count.saturating_mul(120) > r.left() {
            return Err(corrupt());
        }
        let mut segments = Vec::with_capacity(seg_count);
        let mut seen_paths = BTreeSet::new();
        let mut prev_key: Option<(u64, u64)> = None;
        for _ in 0..seg_count {
            let path_len = usize::from(r.u16()?);
            if path_len == 0 || path_len > MAX_PATH {
                return Err(corrupt());
            }
            let path = String::from_utf8(r.raw(path_len)?.to_vec()).map_err(|_| corrupt())?;
            if !seen_paths.insert(path.clone()) {
                return Err(corrupt());
            }
            let wal_generation = r.u64()?;
            let segment = r.u64()?;
            if wal_generation == 0 || wal_generation >= live_wal_generation {
                return Err(corrupt());
            }
            let key = (wal_generation, segment);
            if prev_key.is_some_and(|prev| prev >= key) {
                return Err(corrupt());
            }
            prev_key = Some(key);
            let unit = r.u32()?;
            if !valid_unit(unit) {
                return Err(corrupt());
            }
            let certified_len = r.u64()?;
            let certified_frontier_offset = r.u64()?;
            let certified_frontier_ordinal = r.u64()?;
            let certified_frontier_checksum = r.u32()?;
            let has_entries = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(corrupt()),
            };
            let first_index = r.u64()?;
            let first_term = r.u64()?;
            let last_index = r.u64()?;
            let last_term = r.u64()?;
            let predecessor_index = r.u64()?;
            let predecessor_term_seg = r.u64()?;
            let trunc_count = r.u32()? as usize;
            if trunc_count > MAX_TRUNCATIONS_PER_SEG || trunc_count.saturating_mul(8) > r.left() {
                return Err(corrupt());
            }
            let mut truncations = Vec::with_capacity(trunc_count);
            for _ in 0..trunc_count {
                truncations.push(r.u64()?);
            }
            let sha256 = r.array::<32>()?;
            segments.push(RetainedSegmentMeta {
                path,
                wal_generation,
                segment,
                unit,
                certified_len,
                certified_frontier_offset,
                certified_frontier_ordinal,
                certified_frontier_checksum,
                has_entries,
                first_index,
                first_term,
                last_index,
                last_term,
                predecessor_index,
                predecessor_term: predecessor_term_seg,
                truncations,
                sha256,
            });
        }
        if r.left() != 0 {
            return Err(corrupt());
        }
        Ok(RetainedManifest {
            group,
            live_wal_generation,
            retain_from,
            predecessor_term,
            max_segments,
            max_bytes,
            segments,
        })
    }

    /// Replays all retained WAL segments in chronological order, verifying every frame's checksum, position,
    /// truncation ancestry, certified frontier and strict contiguity up to `(live_base_index, live_base_term)`,
    /// then clamps the resulting [`LogIndex`] to `retain_from` and verifies `term(retain_from - 1) == predecessor_term`.
    /// Any hole, missing segment, mismatch or corruption fails closed with `Cause::Corrupt`.
    pub fn replay_segments<D: Member>(
        &self,
        disk: &mut D,
        wal_group: u64,
        live_base_index: u64,
        live_base_term: u64,
    ) -> Result<LogIndex, Fault> {
        let anchor_index = self.retain_from.checked_sub(1).ok_or_else(corrupt)?;
        if self.segments.is_empty() {
            // No retained segments: available range must start right after live_base_index.
            if anchor_index != live_base_index || self.predecessor_term != live_base_term {
                return Err(corrupt());
            }
            return Ok(LogIndex::empty(live_base_index, live_base_term));
        }

        // Start LogIndex at the oldest retained segment's predecessor anchor.
        let oldest = &self.segments[0];
        let mut index = LogIndex::empty(oldest.predecessor_index, oldest.predecessor_term);
        let mut prev_seg: Option<&RetainedSegmentMeta> = None;

        for seg in &self.segments {
            if let Some(prev) = prev_seg {
                // Within one WAL generation, retained segments must be contiguous by segment number and ordinal:
                // no segment (not even a HardState-only or Truncate-only segment) may be omitted!
                if prev.wal_generation == seg.wal_generation && seg.segment != prev.segment + 1 {
                    return Err(corrupt());
                }
            }
            if index.last_index() != seg.predecessor_index
                || index.term_at(seg.predecessor_index) != Some(seg.predecessor_term)
            {
                return Err(corrupt());
            }
            let expected_first_ordinal = if seg.segment == 0 {
                Some(0)
            } else {
                prev_seg
                    .filter(|prev| prev.wal_generation == seg.wal_generation)
                    .map(|prev| prev.certified_frontier_ordinal.saturating_add(1))
            };
            self.replay_one(disk, wal_group, seg, expected_first_ordinal, &mut index)?;
            prev_seg = Some(seg);
        }

        // Strict contiguity check against the live WAL base: no hole between the retained tail and the live WAL!
        if index.last_index() != live_base_index
            || index.term_at(live_base_index) != Some(live_base_term)
        {
            return Err(corrupt());
        }

        // Clamp available range to `retain_from`, preserving and verifying `term(retain_from - 1)`.
        if self.retain_from < index.first_index()
            || self.retain_from > live_base_index.saturating_add(1)
        {
            return Err(corrupt());
        }
        index.compact_to(self.retain_from).map_err(|_| corrupt())?;
        if index.anchor() != (anchor_index, self.predecessor_term) {
            return Err(corrupt());
        }
        Ok(index)
    }

    fn replay_one<D: Member>(
        &self,
        disk: &mut D,
        wal_group: u64,
        seg: &RetainedSegmentMeta,
        expected_first_ordinal: Option<u64>,
        index: &mut LogIndex,
    ) -> Result<(), Fault> {
        let path = disk.root().join(&seg.path);
        let file = disk.open(&path).map_err(crate::store::read_fault)?;
        let len_res = disk.len(file).map_err(crate::store::read_fault);
        let file_len = match len_res {
            Ok(l) => l,
            Err(e) => {
                disk.close(file);
                return Err(e);
            }
        };
        if file_len != seg.certified_len {
            disk.close(file);
            return Err(corrupt());
        }
        let result =
            self.replay_open_file(disk, file, wal_group, seg, expected_first_ordinal, index);
        disk.close(file);
        result
    }

    fn replay_open_file<D: Member>(
        &self,
        disk: &mut D,
        file: D::File,
        wal_group: u64,
        seg: &RetainedSegmentMeta,
        expected_first_ordinal: Option<u64>,
        index: &mut LogIndex,
    ) -> Result<(), Fault> {
        let mut offset = 0u64;
        let mut last_frame_meta: Option<(u64, u64, u32)> = None;
        let mut observed_truncs: Vec<u64> = Vec::new();
        let mut first_entry: Option<(u64, u64)> = None;
        let mut expected_ordinal = expected_first_ordinal;

        while offset < seg.certified_len {
            let at = Position {
                group: wal_group,
                generation: seg.wal_generation,
                segment: seg.segment,
                offset,
            };
            let frame = read_frame_at(disk, file, seg.certified_len, at, seg.unit).map_err(
                |f| match f {
                    super::segment::FrameFault::Io(e) => crate::store::read_fault(e),
                    super::segment::FrameFault::Corrupt(_) => corrupt(),
                },
            )?;
            if let Some(want_ord) = expected_ordinal
                && frame.ordinal != want_ord
            {
                return Err(corrupt());
            }
            expected_ordinal = Some(frame.ordinal.checked_add(1).ok_or_else(corrupt)?);
            let length = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
            let size = frame_len(length, seg.unit);
            last_frame_meta = Some((offset, frame.ordinal, frame.checksum));

            match frame.kind {
                Kind::Entry => {
                    if first_entry.is_none() {
                        first_entry = Some((frame.index, frame.term));
                    }
                    let loc = Locator {
                        group: wal_group,
                        generation: seg.wal_generation,
                        segment: seg.segment,
                        offset,
                        index: frame.index,
                        term: frame.term,
                    };
                    index.push(loc).map_err(|_| corrupt())?;
                }
                Kind::HardState => {
                    let cur_last = index.last_index();
                    if frame.index != cur_last || index.term_at(cur_last) != Some(frame.term) {
                        return Err(corrupt());
                    }
                }
                Kind::Truncate => {
                    let from_index = decode_truncate(&frame.payload).ok_or_else(corrupt)?;
                    let keep_through = from_index.checked_sub(1).ok_or_else(corrupt)?;
                    if frame.index != keep_through
                        || index.term_at(keep_through) != Some(frame.term)
                    {
                        return Err(corrupt());
                    }
                    index.truncate(from_index).map_err(|_| corrupt())?;
                    observed_truncs.push(from_index);
                }
            }
            offset += size;
        }

        if offset != seg.certified_len {
            return Err(corrupt());
        }
        if observed_truncs != seg.truncations {
            return Err(corrupt());
        }
        if let Some((foff, ford, fcrc)) = last_frame_meta {
            if foff != seg.certified_frontier_offset
                || ford != seg.certified_frontier_ordinal
                || fcrc != seg.certified_frontier_checksum
            {
                return Err(corrupt());
            }
        } else if seg.certified_len != 0 {
            return Err(corrupt());
        }
        if seg.has_entries {
            let (fi, ft) = first_entry.ok_or_else(corrupt)?;
            if fi != seg.first_index || ft != seg.first_term {
                return Err(corrupt());
            }
        } else if first_entry.is_some() {
            return Err(corrupt());
        }
        if index.last_index() != seg.last_index
            || index.term_at(index.last_index()) != Some(seg.last_term)
        {
            return Err(corrupt());
        }
        Ok(())
    }
}
