//! Recovery: the proven-boundary rule.
//!
//! The frontier file names the *proven prefix* of the WAL: the last certified frame and the hard state, in one of two
//! alternating slots. Opening a WAL:
//!
//! 1. The header and **both** slots must validate (checksum, zero padding, slot number, group, generation, base,
//!    sequence parity, sequences one apart). A slot that fails is media corruption, never a torn update: the WAL
//!    refuses service with [`Corruption`], and nothing falls back to the other slot or to an older state.
//! 2. The slot with the higher sequence is the proven prefix.
//! 3. Every frame from the start of the log up to and including the frame the slot names must validate: checksum,
//!    zero padding, position (group, generation, segment, offset), contiguity of offsets and segments, indexes one
//!    after the other, hard-state frames at the position of the last entry, and the last frame must be the one the slot
//!    describes (index, term, checksum, length); the last hard-state frame must equal the slot's hard state. Any
//!    failure inside the proven prefix is [`Corruption`]: a record that was certified and released against must never
//!    be dropped as a torn tail (controller ruling R-1, which keeps D16's rule inside the certified prefix).
//! 4. Everything beyond the proven prefix was never certified, nothing released depended on it, and it is
//!    truncated, even a complete frame with a good checksum or a bad one: the tail of the segment holding the last
//!    certified frame is cut off and every later segment is removed. [`recover`] only reports the ranges
//!    ([`Truncated`]); [`open`] applies them (and syncs them) before the WAL is used again.
//!
//! The proven prefix can be longer than any live sync reported: a frontier write whose sync failed or never returned
//! may have landed, and recovery then proves the longer prefix (the model's recovery proof, I-model-11). That is sound
//! because a frontier write is only issued after the frames it names are synced and the directory entry of every
//! segment up to them is synced.

use sp_durablefs::DurableDisk;
use sp_sim::{Disk, DiskError};

use super::frame::{HardState, Kind, Position, decode_truncate, frame_len};
use super::frontier::{
    FrontierHeader, MAX_UNIT, REGION, Slot, SlotFrame, decode_header, decode_slot, frame_align,
    slot_offset,
};
use super::index::LogIndex;
use super::retained::WalSegmentSummary;
use super::segment::{FrameFault, Locator, WalPaths, parse_segment_name, read_frame_at};

/// The last certified frame, as recovery or the core knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameRef {
    pub locator: Locator,
    pub kind: Kind,
    /// The payload length in the frame's header.
    pub length: u32,
    pub checksum: u32,
}

/// The proven prefix of a WAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proven {
    pub group: u64,
    pub generation: u64,
    /// The atomic write unit recorded at creation.
    pub unit: u32,
    /// The snapshot cut the WAL starts after.
    pub base_index: u64,
    pub base_term: u64,
    /// The sequence of the frontier slot that proves the prefix.
    pub seq: u64,
    /// The last certified frame; `None` for an empty log.
    pub last: Option<FrameRef>,
    /// Where the next frame goes: the end of the last certified frame (segment 0, offset 0 for an empty log).
    pub tail_segment: u64,
    pub tail_offset: u64,
    /// The last certified entry (the base when there is none).
    pub last_index: u64,
    pub last_term: u64,
    /// The last certified hard state (the seed at the cut when none was written).
    pub hard_state: HardState,
    /// The number of certified frames, entries and hard states.
    pub frames: u64,
}

/// A range of a segment file recovery drops: `from..to` bytes of segment `segment`; the whole file when `removed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Truncated {
    pub segment: u64,
    pub from: u64,
    pub to: u64,
    /// The segment lies wholly beyond the proven prefix and is removed (`from` is 0).
    pub removed: bool,
}

/// What recovery found: the proven prefix, the ranges beyond it, the canonical in-memory [`LogIndex`] and per-segment
/// certified summaries for retained-tail cuts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    pub proven: Proven,
    pub truncated: Vec<Truncated>,
    pub index: LogIndex,
    pub segment_summaries: Vec<WalSegmentSummary>,
}

/// Media corruption inside what the WAL promised: the store refuses service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Corruption {
    /// The frontier header does not validate, names another group or generation, or the file is cut short.
    FrontierHeader(String),
    /// A frontier slot fails its checksum, padding or position check, or disagrees with the header.
    FrontierSlot { slot: u8, reason: String },
    /// The two slots are not one sequence apart.
    FrontierPair(String),
    /// A segment file of the proven prefix is missing.
    SegmentMissing { segment: u64 },
    /// A segment ends before the frame the proven prefix needs there.
    SegmentShort { segment: u64, offset: u64 },
    /// A frame inside the proven prefix fails its checksum, padding or header check.
    Frame {
        segment: u64,
        offset: u64,
        reason: String,
    },
    /// A frame inside the proven prefix is valid, but of another position.
    FramePosition { segment: u64, offset: u64 },
    /// A frame inside the proven prefix claims a length above the bound.
    FrameTooLarge {
        segment: u64,
        offset: u64,
        length: u32,
    },
    /// Indexes or hard-state frames inside the proven prefix are out of order.
    Sequence {
        segment: u64,
        offset: u64,
        reason: String,
    },
    /// The frame the frontier names is not the frame found there.
    FrontierMismatch(String),
    /// The last hard-state frame is not the hard state the frontier records.
    HardStateMismatch,
    /// The certified hard state's commit index lies above the certified last index of the log.
    CommitBeyondLog { commit: u64, last_index: u64 },
}

impl core::fmt::Display for Corruption {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Corruption::FrontierHeader(why) => write!(f, "the frontier header is corrupt: {why}"),
            Corruption::FrontierSlot { slot, reason } => {
                write!(f, "frontier slot {slot} is corrupt: {reason}")
            }
            Corruption::FrontierPair(why) => write!(f, "the frontier slots disagree: {why}"),
            Corruption::SegmentMissing { segment } => {
                write!(f, "segment {segment} of the proven prefix is missing")
            }
            Corruption::SegmentShort { segment, offset } => {
                write!(
                    f,
                    "segment {segment} ends before the frame at offset {offset}"
                )
            }
            Corruption::Frame {
                segment,
                offset,
                reason,
            } => write!(
                f,
                "frame at segment {segment} offset {offset} is corrupt: {reason}"
            ),
            Corruption::FramePosition { segment, offset } => write!(
                f,
                "the frame at segment {segment} offset {offset} is a valid frame of another position"
            ),
            Corruption::FrameTooLarge {
                segment,
                offset,
                length,
            } => write!(
                f,
                "the frame at segment {segment} offset {offset} claims {length} payload bytes"
            ),
            Corruption::Sequence {
                segment,
                offset,
                reason,
            } => write!(
                f,
                "the frame at segment {segment} offset {offset} is out of order: {reason}"
            ),
            Corruption::FrontierMismatch(why) => {
                write!(f, "the frontier does not match the log: {why}")
            }
            Corruption::HardStateMismatch => {
                write!(
                    f,
                    "the last hard-state frame is not the frontier's hard state"
                )
            }
            Corruption::CommitBeyondLog { commit, last_index } => {
                write!(
                    f,
                    "the hard state commit index {commit} exceeds the certified last index {last_index}"
                )
            }
        }
    }
}

impl std::error::Error for Corruption {}

/// Why a WAL was not opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// There is no frontier file: the WAL was never created (or its creation did not finish).
    Absent,
    /// Media corruption: the store refuses service; nothing was changed.
    Corrupt(Corruption),
    /// The device now reports a logical block size above 4 KiB: refused, nothing was changed.
    UnitTooLarge(u32),
    Io(DiskError),
}

impl core::fmt::Display for OpenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OpenError::Absent => write!(f, "the WAL has no frontier file"),
            OpenError::Corrupt(c) => write!(f, "{c}"),
            OpenError::UnitTooLarge(unit) => write!(
                f,
                "the device reports a logical block size of {unit} bytes, above the 4096 a WAL supports"
            ),
            OpenError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

fn corrupt(c: Corruption) -> OpenError {
    OpenError::Corrupt(c)
}

fn fault(f: FrameFault) -> OpenError {
    match f {
        FrameFault::Io(e) => OpenError::Io(e),
        FrameFault::Corrupt(c) => OpenError::Corrupt(c),
    }
}

fn header_fault(why: impl ToString) -> OpenError {
    corrupt(Corruption::FrontierHeader(why.to_string()))
}

/// Reads the frontier and the log and reports the proven prefix and what lies beyond it. Reads only: no file is
/// changed. [`open`] is `recover` followed by the truncation.
pub fn recover<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    group: u64,
    generation: u64,
) -> Result<Recovered, OpenError> {
    recover_with_retained(disk, paths, group, generation, None)
}

/// [`recover`] seeded with the canonical [`LogIndex`] replayed from retained read-only WAL segments of superseded
/// generations (PR-7), so any cross-boundary [`Kind::Truncate`] frame in the live WAL is verified against the true
/// predecessor term and the returned `Recovered::index` spans retained + live.
pub fn recover_with_retained<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    group: u64,
    generation: u64,
    retained: Option<&LogIndex>,
) -> Result<Recovered, OpenError> {
    let frontier = match disk.open(&paths.frontier()) {
        Ok(file) => file,
        Err(DiskError::NotFound) => return Err(OpenError::Absent),
        Err(e) => return Err(OpenError::Io(e)),
    };
    let result = recover_from(disk, paths, group, generation, frontier, retained);
    disk.close(frontier);
    result
}

fn read_exact<D: Disk>(
    disk: &mut D,
    file: D::File,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, OpenError> {
    let mut buf = vec![0u8; len];
    disk.read_exact_at(file, offset, &mut buf)
        .map_err(OpenError::Io)?;
    Ok(buf)
}

fn recover_from<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    group: u64,
    generation: u64,
    frontier: D::File,
    retained: Option<&LogIndex>,
) -> Result<Recovered, OpenError> {
    let file_len = disk.len(frontier).map_err(OpenError::Io)?;

    // The header region: written once, at creation. Header and both slots are whole 4 KiB regions.
    if file_len < slot_offset(1) + REGION {
        return Err(header_fault(
            "the frontier file is shorter than its header and two slots",
        ));
    }
    let first = read_exact(disk, frontier, 0, REGION as usize)?;
    let header = decode_header(&first).map_err(header_fault)?;
    let unit = frame_align(header.unit);
    if (header.group, header.generation) != (group, generation) {
        return Err(header_fault(format!(
            "the file belongs to group {} generation {}, not group {group} generation {generation}",
            header.group, header.generation
        )));
    }

    // Both slots must validate; a failing slot is corruption, whichever it is.
    let mut slots = Vec::with_capacity(2);
    for n in 0..2u8 {
        let bytes = read_exact(disk, frontier, slot_offset(n), REGION as usize)?;
        let slot = decode_slot(&bytes, n).map_err(|e| {
            corrupt(Corruption::FrontierSlot {
                slot: n,
                reason: e.to_string(),
            })
        })?;
        let wrong = |what: &str| {
            corrupt(Corruption::FrontierSlot {
                slot: n,
                reason: what.to_owned(),
            })
        };
        if (slot.group, slot.generation) != (group, generation) {
            return Err(wrong("the slot belongs to another group or generation"));
        }
        if (slot.base_index, slot.base_term) != (header.base_index, header.base_term) {
            return Err(wrong("the slot's base is not the header's"));
        }
        if slot.seq % 2 != u64::from(n) {
            return Err(wrong("the sequence does not belong to this slot"));
        }
        // Creation writes sequences 0 and 1 with nothing certified; every later frontier certifies at least one
        // more frame. So an empty slot has sequence 0 or 1 and a slot that certifies a frame has sequence 2 or more,
        // and an empty slot holds the seed hard state of the header.
        match &slot.last {
            None => {
                if slot.seq > 1 {
                    return Err(wrong("an empty slot after the initial sequence"));
                }
                if slot.hard_state != header.hard_state {
                    return Err(wrong(
                        "an empty slot with another hard state than the header's",
                    ));
                }
            }
            Some(_) => {
                if slot.seq < 2 {
                    return Err(wrong(
                        "a slot with a certified frame at an initial sequence",
                    ));
                }
            }
        }
        if let Some(last) = &slot.last {
            // A frame starts at a multiple of the alignment, and an ordinal counts the frames before it, so the
            // frame at ordinal 0 is the first of segment 0.
            if last.offset % u64::from(unit) != 0
                || (last.ordinal == 0 && (last.segment, last.offset) != (0, 0))
            {
                return Err(wrong("the frame it names is not at a possible position"));
            }
        }
        slots.push(slot);
    }
    let (a, b) = (slots[0], slots[1]);
    if a.seq.abs_diff(b.seq) != 1 {
        return Err(corrupt(Corruption::FrontierPair(format!(
            "sequences {} and {} are not consecutive",
            a.seq, b.seq
        ))));
    }
    let (proven, older) = if a.seq > b.seq { (a, b) } else { (b, a) };
    // The older record names a prefix of the newer one: every frontier write certifies at least one more frame.
    match (older.last, proven.last) {
        (Some(o), Some(n)) if o.ordinal >= n.ordinal => {
            return Err(corrupt(Corruption::FrontierPair(
                "the older slot does not name an earlier frame".to_owned(),
            )));
        }
        (Some(_), None) => {
            return Err(corrupt(Corruption::FrontierPair(
                "the older slot certifies a frame the newer one does not".to_owned(),
            )));
        }
        _ => {}
    }

    let scanned = scan(disk, paths, &header, unit, &proven, older.last, retained)?;
    if scanned.hard_state != proven.hard_state {
        return Err(corrupt(Corruption::HardStateMismatch));
    }
    // The older slot's hard state is checked against the log at its own boundary.
    if older.last.is_some() && scanned.other_hard_state != Some(older.hard_state) {
        return Err(corrupt(Corruption::HardStateMismatch));
    }
    // A commit index above the certified last index is corrupt (Task 2.8, D7.1-23).
    if proven.hard_state.commit > scanned.last_index {
        return Err(corrupt(Corruption::CommitBeyondLog {
            commit: proven.hard_state.commit,
            last_index: scanned.last_index,
        }));
    }

    let (tail_segment, tail_offset) = scanned.tail;
    let last = proven.last.map(|frame| FrameRef {
        locator: Locator {
            group,
            generation,
            segment: frame.segment,
            offset: frame.offset,
            index: frame.index,
            term: frame.term,
        },
        kind: scanned.last_kind.unwrap_or(Kind::Entry),
        length: frame.length,
        checksum: frame.checksum,
    });

    // Beyond the proven prefix: the tail of the last segment and every later segment.
    let mut truncated = Vec::new();
    if scanned.tail_len > tail_offset {
        truncated.push(Truncated {
            segment: tail_segment,
            from: tail_offset,
            to: scanned.tail_len,
            removed: false,
        });
    }
    let mut later: Vec<u64> = disk
        .list(paths.dir())
        .map_err(OpenError::Io)?
        .iter()
        .filter_map(|name| parse_segment_name(name))
        .filter(|n| *n > tail_segment)
        .collect();
    later.sort_unstable();
    for segment in later {
        let file = disk.open(&paths.segment(segment)).map_err(OpenError::Io)?;
        let len = disk.len(file);
        disk.close(file);
        truncated.push(Truncated {
            segment,
            from: 0,
            to: len.map_err(OpenError::Io)?,
            removed: true,
        });
    }

    Ok(Recovered {
        proven: Proven {
            group,
            generation,
            unit,
            base_index: header.base_index,
            base_term: header.base_term,
            seq: proven.seq,
            last,
            tail_segment,
            tail_offset,
            last_index: scanned.last_index,
            last_term: scanned.last_term,
            hard_state: proven.hard_state,
            frames: scanned.frames,
        },
        truncated,
        index: scanned.index,
        segment_summaries: scanned.segment_summaries,
    })
}

struct Scanned {
    last_index: u64,
    last_term: u64,
    hard_state: HardState,
    frames: u64,
    last_kind: Option<Kind>,
    /// The end of the last certified frame.
    tail: (u64, u64),
    /// The length of the file of the tail segment.
    tail_len: u64,
    /// The frame the older slot names was met on the way.
    other_seen: bool,
    /// The hard state of the scanned log right after that frame.
    other_hard_state: Option<HardState>,
    index: LogIndex,
    segment_summaries: Vec<WalSegmentSummary>,
}

fn open_segment<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    segment: u64,
) -> Result<(D::File, u64), OpenError> {
    let file = match disk.open(&paths.segment(segment)) {
        Ok(file) => file,
        Err(DiskError::NotFound) => return Err(corrupt(Corruption::SegmentMissing { segment })),
        Err(e) => return Err(OpenError::Io(e)),
    };
    match disk.len(file) {
        Ok(len) => Ok((file, len)),
        Err(e) => {
            disk.close(file);
            Err(OpenError::Io(e))
        }
    }
}

/// Validates every frame of the proven prefix.
fn scan<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    header: &FrontierHeader,
    unit: u32,
    proven: &Slot,
    other: Option<SlotFrame>,
    retained: Option<&LogIndex>,
) -> Result<Scanned, OpenError> {
    let initial_index = match retained {
        Some(ret) => {
            if ret.last_index() != header.base_index
                || ret.term_at(header.base_index) != Some(header.base_term)
            {
                return Err(corrupt(Corruption::FrontierMismatch(
                    "the retained tail does not match this WAL's base index and term".to_owned(),
                )));
            }
            ret.clone()
        }
        None => LogIndex::empty(header.base_index, header.base_term),
    };
    let mut state = Scanned {
        last_index: header.base_index,
        last_term: header.base_term,
        hard_state: header.hard_state,
        frames: 0,
        last_kind: None,
        tail: (0, 0),
        tail_len: 0,
        other_seen: false,
        other_hard_state: None,
        index: initial_index,
        segment_summaries: Vec::new(),
    };
    let mut open: Option<D::File> = None;
    let result = walk(
        disk,
        paths,
        header,
        unit,
        (proven.last, other),
        &mut state,
        &mut open,
    );
    if let Some(file) = open.take() {
        disk.close(file);
    }
    result?;
    if other.is_some() && !state.other_seen {
        return Err(corrupt(Corruption::FrontierMismatch(
            "the older frontier slot names a position that is not the start of a frame".to_owned(),
        )));
    }
    Ok(state)
}

fn new_segment_summary(segment: u64, pred_index: u64, pred_term: u64) -> WalSegmentSummary {
    WalSegmentSummary {
        segment,
        certified_len: 0,
        certified_frontier_offset: 0,
        certified_frontier_ordinal: 0,
        certified_frontier_checksum: 0,
        has_frames: false,
        has_entries: false,
        first_index: 0,
        first_term: 0,
        last_index: pred_index,
        last_term: pred_term,
        predecessor_index: pred_index,
        predecessor_term: pred_term,
        truncations: Vec::new(),
    }
}

fn walk<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    header: &FrontierHeader,
    unit: u32,
    frames: (Option<SlotFrame>, Option<SlotFrame>),
    state: &mut Scanned,
    open: &mut Option<D::File>,
) -> Result<(), OpenError> {
    // The frame the proven slot names, and the one the older slot names.
    let (target, other) = frames;
    let mut segment = 0u64;
    let mut offset = 0u64;
    let (mut file, mut len) = open_segment(disk, paths, 0)?;
    *open = Some(file);
    let Some(target) = target else {
        // Nothing is certified: segment 0 exists and everything in it is beyond the proven prefix.
        state.tail = (0, 0);
        state.tail_len = len;
        return Ok(());
    };
    let mut cur_summary = new_segment_summary(0, state.last_index, state.last_term);
    loop {
        if segment > target.segment || (segment == target.segment && offset > target.offset) {
            return Err(corrupt(Corruption::FrontierMismatch(format!(
                "the frontier names segment {} offset {}, which is not the start of a frame",
                target.segment, target.offset
            ))));
        }
        if offset >= len {
            // The frames of this segment end here.
            if segment < target.segment {
                if cur_summary.has_frames {
                    state.segment_summaries.push(cur_summary);
                }
                if let Some(old) = open.take() {
                    disk.close(old);
                }
                segment += 1;
                offset = 0;
                let (next, next_len) = open_segment(disk, paths, segment)?;
                *open = Some(next);
                file = next;
                len = next_len;
                cur_summary = new_segment_summary(segment, state.last_index, state.last_term);
                continue;
            }
            return Err(corrupt(Corruption::SegmentShort { segment, offset }));
        }
        let at = Position {
            group: header.group,
            generation: header.generation,
            segment,
            offset,
        };
        let frame = read_frame_at(disk, file, len, at, unit).map_err(fault)?;
        let sequence = |reason: &str| {
            corrupt(Corruption::Sequence {
                segment,
                offset,
                reason: reason.to_owned(),
            })
        };
        match frame.kind {
            Kind::Entry => {
                if state.last_index.checked_add(1) != Some(frame.index) {
                    return Err(sequence("the entry does not follow the previous index"));
                }
                let loc = Locator {
                    group: header.group,
                    generation: header.generation,
                    segment,
                    offset,
                    index: frame.index,
                    term: frame.term,
                };
                state
                    .index
                    .push(loc)
                    .map_err(|_| sequence("entry creates a hole in the log index"))?;
                if !cur_summary.has_entries {
                    cur_summary.has_entries = true;
                    cur_summary.first_index = frame.index;
                    cur_summary.first_term = frame.term;
                }
                state.last_index = frame.index;
                state.last_term = frame.term;
            }
            Kind::HardState => {
                if (frame.index, frame.term) != (state.last_index, state.last_term) {
                    return Err(sequence("the hard state is not at the last entry"));
                }
                state.hard_state = HardState::decode(&frame.payload)
                    .ok_or_else(|| sequence("the hard-state payload is not three words"))?;
            }
            Kind::Truncate => {
                let from_index = decode_truncate(&frame.payload)
                    .ok_or_else(|| sequence("the truncate payload is not one u64"))?;
                if from_index <= state.hard_state.commit {
                    return Err(sequence("a truncate frame reaches at or below commit"));
                }
                let keep_through = from_index
                    .checked_sub(1)
                    .ok_or_else(|| sequence("a truncate frame has from_index 0"))?;
                if from_index < state.index.first_index()
                    || from_index > state.last_index.saturating_add(1)
                {
                    return Err(sequence("a truncate frame is out of log bounds"));
                }
                if frame.index != keep_through
                    || state.index.term_at(keep_through) != Some(frame.term)
                {
                    return Err(sequence(
                        "the truncate frame header disagrees with its predecessor",
                    ));
                }
                state
                    .index
                    .truncate(from_index)
                    .map_err(|_| sequence("truncate failed on log index"))?;
                state.last_index = keep_through;
                state.last_term = frame.term;
                cur_summary.truncations.push(from_index);
            }
        }
        if frame.ordinal != state.frames {
            return Err(sequence(
                "the frame ordinal does not continue: frames are missing before it",
            ));
        }
        state.frames += 1;
        let length = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
        let size = frame_len(length, unit);
        cur_summary.has_frames = true;
        cur_summary.certified_len = offset + size;
        cur_summary.certified_frontier_offset = offset;
        cur_summary.certified_frontier_ordinal = frame.ordinal;
        cur_summary.certified_frontier_checksum = frame.checksum;
        cur_summary.last_index = state.last_index;
        cur_summary.last_term = state.last_term;
        if let Some(o) = other
            && (o.segment, o.offset) == (segment, offset)
        {
            if o.index != frame.index
                || o.term != frame.term
                || o.checksum != frame.checksum
                || o.length != length
                || o.ordinal != frame.ordinal
            {
                return Err(corrupt(Corruption::FrontierMismatch(format!(
                    "the older frontier slot does not describe the frame at segment {segment} offset {offset}"
                ))));
            }
            state.other_seen = true;
            state.other_hard_state = Some(state.hard_state);
        }
        if segment == target.segment && offset == target.offset {
            if frame.index != target.index
                || frame.term != target.term
                || frame.checksum != target.checksum
                || length != target.length
                || frame.ordinal != target.ordinal
            {
                return Err(corrupt(Corruption::FrontierMismatch(format!(
                    "the frame at segment {segment} offset {offset} is not the one the frontier describes"
                ))));
            }
            if cur_summary.has_frames {
                state.segment_summaries.push(cur_summary);
            }
            state.last_kind = Some(frame.kind);
            state.tail = (segment, offset + size);
            state.tail_len = len;
            return Ok(());
        }
        offset += size;
    }
}

/// Recovers the WAL ([`recover`]) and makes the truncation durable: the tail of the last segment is cut and synced and
/// every later segment is removed, with the directory synced, before the WAL is used again (a stale frame that
/// survived in the tail must not come back after a later crash). Refuses, changing nothing, when recovery finds
/// corruption or when the device now reports a logical block size above 4 KiB.
pub fn open<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    group: u64,
    generation: u64,
) -> Result<Recovered, OpenError> {
    open_with_retained(disk, paths, group, generation, None)
}

/// [`open`] with an optional retained-tail [`LogIndex`] preceding this WAL generation (PR-7).
pub fn open_with_retained<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    group: u64,
    generation: u64,
    retained: Option<&LogIndex>,
) -> Result<Recovered, OpenError> {
    let recovered = recover_with_retained(disk, paths, group, generation, retained)?;
    let probed = disk
        .logical_block_size(paths.dir())
        .map_err(OpenError::Io)?;
    if let Some(probed) = probed
        && probed > MAX_UNIT
    {
        return Err(OpenError::UnitTooLarge(probed));
    }
    let mut removed = false;
    for cut in &recovered.truncated {
        let path = paths.segment(cut.segment);
        if cut.removed {
            disk.remove(&path).map_err(OpenError::Io)?;
            removed = true;
        } else {
            let file = disk.open(&path).map_err(OpenError::Io)?;
            let done = disk
                .set_len(file, cut.from)
                .and_then(|()| disk.sync_data(file));
            disk.close(file);
            done.map_err(OpenError::Io)?;
        }
    }
    if removed {
        disk.sync_dir(paths.dir()).map_err(OpenError::Io)?;
    }
    Ok(recovered)
}

/// The restart barrier (controller ruling R-18): makes durable, by `sync_data` of every file and of the directory
/// chain, everything a process-level recovery is about to certify: the segments up to the proven prefix and the frontier
/// file. A process that died after a frontier write and before its sync can leave the valid newer slot, and the frames
/// it names, only in the page cache, with no sync error and no marker; [`open`] validates by reading and cannot tell.
/// Call it after [`open`] and before certifying anything; a failure means the prefix may not be durable and the owner
/// latches. One sync per file per start.
pub fn sync_proven<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    proven: &Proven,
) -> Result<(), DiskError> {
    for segment in 0..=proven.tail_segment {
        let file = disk.open(&paths.segment(segment))?;
        let synced = disk.sync_data(file);
        disk.close(file);
        synced?;
    }
    let file = disk.open(&paths.frontier())?;
    let synced = disk.sync_data(file);
    disk.close(file);
    synced?;
    for ancestor in paths.dir().ancestors() {
        disk.sync_dir_barrier(ancestor)?;
    }
    Ok(())
}
