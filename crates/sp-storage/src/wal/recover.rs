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

use super::frame::{HardState, Kind, Position, frame_len};
use super::frontier::{
    FrontierHeader, MIN_UNIT, Slot, SlotFrame, decode_header, decode_slot, slot_offset,
};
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

/// What recovery found: the proven prefix and the ranges beyond it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    pub proven: Proven,
    pub truncated: Vec<Truncated>,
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
    /// The device now reports a larger atomic write unit than the one recorded at creation: the slots are no longer
    /// one atomic unit, and the WAL is refused rather than risk a torn slot. Nothing was changed.
    UnitChanged {
        recorded: u32,
        probed: u32,
    },
    Io(DiskError),
}

impl core::fmt::Display for OpenError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OpenError::Absent => write!(f, "the WAL has no frontier file"),
            OpenError::Corrupt(c) => write!(f, "{c}"),
            OpenError::UnitChanged { recorded, probed } => write!(
                f,
                "the WAL was created on a device with an atomic write unit of {recorded} bytes, which now reports {probed}"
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
    let frontier = match disk.open(&paths.frontier()) {
        Ok(file) => file,
        Err(DiskError::NotFound) => return Err(OpenError::Absent),
        Err(e) => return Err(OpenError::Io(e)),
    };
    let result = recover_from(disk, paths, group, generation, frontier);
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
) -> Result<Recovered, OpenError> {
    let file_len = disk.len(frontier).map_err(OpenError::Io)?;

    // The header: written once, at creation.
    if file_len < u64::from(MIN_UNIT) {
        return Err(header_fault("the frontier file is shorter than a header"));
    }
    let first = read_exact(disk, frontier, 0, MIN_UNIT as usize)?;
    let header = decode_header(&first).map_err(header_fault)?;
    let unit = header.unit;
    if file_len < u64::from(unit) {
        return Err(header_fault(
            "the frontier file is shorter than its header block",
        ));
    }
    if unit > MIN_UNIT {
        let rest = read_exact(
            disk,
            frontier,
            u64::from(MIN_UNIT),
            (unit - MIN_UNIT) as usize,
        )?;
        if rest.iter().any(|byte| *byte != 0) {
            return Err(header_fault(
                "a padding byte of the header block is not zero",
            ));
        }
    }
    if (header.group, header.generation) != (group, generation) {
        return Err(header_fault(format!(
            "the file belongs to group {} generation {}, not group {group} generation {generation}",
            header.group, header.generation
        )));
    }

    // Both slots must validate; a failing slot is corruption, whichever it is.
    let mut slots = Vec::with_capacity(2);
    for n in 0..2u8 {
        let at = slot_offset(n);
        if file_len < at + u64::from(unit) {
            return Err(corrupt(Corruption::FrontierSlot {
                slot: n,
                reason: "the frontier file ends before the slot".to_owned(),
            }));
        }
        let bytes = read_exact(disk, frontier, at, unit as usize)?;
        let slot = decode_slot(&bytes, unit, n).map_err(|e| {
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
        slots.push(slot);
    }
    let (a, b) = (slots[0], slots[1]);
    if a.seq.abs_diff(b.seq) != 1 {
        return Err(corrupt(Corruption::FrontierPair(format!(
            "sequences {} and {} are not consecutive",
            a.seq, b.seq
        ))));
    }
    let proven = if a.seq > b.seq { a } else { b };

    let scanned = scan(disk, paths, &header, &proven)?;
    if scanned.hard_state != proven.hard_state {
        return Err(corrupt(Corruption::HardStateMismatch));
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
    proven: &Slot,
) -> Result<Scanned, OpenError> {
    let mut state = Scanned {
        last_index: header.base_index,
        last_term: header.base_term,
        hard_state: header.hard_state,
        frames: 0,
        last_kind: None,
        tail: (0, 0),
        tail_len: 0,
    };
    let mut open: Option<D::File> = None;
    let result = walk(disk, paths, header, proven.last, &mut state, &mut open);
    if let Some(file) = open.take() {
        disk.close(file);
    }
    result?;
    Ok(state)
}

fn walk<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    header: &FrontierHeader,
    target: Option<SlotFrame>,
    state: &mut Scanned,
    open: &mut Option<D::File>,
) -> Result<(), OpenError> {
    let unit = header.unit;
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
                if let Some(old) = open.take() {
                    disk.close(old);
                }
                segment += 1;
                offset = 0;
                let (next, next_len) = open_segment(disk, paths, segment)?;
                *open = Some(next);
                file = next;
                len = next_len;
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
        }
        state.frames += 1;
        let length = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
        let size = frame_len(length, unit);
        if segment == target.segment && offset == target.offset {
            if frame.index != target.index
                || frame.term != target.term
                || frame.checksum != target.checksum
                || length != target.length
            {
                return Err(corrupt(Corruption::FrontierMismatch(format!(
                    "the frame at segment {segment} offset {offset} is not the one the frontier describes"
                ))));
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
/// corruption or when the device now reports a larger atomic write unit than the one recorded.
pub fn open<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    group: u64,
    generation: u64,
) -> Result<Recovered, OpenError> {
    let recovered = recover(disk, paths, group, generation)?;
    let probed = disk.atomic_write_unit(paths.dir()).map_err(OpenError::Io)?;
    if probed > recovered.proven.unit {
        return Err(OpenError::UnitChanged {
            recorded: recovered.proven.unit,
            probed,
        });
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
