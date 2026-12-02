//! The files of a WAL, locators, reading a frame by locator, and creation.
//!
//! A WAL (one per group and file generation) is a directory:
//!
//! ```text
//! frontier            the frontier file (header and two slots, see `frontier.rs`)
//! seg-<n>             segment n, 20 decimal digits: frames back to back from offset 0
//! ```
//!
//! Segments carry no header of their own: a frame's checksum covers its group, generation, segment and offset, so a
//! frame can only validate at the place it was written. A new frame goes at the end of the last segment, or at offset
//! 0 of the next one when it would not fit in the segment size the core was configured with (a frame never spans
//! segments, and a frame larger than a whole segment is alone in its segment).

use std::path::{Path, PathBuf};

use sp_durablefs::DurableDisk;
use sp_sim::{Disk, DiskError};

use super::frame::{
    Frame, FrameError, HEADER_LEN, HardState, Kind, Position, decode, decode_header,
    decode_truncate, frame_len,
};
use super::frontier::{
    FrontierHeader, MAX_UNIT, Slot, encode_header, encode_slot_region, frame_align, slot_offset,
    valid_unit,
};
use super::recover::{Corruption, Proven};

/// The paths of the files of one WAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalPaths {
    dir: PathBuf,
}

impl WalPaths {
    /// The WAL in the directory `dir` of the disk.
    pub fn new(dir: impl Into<PathBuf>) -> WalPaths {
        WalPaths { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn frontier(&self) -> PathBuf {
        self.dir.join("frontier")
    }

    pub fn segment(&self, segment: u64) -> PathBuf {
        self.dir.join(format!("seg-{segment:020}"))
    }
}

/// The segment number a file name carries, `None` for any other name.
pub fn parse_segment_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("seg-")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Where a frame is: what a reader needs to find it, and what a row of the applied view keeps. A read through a
/// locator verifies the frame against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Locator {
    pub group: u64,
    pub generation: u64,
    pub segment: u64,
    pub offset: u64,
    pub index: u64,
    pub term: u64,
}

/// Why a read by locator failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The frame is not intact: media corruption, or a valid frame of another place.
    Corrupt(Corruption),
    Io(DiskError),
    /// The locator names a frame, but not the one it claims (other index or term), or it is not aligned.
    WrongFrame,
}

impl core::fmt::Display for ReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ReadError::Corrupt(c) => write!(f, "{c}"),
            ReadError::Io(e) => write!(f, "{e}"),
            ReadError::WrongFrame => write!(f, "the locator does not name the frame it claims"),
        }
    }
}

impl std::error::Error for ReadError {}

/// A failure to read one frame at a position.
pub(crate) enum FrameFault {
    Io(DiskError),
    Corrupt(Corruption),
}

/// Reads and verifies the frame at `at` of the open segment file `file` (of `file_len` bytes): the header is read
/// first and its length checked against the bound and against the file before the rest is allocated and read.
pub(crate) fn read_frame_at<D: Disk>(
    disk: &mut D,
    file: D::File,
    file_len: u64,
    at: Position,
    unit: u32,
) -> Result<Frame, FrameFault> {
    read_frame_with(
        &mut |offset, buf| disk.read_exact_at(file, offset, buf),
        file_len,
        at,
        unit,
    )
}

/// A positional read: `(offset, buffer)`, the disk's or a lock-free reader's.
type ReadAt<'a> = dyn FnMut(u64, &mut [u8]) -> Result<(), DiskError> + 'a;

/// [`read_frame_at`] over any positional read.
pub(crate) fn read_frame_with(
    read: &mut ReadAt<'_>,
    file_len: u64,
    at: Position,
    unit: u32,
) -> Result<Frame, FrameFault> {
    let short = || {
        FrameFault::Corrupt(Corruption::SegmentShort {
            segment: at.segment,
            offset: at.offset,
        })
    };
    let header_end = at.offset.checked_add(HEADER_LEN as u64).ok_or_else(short)?;
    if header_end > file_len {
        return Err(short());
    }
    let mut header = [0u8; HEADER_LEN];
    read(at.offset, &mut header).map_err(FrameFault::Io)?;
    let parsed = decode_header(&header).map_err(|e| match e {
        FrameError::TooLarge { length } => FrameFault::Corrupt(Corruption::FrameTooLarge {
            segment: at.segment,
            offset: at.offset,
            length,
        }),
        other => FrameFault::Corrupt(Corruption::Frame {
            segment: at.segment,
            offset: at.offset,
            reason: other.to_string(),
        }),
    })?;
    let total = frame_len(parsed.length, unit);
    if at
        .offset
        .checked_add(total)
        .is_none_or(|end| end > file_len)
    {
        return Err(short());
    }
    let total = usize::try_from(total).map_err(|_| short())?;
    let mut buf = vec![0u8; total];
    buf[..HEADER_LEN].copy_from_slice(&header);
    read(at.offset + HEADER_LEN as u64, &mut buf[HEADER_LEN..]).map_err(FrameFault::Io)?;
    decode(&buf, at, unit).map_err(|e| {
        FrameFault::Corrupt(match e {
            FrameError::Position { .. } => Corruption::FramePosition {
                segment: at.segment,
                offset: at.offset,
            },
            other => Corruption::Frame {
                segment: at.segment,
                offset: at.offset,
                reason: other.to_string(),
            },
        })
    })
}

/// [`read_frame`] on a lock-free reader of the segment file that holds the frame (ruling R-21): the reader checks the
/// domain's latch and epoch before and after every positional read, so a read that raced a latch returns nothing.
pub(crate) fn read_frame_via(
    reader: &sp_durablefs::FileReader,
    unit: u32,
    at: &Locator,
) -> Result<Frame, ReadError> {
    if !valid_unit(unit) || !at.offset.is_multiple_of(u64::from(unit)) {
        return Err(ReadError::WrongFrame);
    }
    let len = reader.size().map_err(ReadError::Io)?;
    let position = Position {
        group: at.group,
        generation: at.generation,
        segment: at.segment,
        offset: at.offset,
    };
    let frame = read_frame_with(
        &mut |offset, buf| reader.read_exact_at(offset, buf),
        len,
        position,
        unit,
    )
    .map_err(|fault| match fault {
        FrameFault::Io(e) => ReadError::Io(e),
        FrameFault::Corrupt(c) => ReadError::Corrupt(c),
    })?;
    if frame.index != at.index || frame.term != at.term {
        return Err(ReadError::WrongFrame);
    }
    Ok(frame)
}
/// Reads the frame a locator names, off the owner loop: the segment file is opened for the read and closed again, so
/// a reader needs no state of the writer. The frame is verified (checksum, zero padding, and that it was written at
/// exactly this group, generation, segment and offset) and must carry the locator's index and term. `unit` is the
/// atomic write unit recorded in the frontier file (`Proven::unit`).
pub fn read_frame<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    unit: u32,
    at: &Locator,
) -> Result<Frame, ReadError> {
    if !valid_unit(unit) || !at.offset.is_multiple_of(u64::from(unit)) {
        return Err(ReadError::WrongFrame);
    }
    let file = match disk.open(&paths.segment(at.segment)) {
        Ok(file) => file,
        Err(DiskError::NotFound) => {
            return Err(ReadError::Corrupt(Corruption::SegmentMissing {
                segment: at.segment,
            }));
        }
        Err(e) => return Err(ReadError::Io(e)),
    };
    let read = disk.len(file).map_err(ReadError::Io).and_then(|len| {
        let position = Position {
            group: at.group,
            generation: at.generation,
            segment: at.segment,
            offset: at.offset,
        };
        read_frame_at(disk, file, len, position, unit).map_err(|fault| match fault {
            FrameFault::Io(e) => ReadError::Io(e),
            FrameFault::Corrupt(c) => ReadError::Corrupt(c),
        })
    });
    disk.close(file);
    let frame = read?;
    if frame.index != at.index || frame.term != at.term {
        return Err(ReadError::WrongFrame);
    }
    Ok(frame)
}

/// Reads, in log order, every canonical entry frame with an index above `after` and up to `upto` (inclusive), each
/// with its locator, with the same verification as [`read_frame`]: replays `Kind::Truncate` frames across the proven
/// prefix so replaced frames are never returned. A log that ends before `upto` is corruption.
pub(crate) fn scan_entries<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    unit: u32,
    identity: (u64, u64),
    after: u64,
    upto: u64,
) -> Result<Vec<(Locator, Frame)>, ReadError> {
    let mut out: Vec<(Locator, Frame)> = Vec::new();
    if upto <= after {
        return Ok(out);
    }
    let (group, generation) = identity;
    let mut segment = 0u64;
    loop {
        let file = match disk.open(&paths.segment(segment)) {
            Ok(file) => file,
            Err(DiskError::NotFound) if segment > 0 => break,
            Err(DiskError::NotFound) => {
                return Err(ReadError::Corrupt(Corruption::SegmentMissing { segment }));
            }
            Err(e) => return Err(ReadError::Io(e)),
        };
        let len = match disk.len(file) {
            Ok(len) => len,
            Err(e) => {
                disk.close(file);
                return Err(ReadError::Io(e));
            }
        };
        let mut offset = 0u64;
        while offset < len {
            let position = Position {
                group,
                generation,
                segment,
                offset,
            };
            let frame = match read_frame_at(disk, file, len, position, unit) {
                Ok(frame) => frame,
                Err(fault) => {
                    disk.close(file);
                    return Err(match fault {
                        FrameFault::Io(e) => ReadError::Io(e),
                        FrameFault::Corrupt(c) => ReadError::Corrupt(c),
                    });
                }
            };
            let size = frame_len(u32::try_from(frame.payload.len()).unwrap_or(u32::MAX), unit);
            match frame.kind {
                Kind::Entry => {
                    let (index, term) = (frame.index, frame.term);
                    out.push((
                        Locator {
                            group,
                            generation,
                            segment,
                            offset,
                            index,
                            term,
                        },
                        frame,
                    ));
                }
                Kind::Truncate => {
                    let Some(from_index) = decode_truncate(&frame.payload) else {
                        disk.close(file);
                        return Err(ReadError::Corrupt(Corruption::Frame {
                            segment,
                            offset,
                            reason: "invalid truncate payload".to_owned(),
                        }));
                    };
                    out.retain(|(loc, _)| loc.index < from_index);
                }
                Kind::HardState => {}
            }
            offset += size;
        }
        disk.close(file);
        segment += 1;
    }
    out.retain(|(loc, _)| loc.index > after && loc.index <= upto);
    let expected = upto - after;
    if out.len() as u64 != expected || out.last().map(|(loc, _)| loc.index) != Some(upto) {
        return Err(ReadError::Corrupt(Corruption::SegmentMissing { segment }));
    }
    Ok(out)
}

/// What a new WAL starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateParams {
    pub group: u64,
    pub generation: u64,
    /// The index and term of the snapshot cut the generation starts after (0, 0 for the first generation); the first
    /// entry appended is `base_index + 1`.
    pub base_index: u64,
    pub base_term: u64,
    /// The hard state at the cut.
    pub hard_state: HardState,
}

/// Why a WAL could not be created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreateError {
    /// The device reports a logical block size above 4 KiB.
    UnitTooLarge(u32),
    /// The reported unit is not a power of two of at least 512.
    UnitInvalid(u32),
    Io(DiskError),
}

impl core::fmt::Display for CreateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CreateError::UnitTooLarge(unit) => write!(
                f,
                "the device reports an atomic write unit of {unit} bytes, above the 4096 a frontier slot can use"
            ),
            CreateError::UnitInvalid(unit) => write!(
                f,
                "the device reports an atomic write unit of {unit} bytes, not a power of two from 512 to 4096"
            ),
            CreateError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CreateError {}

/// Creates the WAL in `paths`: probes the atomic write unit of the device (refusing a unit above 4 KiB), creates
/// segment 0 empty, creates the frontier file, writes its header (which records the unit, the group, the
/// generation, the snapshot base and the hard state at the cut) and both slots (sequence 0 in slot 0, sequence 1 in
/// slot 1, nothing certified), syncs the file, and then syncs the directory and every directory above it up to the
/// root of the disk, so that the entries of both files are durable. The WAL exists only when this returns `Ok`: after
/// a failure, files may be left behind and the directory must be abandoned (a new generation has a new directory).
/// Returns the proven state of the new, empty WAL.
pub fn create<D: DurableDisk>(
    disk: &mut D,
    paths: &WalPaths,
    params: &CreateParams,
) -> Result<Proven, CreateError> {
    // The probe is a fact about the device, not a promise: nothing depends on it (R-17). A device above 4 KiB is
    // refused; one that cannot say proceeds under the 512-byte rule, recorded as unknown (0).
    let probed = disk
        .logical_block_size(paths.dir())
        .map_err(CreateError::Io)?;
    let unit = match probed {
        None => 0,
        Some(unit) if unit > MAX_UNIT => return Err(CreateError::UnitTooLarge(unit)),
        Some(unit) if !valid_unit(unit) => return Err(CreateError::UnitInvalid(unit)),
        Some(unit) => unit,
    };

    let segment = disk.create(&paths.segment(0)).map_err(CreateError::Io)?;
    let synced = disk.sync_data(segment);
    disk.close(segment);
    synced.map_err(CreateError::Io)?;

    let header = FrontierHeader {
        unit,
        group: params.group,
        generation: params.generation,
        base_index: params.base_index,
        base_term: params.base_term,
        hard_state: params.hard_state,
    };
    let slot = |n: u8| Slot {
        slot: n,
        seq: u64::from(n),
        group: params.group,
        generation: params.generation,
        base_index: params.base_index,
        base_term: params.base_term,
        last: None,
        hard_state: params.hard_state,
    };
    let frontier = disk.create(&paths.frontier()).map_err(CreateError::Io)?;
    let written = disk
        .write_all_at(frontier, 0, &encode_header(&header))
        .and_then(|()| disk.write_all_at(frontier, slot_offset(0), &encode_slot_region(&slot(0))))
        .and_then(|()| disk.write_all_at(frontier, slot_offset(1), &encode_slot_region(&slot(1))))
        .and_then(|()| disk.sync_data(frontier));
    disk.close(frontier);
    written.map_err(CreateError::Io)?;
    for ancestor in paths.dir().ancestors() {
        disk.sync_dir(ancestor).map_err(CreateError::Io)?;
    }

    Ok(Proven {
        group: params.group,
        generation: params.generation,
        unit: frame_align(unit),
        base_index: params.base_index,
        base_term: params.base_term,
        seq: 1,
        last: None,
        tail_segment: 0,
        tail_offset: 0,
        last_index: params.base_index,
        last_term: params.base_term,
        hard_state: params.hard_state,
        frames: 0,
    })
}
