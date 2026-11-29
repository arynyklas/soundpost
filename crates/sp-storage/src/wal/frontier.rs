//! The frontier file: the certified prefix and the hard state, in two alternating slots.
//!
//! ```text
//! offset 0                 header region (4 KiB), written once at creation and never again
//! offset 4096              slot 0 region (4 KiB)
//! offset 8192              slot 1 region (4 KiB)
//! ```
//!
//! **Atomicity (controller ruling R-17): correctness does not depend on the probe.** A slot is a 4 KiB-aligned region.
//! Its record is at most 512 bytes and sits at the start of the region; the rest of the region is written (as zeros)
//! at creation and **never again**. Every frontier update is a write of exactly [`RECORD_BLOCK`] (512) bytes at the
//! start of the region: on a device with 512-byte sectors that is one sector, written atomically; on a device with
//! 4 KiB sectors the whole 4 KiB block is the atomic unit and the 512-byte write is inside it, so the record is
//! atomic on both. The logical block size the device reports is recorded in the header for information and refused
//! above 4 KiB; when it cannot be determined, creation proceeds under the 512-byte rule.
//!
//! Every record is 128 bytes (little-endian integers) followed by zero padding; the CRC-32C of bytes `0..124` is at
//! 124..128. A record with a bad checksum, or with a non-zero padding byte anywhere in its region, is corrupt.
//!
//! ```text
//! header                                  slot
//!  0  4  magic "SPWH"                      0  4  magic "SPWS"
//!  4  4  version, 1                        4  1  slot number, 0 or 1
//!  8  4  logical block size, 0 = unknown   5  1  flags, bit 0: a frame is certified
//! 12  4  reserved                          6  2  reserved
//! 16  8  group                             8  8  seq
//! 24  8  generation                       16  8  group
//! 32  8  base index                       24  8  generation
//! 40  8  base term                        32  8  base index
//! 48  8  seed hard state: term            40  8  base term
//! 56  8  seed hard state: vote            48  8  segment   |
//! 64  8  seed hard state: commit          56  8  offset    | the last certified frame
//! 72 52  zero                             64  8  index     | (zero if none)
//! 124 4  checksum                         72  8  term      |
//!                                         80  4  frame checksum |
//!                                         84  4  frame payload length |
//!                                         88  8  hard state: term
//!                                         96  8  hard state: vote
//!                                        104  8  hard state: commit
//!                                        112  8  ordinal of the last certified frame | (zero if none)
//!                                        120  4  zero
//!                                        124  4  checksum
//! ```
//!
//! Slot `s` holds sequences congruent to `s` modulo 2: creation writes sequence 0 to slot 0 and 1 to slot 1, and the
//! next frontier (sequence 2) goes to slot 0, overwriting the older record. After any crash one slot holds the last
//! record that was synced and the other that or a newer one, each whole.

use super::frame::{Crc, HardState, crc32c, le_u32, le_u64};

/// The distance between the header and the slots, and between the slots.
pub const REGION: u64 = 4096;
/// The size of a record before its padding.
pub const RECORD_LEN: usize = 128;
/// The bytes written to a slot after creation: the record at the start of the region, padded with zeros.
pub const RECORD_BLOCK: usize = 512;
/// The smallest logical block size a WAL is created on.
pub const MIN_UNIT: u32 = 512;
/// The largest logical block size a WAL is created on.
pub const MAX_UNIT: u32 = 4096;

const HEADER_MAGIC: [u8; 4] = *b"SPWH";
const SLOT_MAGIC: [u8; 4] = *b"SPWS";
const VERSION: u32 = 1;
const CHECKSUM_AT: usize = RECORD_LEN - 4;

/// Whether `unit` is a unit a WAL can use: a power of two from 512 to 4096.
pub fn valid_unit(unit: u32) -> bool {
    unit.is_power_of_two() && (MIN_UNIT..=MAX_UNIT).contains(&unit)
}

/// The alignment of frames in the segments: the recorded logical block size, or 512 when the device could not say
/// (0). It is a layout choice, not a durability argument: a torn frame is never certified.
pub fn frame_align(unit: u32) -> u32 {
    if unit == 0 { MIN_UNIT } else { unit }
}

/// The offset of a slot in the frontier file.
pub fn slot_offset(slot: u8) -> u64 {
    REGION * (1 + u64::from(slot))
}

/// What the frontier file records once, at creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrontierHeader {
    /// The logical block size the device reported at creation; 0 when it could not say (ruling R-17: nothing
    /// depends on it, a device above 4096 is refused).
    pub unit: u32,
    pub group: u64,
    pub generation: u64,
    /// The index and term of the snapshot cut this WAL starts after (0, 0 for the first generation).
    pub base_index: u64,
    pub base_term: u64,
    /// The hard state at the cut.
    pub hard_state: HardState,
}

/// The last certified frame, as a slot names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotFrame {
    pub segment: u64,
    pub offset: u64,
    pub index: u64,
    pub term: u64,
    pub checksum: u32,
    /// The payload length in the frame's header.
    pub length: u32,
    /// The number of frames before it in the log.
    pub ordinal: u64,
}

/// One slot of the frontier file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub slot: u8,
    pub seq: u64,
    pub group: u64,
    pub generation: u64,
    pub base_index: u64,
    pub base_term: u64,
    /// The last certified frame; `None` when nothing is certified.
    pub last: Option<SlotFrame>,
    pub hard_state: HardState,
}

/// Why a record does not validate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrontierError {
    /// Fewer bytes than the record or the unit.
    Short,
    Magic,
    Version,
    Checksum,
    /// A padding or reserved byte is not zero.
    Padding,
    /// A unit that is not a power of two from 512 to 4096.
    Unit(u32),
    /// The record is of the other slot.
    Slot {
        expected: u8,
        found: u8,
    },
    /// Frame fields set although no frame is certified, or an unknown flag.
    Shape,
}

impl core::fmt::Display for FrontierError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrontierError::Short => write!(f, "the record is shorter than it must be"),
            FrontierError::Magic => write!(f, "bad magic"),
            FrontierError::Version => write!(f, "unknown version"),
            FrontierError::Checksum => write!(f, "checksum mismatch"),
            FrontierError::Padding => write!(f, "a padding or reserved byte is not zero"),
            FrontierError::Unit(unit) => {
                write!(f, "unit {unit} is not a power of two from 512 to 4096")
            }
            FrontierError::Slot { expected, found } => {
                write!(f, "the record is of slot {found}, expected slot {expected}")
            }
            FrontierError::Shape => write!(f, "the record's fields are inconsistent"),
        }
    }
}

impl std::error::Error for FrontierError {}

fn seal(record: &mut [u8]) {
    let mut crc = Crc::new();
    crc.update(&record[..CHECKSUM_AT]);
    record[CHECKSUM_AT..RECORD_LEN].copy_from_slice(&crc.finish().to_le_bytes());
}

fn check(bytes: &[u8]) -> Result<(), FrontierError> {
    if bytes.len() < RECORD_LEN {
        return Err(FrontierError::Short);
    }
    if crc32c(&bytes[..CHECKSUM_AT]) != le_u32(bytes, CHECKSUM_AT) {
        return Err(FrontierError::Checksum);
    }
    if bytes[RECORD_LEN..].iter().any(|byte| *byte != 0) {
        return Err(FrontierError::Padding);
    }
    Ok(())
}

fn put_hard_state(record: &mut [u8], at: usize, hs: &HardState) {
    record[at..at + 8].copy_from_slice(&hs.term.to_le_bytes());
    record[at + 8..at + 16].copy_from_slice(&hs.vote.to_le_bytes());
    record[at + 16..at + 24].copy_from_slice(&hs.commit.to_le_bytes());
}

fn get_hard_state(record: &[u8], at: usize) -> HardState {
    HardState {
        term: le_u64(record, at),
        vote: le_u64(record, at + 8),
        commit: le_u64(record, at + 16),
    }
}

/// The header region: written once at creation, with the record at its start and zeros after it. `unit` is the
/// logical block size the device reported (0: it could not say).
pub fn encode_header(header: &FrontierHeader) -> Vec<u8> {
    let mut block = vec![0u8; REGION as usize];
    block[0..4].copy_from_slice(&HEADER_MAGIC);
    block[4..8].copy_from_slice(&VERSION.to_le_bytes());
    block[8..12].copy_from_slice(&header.unit.to_le_bytes());
    block[16..24].copy_from_slice(&header.group.to_le_bytes());
    block[24..32].copy_from_slice(&header.generation.to_le_bytes());
    block[32..40].copy_from_slice(&header.base_index.to_le_bytes());
    block[40..48].copy_from_slice(&header.base_term.to_le_bytes());
    put_hard_state(&mut block, 48, &header.hard_state);
    seal(&mut block);
    block
}

/// Decodes a header block (at least the first [`RECORD_LEN`] bytes; every byte given past them must be zero).
pub fn decode_header(bytes: &[u8]) -> Result<FrontierHeader, FrontierError> {
    check(bytes)?;
    if bytes[0..4] != HEADER_MAGIC {
        return Err(FrontierError::Magic);
    }
    if le_u32(bytes, 4) != VERSION {
        return Err(FrontierError::Version);
    }
    let unit = le_u32(bytes, 8);
    if unit != 0 && !valid_unit(unit) {
        return Err(FrontierError::Unit(unit));
    }
    if bytes[12..16] != [0; 4] || bytes[72..CHECKSUM_AT].iter().any(|byte| *byte != 0) {
        return Err(FrontierError::Padding);
    }
    Ok(FrontierHeader {
        unit,
        group: le_u64(bytes, 16),
        generation: le_u64(bytes, 24),
        base_index: le_u64(bytes, 32),
        base_term: le_u64(bytes, 40),
        hard_state: get_hard_state(bytes, 48),
    })
}

fn slot_block(slot: &Slot, len: usize) -> Vec<u8> {
    let mut block = vec![0u8; len];
    block[0..4].copy_from_slice(&SLOT_MAGIC);
    block[4] = slot.slot;
    block[8..16].copy_from_slice(&slot.seq.to_le_bytes());
    block[16..24].copy_from_slice(&slot.group.to_le_bytes());
    block[24..32].copy_from_slice(&slot.generation.to_le_bytes());
    block[32..40].copy_from_slice(&slot.base_index.to_le_bytes());
    block[40..48].copy_from_slice(&slot.base_term.to_le_bytes());
    if let Some(last) = &slot.last {
        block[5] = 1;
        block[48..56].copy_from_slice(&last.segment.to_le_bytes());
        block[56..64].copy_from_slice(&last.offset.to_le_bytes());
        block[64..72].copy_from_slice(&last.index.to_le_bytes());
        block[72..80].copy_from_slice(&last.term.to_le_bytes());
        block[80..84].copy_from_slice(&last.checksum.to_le_bytes());
        block[84..88].copy_from_slice(&last.length.to_le_bytes());
        block[112..120].copy_from_slice(&last.ordinal.to_le_bytes());
    }
    put_hard_state(&mut block, 88, &slot.hard_state);
    seal(&mut block);
    block
}

/// The bytes of a slot write after creation: the record and its zero padding, [`RECORD_BLOCK`] (512) bytes at the start
/// of the slot's region. A 512-byte write into one 512-byte sector is atomic on a device with 512-byte sectors, and
/// on one with 4 KiB sectors the whole block is the atomic unit, so the record is atomic on both (ruling R-17).
pub fn encode_slot(slot: &Slot) -> Vec<u8> {
    slot_block(slot, RECORD_BLOCK)
}

/// The whole 4 KiB region of a slot, as creation writes it: the record, then zeros that are never written again.
pub fn encode_slot_region(slot: &Slot) -> Vec<u8> {
    slot_block(slot, REGION as usize)
}

/// Decodes slot `expected` from its whole 4 KiB region: the checksum, the zero padding (the whole region is checked:
/// only the first [`RECORD_BLOCK`] bytes are ever written after creation), the slot number and the consistency of
/// the fields.
pub fn decode_slot(bytes: &[u8], expected: u8) -> Result<Slot, FrontierError> {
    if bytes.len() != REGION as usize {
        return Err(FrontierError::Short);
    }
    check(bytes)?;
    if bytes[0..4] != SLOT_MAGIC {
        return Err(FrontierError::Magic);
    }
    if bytes[6..8] != [0, 0] || bytes[120..CHECKSUM_AT].iter().any(|byte| *byte != 0) {
        return Err(FrontierError::Padding);
    }
    if bytes[4] != expected {
        return Err(FrontierError::Slot {
            expected,
            found: bytes[4],
        });
    }
    let last = match bytes[5] {
        0 => {
            if bytes[48..88].iter().any(|byte| *byte != 0)
                || bytes[112..120].iter().any(|b| *b != 0)
            {
                return Err(FrontierError::Shape);
            }
            None
        }
        1 => Some(SlotFrame {
            segment: le_u64(bytes, 48),
            offset: le_u64(bytes, 56),
            index: le_u64(bytes, 64),
            term: le_u64(bytes, 72),
            checksum: le_u32(bytes, 80),
            length: le_u32(bytes, 84),
            ordinal: le_u64(bytes, 112),
        }),
        _ => return Err(FrontierError::Shape),
    };
    Ok(Slot {
        slot: expected,
        seq: le_u64(bytes, 8),
        group: le_u64(bytes, 16),
        generation: le_u64(bytes, 24),
        base_index: le_u64(bytes, 32),
        base_term: le_u64(bytes, 40),
        last,
        hard_state: get_hard_state(bytes, 88),
    })
}
