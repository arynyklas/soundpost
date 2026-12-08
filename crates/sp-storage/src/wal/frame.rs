//! The frame codec: one record of a WAL segment.
//!
//! A frame is a 64-byte header, the payload and zero padding up to a multiple of the device's atomic write unit
//! (`unit`, recorded in the frontier file): frames are sector-aligned, so a frame never shares a sector with another.
//! All integers are little-endian.
//!
//! ```text
//!  0  4  magic "SPWF"
//!  4  1  kind: 1 = Entry, 2 = HardState
//!  5  3  reserved, zero
//!  8  4  checksum: CRC-32C over the header (this field read as zero) and the payload
//! 12  4  length of the payload in bytes (at most MAX_PAYLOAD)
//! 16  8  group
//! 24  8  generation (of the file generation the WAL belongs to)
//! 32  8  segment number
//! 40  8  offset of the frame in the segment (a multiple of the unit)
//! 48  8  index: the entry's index; for a hard-state frame, the index of the last entry before it
//! 56  8  term:  the entry's term;  for a hard-state frame, the term of the last entry before it
//! 64  8  ordinal: the number of frames before this one in the log (0 for the first): a segment that lost frames, or a
//!        missing frame at a segment boundary, shows as an ordinal that does not continue
//! 72  .. payload, then zero padding
//! ```
//!
//! The checksum covers group, generation, segment, offset, index, term, kind and length as well as the bytes, and the
//! header repeats the position: a valid frame found at another offset or segment (or of another group or generation)
//! decodes as [`FrameError::Position`], never as a frame of its new place. The padding is not covered by the checksum
//! but must be zero, so a change of any byte of a frame is detected.
//!
//! A hard-state frame's payload is three little-endian words: term, vote, commit.

/// The magic of a frame.
pub const FRAME_MAGIC: [u8; 4] = *b"SPWF";
/// The size of a frame header.
pub const HEADER_LEN: usize = 72;
/// The longest payload of a frame, 16 MiB: four times the largest decompressed ingest body (design, ingestion
/// limits). A length above it is refused from the header alone, before anything is allocated or read for it.
pub const MAX_PAYLOAD: u32 = 16 * 1024 * 1024;
/// The size of a hard-state payload.
pub const HARD_STATE_LEN: usize = 24;
/// The size of a truncate payload (one little-endian `u64`: `from_index`).
pub const TRUNCATE_LEN: usize = 8;

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ CRC32C_POLY
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static TABLE: [u32; 256] = crc_table();

/// A running CRC-32C (Castagnoli, reflected, as iSCSI, RFC 3720 appendix B.4).
#[derive(Clone, Copy)]
pub(crate) struct Crc(u32);

impl Crc {
    pub(crate) fn new() -> Crc {
        Crc(!0)
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for byte in data {
            crc = TABLE[((crc ^ u32::from(*byte)) & 0xFF) as usize] ^ (crc >> 8);
        }
        self.0 = crc;
    }

    pub(crate) fn finish(self) -> u32 {
        !self.0
    }
}

/// The CRC-32C of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(data);
    crc.finish()
}

/// What a frame holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A Raft entry: term, index and the batch bytes.
    Entry = 1,
    /// The hard state (term, vote, commit) made durable in order with the entries it governs.
    HardState = 2,
    /// A durable suffix truncation: logically discards every uncommitted entry at index `>= from_index` (payload is
    /// `from_index` as 8 little-endian bytes; header carries `index = from_index - 1` and its predecessor term).
    Truncate = 3,
}

impl Kind {
    fn from_byte(byte: u8) -> Option<Kind> {
        match byte {
            1 => Some(Kind::Entry),
            2 => Some(Kind::HardState),
            3 => Some(Kind::Truncate),
            _ => None,
        }
    }
}

/// Encodes the payload of a [`Kind::Truncate`] frame (`from_index`, little-endian).
pub fn encode_truncate(from_index: u64) -> [u8; TRUNCATE_LEN] {
    from_index.to_le_bytes()
}

/// Decodes the payload of a [`Kind::Truncate`] frame; `None` unless `bytes` is exactly [`TRUNCATE_LEN`] bytes.
pub fn decode_truncate(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != TRUNCATE_LEN {
        return None;
    }
    Some(le_u64(bytes, 0))
}

/// The Raft hard state: current term, the vote of this term (0: none) and the commit index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardState {
    pub term: u64,
    pub vote: u64,
    pub commit: u64,
}

impl HardState {
    pub fn encode(&self) -> [u8; HARD_STATE_LEN] {
        let mut out = [0u8; HARD_STATE_LEN];
        out[0..8].copy_from_slice(&self.term.to_le_bytes());
        out[8..16].copy_from_slice(&self.vote.to_le_bytes());
        out[16..24].copy_from_slice(&self.commit.to_le_bytes());
        out
    }

    /// `None` unless `bytes` is exactly [`HARD_STATE_LEN`] long.
    pub fn decode(bytes: &[u8]) -> Option<HardState> {
        if bytes.len() != HARD_STATE_LEN {
            return None;
        }
        Some(HardState {
            term: le_u64(bytes, 0),
            vote: le_u64(bytes, 8),
            commit: le_u64(bytes, 16),
        })
    }
}

pub(crate) fn le_u64(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(word)
}

pub(crate) fn le_u32(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0u8; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(word)
}

/// Where a frame lives. The checksum covers it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    pub group: u64,
    pub generation: u64,
    pub segment: u64,
    pub offset: u64,
}

/// The parsed header of a frame (everything but the checksum has been checked; the checksum is not verified here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub kind: Kind,
    pub length: u32,
    pub checksum: u32,
    pub position: Position,
    pub index: u64,
    pub term: u64,
    pub ordinal: u64,
}

/// Why bytes are not a valid frame at the expected place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Fewer bytes than a header.
    Short,
    Magic,
    /// A reserved byte is not zero.
    Reserved,
    /// An unknown kind byte.
    Kind(u8),
    /// The length exceeds [`MAX_PAYLOAD`]: refused before any allocation.
    TooLarge {
        length: u32,
    },
    /// The bytes given are not exactly the frame the header describes.
    Length {
        expected: usize,
        got: usize,
    },
    Checksum,
    /// A padding byte is not zero.
    Padding,
    /// A valid frame of another place.
    Position {
        found: Position,
    },
    /// A hard-state frame whose payload is not three words.
    Shape,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::Short => write!(f, "fewer bytes than a frame header"),
            FrameError::Magic => write!(f, "not a frame: bad magic"),
            FrameError::Reserved => write!(f, "a reserved header byte is not zero"),
            FrameError::Kind(k) => write!(f, "unknown frame kind {k}"),
            FrameError::TooLarge { length } => {
                write!(f, "frame length {length} exceeds the bound {MAX_PAYLOAD}")
            }
            FrameError::Length { expected, got } => {
                write!(f, "frame of {got} bytes, its header describes {expected}")
            }
            FrameError::Checksum => write!(f, "frame checksum mismatch"),
            FrameError::Padding => write!(f, "a padding byte is not zero"),
            FrameError::Position { found } => write!(
                f,
                "a valid frame of another place: group {} generation {} segment {} offset {}",
                found.group, found.generation, found.segment, found.offset
            ),
            FrameError::Shape => write!(f, "a hard-state frame whose payload is not three words"),
        }
    }
}

impl std::error::Error for FrameError {}

/// A decoded, verified frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub kind: Kind,
    pub index: u64,
    pub term: u64,
    pub ordinal: u64,
    pub checksum: u32,
    pub payload: Vec<u8>,
}

/// The size on disk of a frame with a payload of `length` bytes: the header and the payload, rounded up to a
/// multiple of `unit`.
pub fn frame_len(length: u32, unit: u32) -> u64 {
    let unit = u64::from(unit.max(1));
    (HEADER_LEN as u64 + u64::from(length)).div_ceil(unit) * unit
}

/// The checksum of a frame: the header with its checksum field read as zero, then the payload.
fn checksum_of(header: &[u8], payload: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(&header[..8]);
    crc.update(&[0u8; 4]);
    crc.update(&header[12..HEADER_LEN]);
    crc.update(payload);
    crc.finish()
}

/// Encodes a frame: header, payload and zero padding up to a multiple of `unit`.
pub fn encode(
    position: Position,
    kind: Kind,
    index: u64,
    term: u64,
    ordinal: u64,
    payload: &[u8],
    unit: u32,
) -> Result<Vec<u8>, FrameError> {
    let length = match u32::try_from(payload.len()) {
        Ok(length) if length <= MAX_PAYLOAD => length,
        _ => {
            return Err(FrameError::TooLarge {
                length: u32::try_from(payload.len()).unwrap_or(u32::MAX),
            });
        }
    };
    if (kind == Kind::HardState && payload.len() != HARD_STATE_LEN)
        || (kind == Kind::Truncate && payload.len() != TRUNCATE_LEN)
    {
        return Err(FrameError::Shape);
    }
    let total =
        usize::try_from(frame_len(length, unit)).map_err(|_| FrameError::TooLarge { length })?;
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&FRAME_MAGIC);
    buf[4] = kind as u8;
    buf[12..16].copy_from_slice(&length.to_le_bytes());
    buf[16..24].copy_from_slice(&position.group.to_le_bytes());
    buf[24..32].copy_from_slice(&position.generation.to_le_bytes());
    buf[32..40].copy_from_slice(&position.segment.to_le_bytes());
    buf[40..48].copy_from_slice(&position.offset.to_le_bytes());
    buf[48..56].copy_from_slice(&index.to_le_bytes());
    buf[56..64].copy_from_slice(&term.to_le_bytes());
    buf[64..72].copy_from_slice(&ordinal.to_le_bytes());
    buf[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
    let checksum = checksum_of(&buf[..HEADER_LEN], payload);
    buf[8..12].copy_from_slice(&checksum.to_le_bytes());
    Ok(buf)
}

/// Parses a frame header: the magic, the reserved bytes, the kind and the length bound. The checksum is not
/// verified (the payload is not here), and the length is refused above [`MAX_PAYLOAD`] before the caller can
/// allocate or read for it.
pub fn decode_header(bytes: &[u8]) -> Result<FrameHeader, FrameError> {
    if bytes.len() < HEADER_LEN {
        return Err(FrameError::Short);
    }
    if bytes[0..4] != FRAME_MAGIC {
        return Err(FrameError::Magic);
    }
    if bytes[5..8] != [0, 0, 0] {
        return Err(FrameError::Reserved);
    }
    let kind = Kind::from_byte(bytes[4]).ok_or(FrameError::Kind(bytes[4]))?;
    let length = le_u32(bytes, 12);
    if length > MAX_PAYLOAD {
        return Err(FrameError::TooLarge { length });
    }
    Ok(FrameHeader {
        kind,
        length,
        checksum: le_u32(bytes, 8),
        position: Position {
            group: le_u64(bytes, 16),
            generation: le_u64(bytes, 24),
            segment: le_u64(bytes, 32),
            offset: le_u64(bytes, 40),
        },
        index: le_u64(bytes, 48),
        term: le_u64(bytes, 56),
        ordinal: le_u64(bytes, 64),
    })
}

/// Decodes and verifies the frame in `bytes`, which must be exactly the whole frame (header, payload and padding),
/// found at `expected`. Checks, in order: the header, the size, the checksum, the padding, the position (a valid frame
/// of another place is [`FrameError::Position`]) and the shape of a hard-state payload.
pub fn decode(bytes: &[u8], expected: Position, unit: u32) -> Result<Frame, FrameError> {
    let header = decode_header(bytes)?;
    let total =
        usize::try_from(frame_len(header.length, unit)).map_err(|_| FrameError::TooLarge {
            length: header.length,
        })?;
    if bytes.len() != total {
        return Err(FrameError::Length {
            expected: total,
            got: bytes.len(),
        });
    }
    let end = HEADER_LEN + header.length as usize;
    let payload = &bytes[HEADER_LEN..end];
    if checksum_of(&bytes[..HEADER_LEN], payload) != header.checksum {
        return Err(FrameError::Checksum);
    }
    if bytes[end..].iter().any(|byte| *byte != 0) {
        return Err(FrameError::Padding);
    }
    if header.position != expected {
        return Err(FrameError::Position {
            found: header.position,
        });
    }
    if (header.kind == Kind::HardState && payload.len() != HARD_STATE_LEN)
        || (header.kind == Kind::Truncate && payload.len() != TRUNCATE_LEN)
    {
        return Err(FrameError::Shape);
    }
    Ok(Frame {
        kind: header.kind,
        index: header.index,
        term: header.term,
        ordinal: header.ordinal,
        checksum: header.checksum,
        payload: payload.to_vec(),
    })
}
