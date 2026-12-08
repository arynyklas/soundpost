//! Sans-IO `peer-v1` wire format codec (Task 2.12, `docs/replication/peer-v1.md`).
//!
//! All integers are little-endian. Every decoder validates bounds (including
//! [`MAX_PEER_MESSAGE_LEN`] before allocation or protobuf decoding) and returns `Err` on
//! truncated, oversized, corrupt, or unknown input without ever panicking.

use core::fmt;

use raft::eraftpb::Message;
use raft::protocompat::{PbMessage, PbMessageExt};

use crate::errors::MAX_ENTRY;

/// Four-byte ASCII magic starting every `peer-v1` handshake (`"SPPH"`).
pub const PEER_HANDSHAKE_MAGIC: [u8; 4] = *b"SPPH";

/// Current peer wire format version (`1`).
pub const PEER_WIRE_VERSION_V1: u16 = 1;

/// Current storage/replication layout version (`1`).
pub const PEER_LAYOUT_VERSION_V1: u16 = 1;

/// Fixed size of a `peer-v1` handshake record (32 bytes).
pub const HANDSHAKE_LEN: usize = 32;

/// Fixed size of a `peer-v1` frame header (32 bytes, `docs/replication/peer-v1.md`).
pub const PEER_FRAME_HEADER_LEN: usize = 32;

/// Proven protobuf / call envelope headroom above [`MAX_ENTRY`] (`2_111_488` bytes).
pub const PEER_MSG_OVERHEAD: usize = (MAX_ENTRY / 2) + 4096;

/// Hard peer message payload ceiling enforced before allocation or decode (`6_326_272` bytes).
pub const MAX_PEER_MESSAGE_LEN: usize = MAX_ENTRY + PEER_MSG_OVERHEAD;

/// Hard total peer transport frame ceiling on the wire (`6_326_304` bytes).
pub const MAX_TRANSPORT_FRAME_LEN: usize = PEER_FRAME_HEADER_LEN + MAX_PEER_MESSAGE_LEN;

/// Frame flag bit 0: urgent / read-fence priority hint.
pub const FLAG_URGENT: u8 = 0x01;

/// Bitmask of all defined v1 frame header flags (any other bit set is refused).
pub const VALID_FLAGS_MASK: u8 = FLAG_URGENT;

const _: () = {
    assert!(MAX_ENTRY == 4_214_784);
    assert!(PEER_MSG_OVERHEAD == 2_111_488);
    assert!(MAX_PEER_MESSAGE_LEN == 6_326_272);
    assert!(MAX_TRANSPORT_FRAME_LEN == 6_326_304);
};

// ------------------------------------------------------------------------------------------------
// CRC-32C (Castagnoli, reflected polynomial 0x82F6_3B78, RFC 3720 appendix B.4)
// ------------------------------------------------------------------------------------------------

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn crc32c_table() -> [u32; 256] {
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

static CRC_TABLE: [u32; 256] = crc32c_table();

#[derive(Clone, Copy)]
struct Crc32c(u32);

impl Crc32c {
    fn new() -> Crc32c {
        Crc32c(!0)
    }

    fn update(&mut self, data: &[u8]) {
        let mut crc = self.0;
        for &byte in data {
            crc = CRC_TABLE[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
        }
        self.0 = crc;
    }

    fn finish(self) -> u32 {
        !self.0
    }
}

/// Computes the Castagnoli CRC-32C checksum of `data`.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = Crc32c::new();
    crc.update(data);
    crc.finish()
}

/// Computes the CRC-32C covering a 32-byte frame header (with bytes `24..28` zeroed) plus `payload`.
pub(crate) fn frame_checksum(header: &[u8; PEER_FRAME_HEADER_LEN], payload: &[u8]) -> u32 {
    let mut crc = Crc32c::new();
    crc.update(&header[0..24]);
    crc.update(&[0u8; 4]);
    crc.update(&header[28..32]);
    crc.update(payload);
    crc.finish()
}

// ------------------------------------------------------------------------------------------------
// Enums & wire types
// ------------------------------------------------------------------------------------------------

/// Role bound into installation-issued mTLS certificates and role-bound RPC endpoints (`D3-3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PeerRole {
    Peer = 1,
    Ingest = 2,
    Query = 3,
    Control = 4,
    Agent = 5,
}

impl PeerRole {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<PeerRole> {
        match code {
            1 => Some(PeerRole::Peer),
            2 => Some(PeerRole::Ingest),
            3 => Some(PeerRole::Query),
            4 => Some(PeerRole::Control),
            5 => Some(PeerRole::Agent),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            PeerRole::Peer => "peer",
            PeerRole::Ingest => "ingest",
            PeerRole::Query => "query",
            PeerRole::Control => "control",
            PeerRole::Agent => "agent",
        }
    }

    pub fn from_str_role(s: &str) -> Option<PeerRole> {
        match s {
            "peer" => Some(PeerRole::Peer),
            "ingest" => Some(PeerRole::Ingest),
            "query" => Some(PeerRole::Query),
            "control" => Some(PeerRole::Control),
            "agent" => Some(PeerRole::Agent),
            _ => None,
        }
    }
}

/// Separate mTLS connection lane so bulk `SnapshotChunk` traffic never delays heartbeats (`I-rep-4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChannelLane {
    Control = 0,
    Snapshot = 1,
}

impl ChannelLane {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<ChannelLane> {
        match code {
            0 => Some(ChannelLane::Control),
            1 => Some(ChannelLane::Snapshot),
            _ => None,
        }
    }
}

/// Wire frame kinds of `peer-v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FrameKind {
    Raft = 1,
    SnapshotChunk = 2,
    LeaderCall = 3,
    LeaderReply = 4,
    Ping = 5,
}

impl FrameKind {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<FrameKind> {
        match code {
            1 => Some(FrameKind::Raft),
            2 => Some(FrameKind::SnapshotChunk),
            3 => Some(FrameKind::LeaderCall),
            4 => Some(FrameKind::LeaderReply),
            5 => Some(FrameKind::Ping),
            _ => None,
        }
    }
}

/// Fixed 32-byte `peer-v1` handshake exchanged immediately after mTLS authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handshake {
    pub format_version: u16,
    pub layout_version: u16,
    pub node_id: u64,
    pub incarnation: u64,
    pub role: PeerRole,
    pub lane: ChannelLane,
}

/// Parsed 32-byte `peer-v1` frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u16,
    pub kind: FrameKind,
    pub flags: u8,
    pub group: u128,
    pub length: u32,
    pub crc32c: u32,
}

/// Decoded, checksum-verified `peer-v1` frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

/// Errors returned by `peer-v1` encoders and decoders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireError {
    Short {
        expected: usize,
        got: usize,
    },
    BadMagic,
    UnsupportedFormatVersion(u16),
    UnsupportedLayoutVersion(u16),
    UnknownRole(u8),
    UnknownLane(u8),
    InvalidNodeId,
    InvalidIncarnation,
    UnknownFrameKind(u8),
    InvalidFlags(u8),
    NonZeroReserved,
    TooLarge {
        length: usize,
        limit: usize,
    },
    LengthMismatch {
        expected: usize,
        got: usize,
    },
    ChecksumMismatch,
    ProtobufDecode(String),
    EntryTooLarge {
        length: usize,
        limit: usize,
    },
    IdentityMismatch {
        cert_node: u64,
        cert_role: PeerRole,
        claimed_node: u64,
        claimed_role: PeerRole,
    },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Short { expected, got } => {
                write!(f, "truncated peer wire input: got {got}, need {expected}")
            }
            WireError::BadMagic => write!(f, "bad peer handshake magic"),
            WireError::UnsupportedFormatVersion(v) => {
                write!(f, "unsupported peer wire format version {v}")
            }
            WireError::UnsupportedLayoutVersion(v) => {
                write!(f, "unsupported peer layout version {v}")
            }
            WireError::UnknownRole(r) => write!(f, "unknown peer role code {r}"),
            WireError::UnknownLane(l) => write!(f, "unknown peer lane code {l}"),
            WireError::InvalidNodeId => write!(f, "peer node_id must be nonzero"),
            WireError::InvalidIncarnation => write!(f, "peer incarnation must be nonzero"),
            WireError::UnknownFrameKind(k) => write!(f, "unknown peer frame kind {k}"),
            WireError::InvalidFlags(fl) => write!(f, "invalid peer frame flags 0x{fl:02x}"),
            WireError::NonZeroReserved => write!(f, "reserved peer header bytes must be zero"),
            WireError::TooLarge { length, limit } => {
                write!(f, "peer payload length {length} exceeds limit {limit}")
            }
            WireError::LengthMismatch { expected, got } => {
                write!(
                    f,
                    "peer wire length mismatch: expected {expected}, got {got}"
                )
            }
            WireError::ChecksumMismatch => write!(f, "peer wire CRC-32C mismatch"),
            WireError::ProtobufDecode(msg) => write!(f, "raft protobuf decode failed: {msg}"),
            WireError::EntryTooLarge { length, limit } => {
                write!(f, "raft entry length {length} exceeds MAX_ENTRY {limit}")
            }
            WireError::IdentityMismatch {
                cert_node,
                cert_role,
                claimed_node,
                claimed_role,
            } => write!(
                f,
                "handshake identity (node={claimed_node}, role={claimed_role:?}) disagrees with certificate (node={cert_node}, role={cert_role:?})"
            ),
        }
    }
}

impl std::error::Error for WireError {}

// ------------------------------------------------------------------------------------------------
// Bounds checks & endian helpers
// ------------------------------------------------------------------------------------------------

fn le_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(buf)
}

fn le_u128(bytes: &[u8], at: usize) -> u128 {
    let mut buf = [0u8; 16];
    buf.copy_from_slice(&bytes[at..at + 16]);
    u128::from_le_bytes(buf)
}

/// Checks `len <= MAX_PEER_MESSAGE_LEN` before allocation or decode.
pub fn check_peer_message_bound(len: usize) -> Result<(), WireError> {
    if len > MAX_PEER_MESSAGE_LEN {
        return Err(WireError::TooLarge {
            length: len,
            limit: MAX_PEER_MESSAGE_LEN,
        });
    }
    Ok(())
}

/// Checks `len <= MAX_TRANSPORT_FRAME_LEN` before allocation or decode.
pub fn check_transport_frame_bound(len: usize) -> Result<(), WireError> {
    if len > MAX_TRANSPORT_FRAME_LEN {
        return Err(WireError::TooLarge {
            length: len,
            limit: MAX_TRANSPORT_FRAME_LEN,
        });
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Handshake codec (32 bytes)
// ------------------------------------------------------------------------------------------------

/// Encodes a 32-byte `peer-v1` handshake.
///
/// Layout (all little-endian):
/// - `0..4`: magic `"SPPH"`
/// - `4..6`: `format_version` (`u16`)
/// - `6..8`: `layout_version` (`u16`)
/// - `8..16`: `node_id` (`u64`, nonzero)
/// - `16..24`: `incarnation` (`u64`, nonzero)
/// - `24`: `role` (`u8`)
/// - `25`: `lane` (`u8`)
/// - `26..28`: reserved (`0u16`)
/// - `28..32`: `crc32c` over bytes `0..28`
pub fn encode_handshake(hs: &Handshake) -> Result<[u8; HANDSHAKE_LEN], WireError> {
    if hs.node_id == 0 {
        return Err(WireError::InvalidNodeId);
    }
    if hs.incarnation == 0 {
        return Err(WireError::InvalidIncarnation);
    }
    let mut out = [0u8; HANDSHAKE_LEN];
    out[0..4].copy_from_slice(&PEER_HANDSHAKE_MAGIC);
    out[4..6].copy_from_slice(&hs.format_version.to_le_bytes());
    out[6..8].copy_from_slice(&hs.layout_version.to_le_bytes());
    out[8..16].copy_from_slice(&hs.node_id.to_le_bytes());
    out[16..24].copy_from_slice(&hs.incarnation.to_le_bytes());
    out[24] = hs.role.code();
    out[25] = hs.lane.code();
    // out[26..28] stays 0 (reserved).
    let checksum = crc32c(&out[..28]);
    out[28..32].copy_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// Decodes and strictly validates a 32-byte `peer-v1` handshake.
///
/// Refuses any unknown `format_version` or `layout_version`, nonzero reserved bytes,
/// unknown role/lane, zero `node_id` or `incarnation`, bad magic, or bad CRC-32C.
pub fn decode_handshake(bytes: &[u8]) -> Result<Handshake, WireError> {
    if bytes.len() < HANDSHAKE_LEN {
        return Err(WireError::Short {
            expected: HANDSHAKE_LEN,
            got: bytes.len(),
        });
    }
    if bytes.len() > HANDSHAKE_LEN {
        return Err(WireError::LengthMismatch {
            expected: HANDSHAKE_LEN,
            got: bytes.len(),
        });
    }
    if bytes[0..4] != PEER_HANDSHAKE_MAGIC {
        return Err(WireError::BadMagic);
    }
    let expected_crc = le_u32(bytes, 28);
    let actual_crc = crc32c(&bytes[..28]);
    if actual_crc != expected_crc {
        return Err(WireError::ChecksumMismatch);
    }
    if bytes[26..28] != [0, 0] {
        return Err(WireError::NonZeroReserved);
    }
    let format_version = le_u16(bytes, 4);
    if format_version != PEER_WIRE_VERSION_V1 {
        return Err(WireError::UnsupportedFormatVersion(format_version));
    }
    let layout_version = le_u16(bytes, 6);
    if layout_version != PEER_LAYOUT_VERSION_V1 {
        return Err(WireError::UnsupportedLayoutVersion(layout_version));
    }
    let role = PeerRole::from_code(bytes[24]).ok_or(WireError::UnknownRole(bytes[24]))?;
    let lane = ChannelLane::from_code(bytes[25]).ok_or(WireError::UnknownLane(bytes[25]))?;
    let node_id = le_u64(bytes, 8);
    if node_id == 0 {
        return Err(WireError::InvalidNodeId);
    }
    let incarnation = le_u64(bytes, 16);
    if incarnation == 0 {
        return Err(WireError::InvalidIncarnation);
    }
    Ok(Handshake {
        format_version,
        layout_version,
        node_id,
        incarnation,
        role,
        lane,
    })
}

// ------------------------------------------------------------------------------------------------
// Frame codec (32-byte header + payload)
// ------------------------------------------------------------------------------------------------

/// Encodes one `peer-v1` frame (32-byte header + `payload`).
///
/// Header layout (`docs/replication/peer-v1.md`, all little-endian):
/// - `0..2`: `version` (`u16` = 1)
/// - `2`: `kind` (`u8`)
/// - `3`: `flags` (`u8`; bit 0 = urgent, bits 1..8 must be 0)
/// - `4..20`: `group` (`u128`)
/// - `20..24`: `length` (`u32`, `<= MAX_PEER_MESSAGE_LEN`)
/// - `24..28`: `crc32c` (`u32`, over header with bytes `24..28` zeroed + payload)
/// - `28..32`: `reserved` (`u32` = 0)
pub fn encode_frame(
    kind: FrameKind,
    flags: u8,
    group: u128,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    if flags & !VALID_FLAGS_MASK != 0 {
        return Err(WireError::InvalidFlags(flags));
    }
    check_peer_message_bound(payload.len())?;
    let length = u32::try_from(payload.len()).map_err(|_| WireError::TooLarge {
        length: payload.len(),
        limit: MAX_PEER_MESSAGE_LEN,
    })?;
    let mut header = [0u8; PEER_FRAME_HEADER_LEN];
    header[0..2].copy_from_slice(&PEER_WIRE_VERSION_V1.to_le_bytes());
    header[2] = kind.code();
    header[3] = flags;
    header[4..20].copy_from_slice(&group.to_le_bytes());
    header[20..24].copy_from_slice(&length.to_le_bytes());
    // header[24..28] is zero during CRC computation; header[28..32] is reserved = 0.
    let checksum = frame_checksum(&header, payload);
    header[24..28].copy_from_slice(&checksum.to_le_bytes());

    let mut out = Vec::with_capacity(PEER_FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parses and validates a 32-byte `peer-v1` frame header **before** allocating any payload buffer.
pub fn decode_frame_header(bytes: &[u8]) -> Result<FrameHeader, WireError> {
    if bytes.len() < PEER_FRAME_HEADER_LEN {
        return Err(WireError::Short {
            expected: PEER_FRAME_HEADER_LEN,
            got: bytes.len(),
        });
    }
    let version = le_u16(bytes, 0);
    if version != PEER_WIRE_VERSION_V1 {
        return Err(WireError::UnsupportedFormatVersion(version));
    }
    let kind = FrameKind::from_code(bytes[2]).ok_or(WireError::UnknownFrameKind(bytes[2]))?;
    let flags = bytes[3];
    if flags & !VALID_FLAGS_MASK != 0 {
        return Err(WireError::InvalidFlags(flags));
    }
    let reserved = le_u32(bytes, 28);
    if reserved != 0 {
        return Err(WireError::NonZeroReserved);
    }
    let length = le_u32(bytes, 20);
    check_peer_message_bound(length as usize)?;
    Ok(FrameHeader {
        version,
        kind,
        flags,
        group: le_u128(bytes, 4),
        length,
        crc32c: le_u32(bytes, 24),
    })
}

/// Decodes and CRC-32C-verifies a complete `peer-v1` frame (exact length, no trailing bytes).
pub fn decode_frame(bytes: &[u8]) -> Result<Frame, WireError> {
    let header = decode_frame_header(bytes)?;
    let expected = PEER_FRAME_HEADER_LEN
        .checked_add(header.length as usize)
        .ok_or(WireError::TooLarge {
            length: usize::MAX,
            limit: MAX_TRANSPORT_FRAME_LEN,
        })?;
    if bytes.len() < expected {
        return Err(WireError::Short {
            expected,
            got: bytes.len(),
        });
    }
    if bytes.len() > expected {
        return Err(WireError::LengthMismatch {
            expected,
            got: bytes.len(),
        });
    }
    let mut hdr_arr = [0u8; PEER_FRAME_HEADER_LEN];
    hdr_arr.copy_from_slice(&bytes[..PEER_FRAME_HEADER_LEN]);
    let payload = &bytes[PEER_FRAME_HEADER_LEN..expected];
    let actual_crc = frame_checksum(&hdr_arr, payload);
    if actual_crc != header.crc32c {
        return Err(WireError::ChecksumMismatch);
    }
    Ok(Frame {
        header,
        payload: payload.to_vec(),
    })
}

// ------------------------------------------------------------------------------------------------
// Raft protobuf message framing with `MAX_ENTRY` & `MAX_PEER_MESSAGE_LEN` enforcement
// ------------------------------------------------------------------------------------------------

/// Encodes an `eraftpb::Message`, enforcing `entry.data.len() <= MAX_ENTRY` and
/// `encoded_len() <= MAX_PEER_MESSAGE_LEN` before allocating the output buffer.
pub fn encode_raft_message(msg: &Message) -> Result<Vec<u8>, WireError> {
    for entry in &msg.entries {
        if entry.data.len() > MAX_ENTRY {
            return Err(WireError::EntryTooLarge {
                length: entry.data.len(),
                limit: MAX_ENTRY,
            });
        }
    }
    check_peer_message_bound(msg.encoded_len())?;
    let bytes = msg
        .write_to_bytes()
        .map_err(|e| WireError::ProtobufDecode(e.to_string()))?;
    check_peer_message_bound(bytes.len())?;
    Ok(bytes)
}

/// Decodes an `eraftpb::Message`, refusing oversized payloads **before** protobuf decode and
/// refusing any decoded entry whose payload exceeds [`MAX_ENTRY`].
pub fn decode_raft_message(payload: &[u8]) -> Result<Message, WireError> {
    check_peer_message_bound(payload.len())?;
    let mut msg = Message::default();
    msg.merge_from_bytes(payload)
        .map_err(|e| WireError::ProtobufDecode(e.to_string()))?;
    for entry in &msg.entries {
        if entry.data.len() > MAX_ENTRY {
            return Err(WireError::EntryTooLarge {
                length: entry.data.len(),
                limit: MAX_ENTRY,
            });
        }
    }
    Ok(msg)
}
