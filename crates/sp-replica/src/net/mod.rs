//! Peer wire format (`peer-v1`), DER X.509 peer identity reader, sans-IO flow control and
//! scheduling, and the host-side tokio/mTLS peer transport shell (Task 2.12).
//!
//! * [`wire`]: sans-IO `peer-v1` handshake and frame codec, CRC-32C, and `MAX_PEER_MESSAGE_LEN`
//!   enforcement before allocation or decode.
//! * [`x509`]: sans-IO zero-unsafe DER X.509 v3 SAN/identity extractor (fuzzed).
//! * [`flow`]: sans-IO [`PeerNet`] boundary, per-peer / per-group scheduling, idle heartbeat
//!   supersession, read-fence heartbeat priority, safe contiguous append merging, and seeded
//!   reconnect backoff (`I-rep-4`, `I-rep-6`, `I-rep-7`).
//! * [`tls`], [`conn`], [`server`]: host-side mTLS 1.3 (`rustls` + `ring`, D111) and tokio
//!   two-lane transport shell (exempt from `lint-seams`).

pub mod conn;
pub mod flow;
pub mod server;
pub mod tls;
pub mod wire;
pub mod x509;

pub use flow::{
    AuthenticatedPeer, FlowConfig, InFlightToken, InboundDispatcher, InboundDropReason,
    InboundFrame, NetNotice, OutboundFrame, OutboundMeta, PeerNet, PeerScheduler, PeerStats,
    Priority, ReconnectBackoff, SendStatus, SimPeerHandle, SimPeerNetwork, UnreachableReason,
};
pub use server::{PeerTransport, PeerTransportConfig, TransportError};
pub use tls::{PeerTlsPolicy, TlsConfigError, TlsMaterial};
pub use wire::{
    ChannelLane, FLAG_URGENT, Frame, FrameHeader, FrameKind, HANDSHAKE_LEN, Handshake,
    MAX_PEER_MESSAGE_LEN, MAX_TRANSPORT_FRAME_LEN, PEER_FRAME_HEADER_LEN, PEER_HANDSHAKE_MAGIC,
    PEER_LAYOUT_VERSION_V1, PEER_MSG_OVERHEAD, PEER_WIRE_VERSION_V1, PeerRole, VALID_FLAGS_MASK,
    WireError, check_peer_message_bound, check_transport_frame_bound, crc32c, decode_frame,
    decode_frame_header, decode_handshake, decode_raft_message, encode_frame, encode_handshake,
    encode_raft_message,
};
pub use x509::{
    PeerIdentity, X509Error, extract_peer_identity, extract_san_uris_and_dns, format_identity_uri,
    parse_identity_uri,
};
