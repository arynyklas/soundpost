//! Peer wire format (`peer-v1`) and DER X.509 SAN decoder unit & boundary tests (Task 2.12).
//!
//! Covers obligations `I-rep-4`, `D6-17`, and `D3-3` (`production test`).

mod pki_support;

use pki_support::TestCa;
use raft::eraftpb::{Entry, Message, MessageType};
use sp_replica::errors::MAX_ENTRY;
use sp_replica::net::{
    ChannelLane, FLAG_URGENT, FrameKind, HANDSHAKE_LEN, Handshake, MAX_PEER_MESSAGE_LEN,
    MAX_TRANSPORT_FRAME_LEN, PEER_FRAME_HEADER_LEN, PEER_HANDSHAKE_MAGIC, PEER_LAYOUT_VERSION_V1,
    PEER_WIRE_VERSION_V1, PeerIdentity, PeerRole, WireError, X509Error, check_peer_message_bound,
    check_transport_frame_bound, crc32c, decode_frame, decode_frame_header, decode_handshake,
    decode_raft_message, encode_frame, encode_handshake, encode_raft_message,
    extract_peer_identity, extract_san_uris_and_dns, format_identity_uri, parse_identity_uri,
};
use sp_sim::{Rng, Seed};

// obligation: I-rep-4, D6-17
#[test]
fn every_wire_decoder_rejects_truncated_oversized_and_unknown_input_without_panic() {
    // RFC 3720 CRC-32C check vector ("123456789" -> 0xe3069283).
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);

    // 1. Handshake truncation, bad magic, bad versions, bad role/lane, zero node/incarnation, bad crc.
    let valid_hs = Handshake {
        format_version: PEER_WIRE_VERSION_V1,
        layout_version: PEER_LAYOUT_VERSION_V1,
        node_id: 7,
        incarnation: 42,
        role: PeerRole::Peer,
        lane: ChannelLane::Control,
    };
    let encoded_hs = encode_handshake(&valid_hs).expect("valid handshake encodes");
    assert_eq!(encoded_hs.len(), HANDSHAKE_LEN);
    assert_eq!(
        decode_handshake(&encoded_hs).expect("valid handshake decodes"),
        valid_hs
    );

    // Every truncated prefix and trailing-byte extension is rejected cleanly.
    for cut in 0..HANDSHAKE_LEN {
        assert!(matches!(
            decode_handshake(&encoded_hs[..cut]),
            Err(WireError::Short { .. })
        ));
    }
    let mut extended_hs = encoded_hs.to_vec();
    extended_hs.push(0);
    assert!(matches!(
        decode_handshake(&extended_hs),
        Err(WireError::LengthMismatch { .. })
    ));

    // Flipping every single byte of a valid handshake is rejected (magic, checksum, or field).
    for i in 0..HANDSHAKE_LEN {
        let mut tampered = encoded_hs;
        tampered[i] ^= 0x01;
        assert!(
            decode_handshake(&tampered).is_err(),
            "bit flip at handshake byte {i} must fail"
        );
    }

    // Re-checksummed invalid fields: unknown role, unknown lane, reserved nonzero, zero node/incarnation.
    let rechecksum_hs = |mut raw: [u8; HANDSHAKE_LEN]| -> [u8; HANDSHAKE_LEN] {
        let c = crc32c(&raw[..28]);
        raw[28..32].copy_from_slice(&c.to_le_bytes());
        raw
    };
    let mut bad_role = encoded_hs;
    bad_role[24] = 99;
    assert!(matches!(
        decode_handshake(&rechecksum_hs(bad_role)),
        Err(WireError::UnknownRole(99))
    ));
    let mut bad_lane = encoded_hs;
    bad_lane[25] = 7;
    assert!(matches!(
        decode_handshake(&rechecksum_hs(bad_lane)),
        Err(WireError::UnknownLane(7))
    ));
    let mut bad_res = encoded_hs;
    bad_res[26] = 1;
    assert!(matches!(
        decode_handshake(&rechecksum_hs(bad_res)),
        Err(WireError::NonZeroReserved)
    ));
    let mut zero_node = encoded_hs;
    zero_node[8..16].copy_from_slice(&0u64.to_le_bytes());
    assert!(matches!(
        decode_handshake(&rechecksum_hs(zero_node)),
        Err(WireError::InvalidNodeId)
    ));
    let mut zero_inc = encoded_hs;
    zero_inc[16..24].copy_from_slice(&0u64.to_le_bytes());
    assert!(matches!(
        decode_handshake(&rechecksum_hs(zero_inc)),
        Err(WireError::InvalidIncarnation)
    ));
    let mut bad_magic = encoded_hs;
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert!(matches!(
        decode_handshake(&rechecksum_hs(bad_magic)),
        Err(WireError::BadMagic)
    ));

    // 2. Frame header & full frame truncation, unknown version/kind/flags, nonzero reserved, oversized length!
    let valid_frame =
        encode_frame(FrameKind::Ping, FLAG_URGENT, 11, b"hello").expect("valid frame encodes");
    assert_eq!(valid_frame.len(), PEER_FRAME_HEADER_LEN + 5);
    let decoded = decode_frame(&valid_frame).expect("valid frame decodes");
    assert_eq!(decoded.header.kind, FrameKind::Ping);
    assert_eq!(decoded.header.flags, FLAG_URGENT);
    assert_eq!(decoded.header.group, 11);
    assert_eq!(decoded.payload, b"hello");

    for cut in 0..valid_frame.len() {
        assert!(decode_frame(&valid_frame[..cut]).is_err());
    }
    let mut trailing = valid_frame.clone();
    trailing.push(0);
    assert!(matches!(
        decode_frame(&trailing),
        Err(WireError::LengthMismatch { .. })
    ));

    // Flipping any byte in the frame is rejected.
    for i in 0..valid_frame.len() {
        let mut tampered = valid_frame.clone();
        tampered[i] ^= 0x80;
        assert!(
            decode_frame(&tampered).is_err(),
            "bit flip at frame byte {i} must fail"
        );
    }

    // Oversized length in header ONLY (32 bytes, NO payload allocated) MUST be refused immediately!
    let mut oversized_hdr = [0u8; PEER_FRAME_HEADER_LEN];
    oversized_hdr[0..2].copy_from_slice(&PEER_WIRE_VERSION_V1.to_le_bytes());
    oversized_hdr[2] = FrameKind::Raft.code();
    oversized_hdr[20..24].copy_from_slice(&((MAX_PEER_MESSAGE_LEN as u32) + 1).to_le_bytes());
    assert!(matches!(
        decode_frame_header(&oversized_hdr),
        Err(WireError::TooLarge { .. })
    ));
    assert!(matches!(
        decode_frame(&oversized_hdr),
        Err(WireError::TooLarge { .. })
    ));
    // u32::MAX length must never overflow or allocate.
    oversized_hdr[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        decode_frame_header(&oversized_hdr),
        Err(WireError::TooLarge { .. })
    ));

    // Unknown frame version, kind, flags, and nonzero reserved.
    let mut bad_ver = [0u8; PEER_FRAME_HEADER_LEN];
    bad_ver[0..2].copy_from_slice(&2u16.to_le_bytes());
    bad_ver[2] = FrameKind::Raft.code();
    assert!(matches!(
        decode_frame_header(&bad_ver),
        Err(WireError::UnsupportedFormatVersion(2))
    ));

    let mut bad_kind = [0u8; PEER_FRAME_HEADER_LEN];
    bad_kind[0..2].copy_from_slice(&PEER_WIRE_VERSION_V1.to_le_bytes());
    bad_kind[2] = 0x7f;
    assert!(matches!(
        decode_frame_header(&bad_kind),
        Err(WireError::UnknownFrameKind(0x7f))
    ));

    let mut bad_flags = [0u8; PEER_FRAME_HEADER_LEN];
    bad_flags[0..2].copy_from_slice(&PEER_WIRE_VERSION_V1.to_le_bytes());
    bad_flags[2] = FrameKind::Raft.code();
    bad_flags[3] = 0xfe;
    assert!(matches!(
        decode_frame_header(&bad_flags),
        Err(WireError::InvalidFlags(0xfe))
    ));

    let mut bad_fres = [0u8; PEER_FRAME_HEADER_LEN];
    bad_fres[0..2].copy_from_slice(&PEER_WIRE_VERSION_V1.to_le_bytes());
    bad_fres[2] = FrameKind::Raft.code();
    bad_fres[28] = 1;
    assert!(matches!(
        decode_frame_header(&bad_fres),
        Err(WireError::NonZeroReserved)
    ));

    // 3. Bounds checks.
    assert!(check_peer_message_bound(MAX_PEER_MESSAGE_LEN).is_ok());
    assert!(matches!(
        check_peer_message_bound(MAX_PEER_MESSAGE_LEN + 1),
        Err(WireError::TooLarge { .. })
    ));
    assert!(check_transport_frame_bound(MAX_TRANSPORT_FRAME_LEN).is_ok());
    assert!(matches!(
        check_transport_frame_bound(MAX_TRANSPORT_FRAME_LEN + 1),
        Err(WireError::TooLarge { .. })
    ));

    // 4. Seeded random garbage fed to all decoders never panics.
    let mut rng = Seed(0x212_0001).rng();
    for _ in 0..512 {
        let len = rng.below(128) as usize;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = rng.next_u64() as u8;
        }
        let _ = decode_handshake(&buf);
        let _ = decode_frame_header(&buf);
        let _ = decode_frame(&buf);
        let _ = decode_raft_message(&buf);
        let _ = extract_peer_identity(&buf);
    }
    let _ = PEER_HANDSHAKE_MAGIC;
}

// obligation: D6-17
#[test]
fn wire_handshake_frame_and_raft_message_round_trip_and_reject_oversized_entries() {
    let mut msg = Message {
        msg_type: MessageType::MsgAppend as i32,
        from: 1,
        to: 2,
        term: 5,
        index: 10,
        log_term: 5,
        commit: 9,
        ..Message::default()
    };
    msg.entries.push(Entry {
        term: 5,
        index: 11,
        data: vec![0x42; 1024],
        ..Entry::default()
    });
    let payload = encode_raft_message(&msg).expect("encode raft message");
    let frame_bytes = encode_frame(FrameKind::Raft, 0, 17, &payload).expect("encode frame");
    let frame = decode_frame(&frame_bytes).expect("decode frame");
    assert_eq!(frame.header.kind, FrameKind::Raft);
    assert_eq!(frame.header.group, 17);
    let decoded_msg = decode_raft_message(&frame.payload).expect("decode raft message");
    assert_eq!(decoded_msg.from, 1);
    assert_eq!(decoded_msg.to, 2);
    assert_eq!(decoded_msg.entries.len(), 1);
    assert_eq!(decoded_msg.entries[0].data.len(), 1024);

    // An entry strictly above MAX_ENTRY is refused by both encode_raft_message and decode_raft_message.
    let mut oversized_msg = Message {
        msg_type: MessageType::MsgAppend as i32,
        from: 1,
        to: 2,
        term: 5,
        ..Message::default()
    };
    oversized_msg.entries.push(Entry {
        term: 5,
        index: 12,
        data: vec![0x11; MAX_ENTRY + 1],
        ..Entry::default()
    });
    assert!(matches!(
        encode_raft_message(&oversized_msg),
        Err(WireError::EntryTooLarge { .. })
    ));
    // Even if a hostile sender encodes it directly with prost and puts it in a peer message below
    // MAX_PEER_MESSAGE_LEN, decode_raft_message refuses it!
    use raft::protocompat::PbMessageExt;
    let raw_oversized = oversized_msg.write_to_bytes().expect("raw protobuf");
    assert!(raw_oversized.len() <= MAX_PEER_MESSAGE_LEN);
    assert!(matches!(
        decode_raft_message(&raw_oversized),
        Err(WireError::EntryTooLarge { .. })
    ));

    // A frame payload larger than MAX_PEER_MESSAGE_LEN is refused on encode too.
    let huge = vec![0u8; MAX_PEER_MESSAGE_LEN + 1];
    assert!(matches!(
        encode_frame(FrameKind::SnapshotChunk, 0, 1, &huge),
        Err(WireError::TooLarge { .. })
    ));
}

// obligation: D3-3
#[test]
fn x509_san_reader_extracts_valid_identity_and_rejects_malformed_or_ambiguous_der() {
    let ca = TestCa::new("inst-alpha-01", 10);
    let peer = ca.issue_peer(7, PeerRole::Peer, 101);
    let id = extract_peer_identity(&peer.node_cert_der).expect("extract valid peer identity");
    assert_eq!(
        id,
        PeerIdentity {
            installation: "inst-alpha-01".to_owned(),
            role: PeerRole::Peer,
            node_id: 7,
        }
    );
    let (uris, dns) = extract_san_uris_and_dns(&peer.node_cert_der).expect("extract sans");
    assert_eq!(
        uris,
        vec![format_identity_uri("inst-alpha-01", PeerRole::Peer, 7)]
    );
    assert_eq!(dns, vec!["localhost".to_owned()]);

    // Trailing byte after valid DER is rejected.
    let mut trailing = peer.node_cert_der.clone();
    trailing.push(0x00);
    assert!(matches!(
        extract_peer_identity(&trailing),
        Err(X509Error::TrailingBytes)
    ));

    // Truncating anywhere fails without panicking.
    for cut in 0..peer.node_cert_der.len() {
        assert!(extract_peer_identity(&peer.node_cert_der[..cut]).is_err());
    }

    // Certificate with zero Soundpost identity SANs is refused.
    let no_san = ca.issue_with_uris(
        "no-san",
        "200101000000Z",
        "350101000000Z",
        &[],
        &["localhost"],
        102,
    );
    assert!(matches!(
        extract_peer_identity(&no_san.node_cert_der),
        Err(X509Error::MissingIdentitySan)
    ));

    // Certificate with two Soundpost identity SANs is refused as ambiguous!
    let uri1 = format_identity_uri("inst-alpha-01", PeerRole::Peer, 1);
    let uri2 = format_identity_uri("inst-alpha-01", PeerRole::Peer, 2);
    let two_sans = ca.issue_with_uris(
        "ambiguous",
        "200101000000Z",
        "350101000000Z",
        &[&uri1, &uri2],
        &["localhost"],
        103,
    );
    assert!(matches!(
        extract_peer_identity(&two_sans.node_cert_der),
        Err(X509Error::AmbiguousIdentitySan)
    ));

    // Malformed identity URIs are rejected.
    assert!(parse_identity_uri("spiffe://other/inst/a/role/peer/node/1").is_err());
    assert!(parse_identity_uri("spiffe://soundpost.internal/inst/a/role/peer/node/0").is_err());
    assert!(parse_identity_uri("spiffe://soundpost.internal/inst/a/role/admin/node/1").is_err());
    assert!(parse_identity_uri("spiffe://soundpost.internal/inst//role/peer/node/1").is_err());

    // Adversarial DER X.509 SAN edge cases:
    // 1. Mixed-case second SPIFFE URI cannot smuggle past AmbiguousIdentitySan.
    let spoof_upper = "SPIFFE://soundpost.internal/inst/inst-alpha-01/role/peer/node/2";
    let mixed_case_ambig = ca.issue_with_uris(
        "mixed-case-ambig",
        "200101000000Z",
        "350101000000Z",
        &[&uri1, spoof_upper],
        &["localhost"],
        104,
    );
    assert!(
        extract_peer_identity(&mixed_case_ambig.node_cert_der).is_err(),
        "second SPIFFE URI with uppercase scheme must be rejected"
    );

    // 2. Embedded NUL or ASCII control chars in SAN URI or dNSName must be rejected.
    let nul_dns = ca.issue_with_uris(
        "nul-dns",
        "200101000000Z",
        "350101000000Z",
        &[&uri1],
        &["local\0host"],
        105,
    );
    assert!(
        extract_san_uris_and_dns(&nul_dns.node_cert_der).is_err(),
        "NUL byte in dNSName must be rejected"
    );
    let ctrl_uri = ca.issue_with_uris(
        "ctrl-uri",
        "200101000000Z",
        "350101000000Z",
        &[&uri1, "https://example.com/\r\nbad"],
        &["localhost"],
        106,
    );
    assert!(
        extract_san_uris_and_dns(&ctrl_uri.node_cert_der).is_err(),
        "ASCII control chars in SAN URI must be rejected"
    );

    // 3. Empty GeneralNames SEQUENCE {} in SAN extension is invalid per RFC 5280 §4.2.1.6.
    let empty_san = pki_support::build_cert_with_raw_san(&ca, &[], 107);
    assert!(
        extract_san_uris_and_dns(&empty_san).is_err(),
        "empty SAN GeneralNames sequence must be rejected"
    );

    // 4. Unknown/bogus ASN.1 tag (0x30) inside GeneralNames must be rejected.
    let bogus_gn = pki_support::build_cert_with_raw_san(&ca, &[0x30, 0x00], 108);
    assert!(
        extract_san_uris_and_dns(&bogus_gn).is_err(),
        "non-GeneralName tag inside SAN must be rejected"
    );

    // 5. X.509 v1 certificate carrying v3 [3] extensions must be rejected per RFC 5280.
    let v1_with_ext = pki_support::build_v1_cert_with_extensions(&ca, &uri1, 109);
    assert!(
        extract_peer_identity(&v1_with_ext).is_err(),
        "v1 certificate with [3] extensions must be rejected"
    );
}
