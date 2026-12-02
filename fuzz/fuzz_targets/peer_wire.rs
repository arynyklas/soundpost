//! Peer wire v1 decode: arbitrary bytes never panic, and any decoded handshake or frame
//! round-trips canonically back to the identical wire bytes (Task 2.12).
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_replica::net::{
    HANDSHAKE_LEN, PEER_FRAME_HEADER_LEN, crc32c, decode_frame, decode_frame_header,
    decode_handshake, decode_raft_message, encode_frame, encode_handshake, encode_raft_message,
};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };

    // 1. Handshake decoder: optionally repair CRC so field validation paths execute.
    let mut hs_bytes = rest.to_vec();
    if flags & 1 != 0 && hs_bytes.len() == HANDSHAKE_LEN {
        let c = crc32c(&hs_bytes[..28]);
        hs_bytes[28..32].copy_from_slice(&c.to_le_bytes());
    }
    if let Ok(hs) = decode_handshake(&hs_bytes) {
        let again = encode_handshake(&hs).expect("decoded handshake re-encodes");
        assert_eq!(again.as_slice(), hs_bytes.as_slice());
    }

    // 2. Frame header and full frame decoder: optionally repair CRC-32C.
    let mut frame_bytes = rest.to_vec();
    if flags & 2 != 0 && frame_bytes.len() >= PEER_FRAME_HEADER_LEN {
        let mut covered = Vec::with_capacity(frame_bytes.len());
        covered.extend_from_slice(&frame_bytes[..24]);
        covered.extend_from_slice(&[0u8; 4]);
        covered.extend_from_slice(&frame_bytes[28..]);
        let c = crc32c(&covered);
        frame_bytes[24..28].copy_from_slice(&c.to_le_bytes());
    }
    let header_res = decode_frame_header(&frame_bytes);
    if let Ok(frame) = decode_frame(&frame_bytes) {
        let header = header_res.expect("valid frame has valid header");
        assert_eq!(header, frame.header);
        assert_eq!(header.length as usize, frame.payload.len());
        let again = encode_frame(
            frame.header.kind,
            frame.header.flags,
            frame.header.group,
            &frame.payload,
        )
        .expect("decoded frame re-encodes");
        assert_eq!(again, frame_bytes);
    }

    // 3. Raft protobuf message decoder (never panics, enforces MAX_ENTRY).
    if let Ok(msg) = decode_raft_message(rest) {
        let _ = encode_raft_message(&msg);
    }
});
