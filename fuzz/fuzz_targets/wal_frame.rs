//! WAL frame decode: arbitrary bytes never panic, and a frame that decodes is the canonical encoding of its fields.
//!
//! Input: one flag byte, then the bytes of the frame. The flags pick the atomic write unit (bits 0-1), repair the
//! checksum of the header the bytes carry (bit 2, so the field decoders run), expect the position the header names
//! (bit 3, otherwise the position 0/0/0/0) and size the bytes to the frame the header describes (bit 4).
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_storage::wal::{
    HEADER_LEN, MAX_PAYLOAD, Position, crc32c, decode, decode_header, encode, frame_len,
};

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let unit = [512u32, 1024, 2048, 4096][usize::from(flags & 3)];
    let mut bytes = rest.to_vec();
    if bytes.len() >= HEADER_LEN {
        let length = le_u32(&bytes, 12);
        if flags & 16 != 0 && length <= 1 << 16 {
            bytes.resize(usize::try_from(frame_len(length, unit)).expect("small"), 0);
        }
        if flags & 4 != 0 && length <= MAX_PAYLOAD && HEADER_LEN + length as usize <= bytes.len() {
            let mut covered = bytes[..8].to_vec();
            covered.extend_from_slice(&[0; 4]);
            covered.extend_from_slice(&bytes[12..HEADER_LEN]);
            covered.extend_from_slice(&bytes[HEADER_LEN..HEADER_LEN + length as usize]);
            let checksum = crc32c(&covered);
            bytes[8..12].copy_from_slice(&checksum.to_le_bytes());
        }
    }
    let expected = if flags & 8 != 0 && bytes.len() >= HEADER_LEN {
        Position {
            group: le_u64(&bytes, 16),
            generation: le_u64(&bytes, 24),
            segment: le_u64(&bytes, 32),
            offset: le_u64(&bytes, 40),
        }
    } else {
        Position::default()
    };
    let header = decode_header(&bytes);
    if let Ok(frame) = decode(&bytes, expected, unit) {
        let header = header.expect("a frame that decodes has a header that decodes");
        assert_eq!(header.position, expected);
        assert_eq!(header.index, frame.index);
        assert_eq!(header.length as usize, frame.payload.len());
        let again = encode(
            expected,
            frame.kind,
            frame.index,
            frame.term,
            frame.ordinal,
            &frame.payload,
            unit,
        )
        .expect("a decoded frame encodes again");
        assert_eq!(again, bytes, "a decoded frame is its canonical encoding");
    }
});
