//! Frontier decode: the header block and a slot region over arbitrary bytes never panic, and what decodes is the
//! canonical encoding of its fields.
//!
//! Input: one flag byte, then the bytes of the block. Bit 0 picks the slot expected, bit 1 sizes the bytes to a whole
//! 4 KiB region (zero padded or cut), bit 2 repairs the record checksum (bytes 124..128) so the field checks run.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_storage::wal::{
    RECORD_LEN, REGION, crc32c, decode_frontier_header, decode_slot, encode_frontier_header,
    encode_slot_region,
};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let expected = flags & 1;
    let mut bytes = rest.to_vec();
    if flags & 2 != 0 {
        bytes.resize(REGION as usize, 0);
    }
    if flags & 4 != 0 && bytes.len() >= RECORD_LEN {
        let checksum = crc32c(&bytes[..RECORD_LEN - 4]);
        bytes[RECORD_LEN - 4..RECORD_LEN].copy_from_slice(&checksum.to_le_bytes());
    }
    if let Ok(header) = decode_frontier_header(&bytes) {
        // the header block is the record and zeros: a whole region is exactly its canonical encoding
        if bytes.len() == REGION as usize {
            assert_eq!(encode_frontier_header(&header), bytes);
        }
    }
    if let Ok(slot) = decode_slot(&bytes, expected) {
        assert_eq!(slot.slot, expected);
        assert_eq!(
            encode_slot_region(&slot),
            bytes,
            "a decoded slot is its canonical encoding"
        );
    }
});
