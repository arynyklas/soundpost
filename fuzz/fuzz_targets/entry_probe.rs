//! Replicated entry codec, pinned erasure probe, cancel/epoch fences, typed sealed page decoder,
//! and bounded zstd decompression (Task 2.23 Step 4, `I-g2-4`).
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_replica::net::crc32c;
use sp_storage::codec::page::{PAGE_HEADER_LEN, decode_page, decode_page_header};
use sp_storage::codec::zstd::{MAX_DECODED_PAGE_BYTES, decompress};
use sp_storage::entry::{
    decode_batch, decode_cancel_fence, decode_entry, decode_probe, encode_batch_checked,
    encode_cancel_fence,
};
use sp_storage::fence_entry::{
    decode_epoch_barrier, decode_recording_intent, encode_epoch_barrier, encode_recording_intent,
};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };

    // 1. Replicated entry codec (`SPBE` batch, `SPDN` fence, `SPCF` cancel fence) + pinned probe.
    let _ = decode_probe(rest);
    if let Ok(batch) = decode_batch(rest) {
        let probe = decode_probe(rest).expect("decoded batch must have valid pinned probe");
        let _ = probe;
        if let Ok(re) = encode_batch_checked(&batch) {
            let again = decode_batch(&re).expect("re-encoded batch must decode");
            assert_eq!(again, batch);
        }
    }
    let _ = decode_entry(rest);
    if let Ok(cf) = decode_cancel_fence(rest) {
        assert_eq!(encode_cancel_fence(cf.reservation), rest);
    }

    // 2. Epoch barrier (`SPEB`) and recording intent (`SPRI`) codecs.
    if let Ok(barrier) = decode_epoch_barrier(rest) {
        assert_eq!(encode_epoch_barrier(&barrier), rest);
    }
    if let Ok(intent) = decode_recording_intent(rest) {
        assert_eq!(encode_recording_intent(&intent), rest);
    }

    // 3. Sealed page codec (`SPPG` v1): optionally repair wire CRC so column/zstd decoders run.
    let mut page_bytes = rest.to_vec();
    if flags & 1 != 0 && page_bytes.len() >= PAGE_HEADER_LEN {
        let mut buf = Vec::with_capacity(page_bytes.len() - 4);
        buf.extend_from_slice(&page_bytes[..24]);
        buf.extend_from_slice(&page_bytes[PAGE_HEADER_LEN..]);
        let c = crc32c(&buf);
        page_bytes[24..28].copy_from_slice(&c.to_le_bytes());
    }
    let _ = decode_page_header(&page_bytes);
    let _ = decode_page(&page_bytes);

    // 4. Bounded RFC 8878 zstd decompression (must never OOM or panic, capped at MAX_DECODED_PAGE_BYTES).
    let cap = if flags & 2 != 0 {
        64 * 1024
    } else {
        MAX_DECODED_PAGE_BYTES
    };
    if let Ok(out) = decompress(rest, cap) {
        assert!(out.len() <= cap);
    }
});
