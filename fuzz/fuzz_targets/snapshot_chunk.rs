//! Snapshot transfer token, chunk, and manifest wire decoders (Task 2.23 Step 4, `I-g2-4`):
//! arbitrary bytes never panic, and decoded values re-encode canonically.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_replica::net::crc32c;
use sp_replica::snapshot::{SNAPSHOT_TOKEN_LEN, SnapshotTransferToken};
use sp_storage::snapshot_install::{SnapshotChunk, SnapshotManifestPayload};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };

    // 1. SnapshotTransferToken (`SPTK` v1, 132 bytes).
    let mut tok_bytes = rest.to_vec();
    if flags & 1 != 0 && tok_bytes.len() == SNAPSHOT_TOKEN_LEN {
        let c = crc32c(&tok_bytes[..SNAPSHOT_TOKEN_LEN - 4]);
        tok_bytes[SNAPSHOT_TOKEN_LEN - 4..].copy_from_slice(&c.to_le_bytes());
    }
    if let Ok(tok) = SnapshotTransferToken::decode(&tok_bytes) {
        assert_eq!(tok.encode(), tok_bytes);
    }

    // 2. SnapshotChunk (`SPSC` v1).
    let mut chunk_bytes = rest.to_vec();
    if flags & 2 != 0 && chunk_bytes.len() >= 4 {
        let body_len = chunk_bytes.len() - 4;
        let c = crc32c(&chunk_bytes[..body_len]);
        chunk_bytes[body_len..].copy_from_slice(&c.to_le_bytes());
    }
    if let Ok(chunk) = SnapshotChunk::decode(&chunk_bytes) {
        assert_eq!(chunk.encode(), chunk_bytes);
    }

    // 3. SnapshotManifestPayload (`SPSM` v1).
    let mut manifest_bytes = rest.to_vec();
    if flags & 4 != 0 && manifest_bytes.len() >= 4 {
        let body_len = manifest_bytes.len() - 4;
        let c = crc32c(&manifest_bytes[..body_len]);
        manifest_bytes[body_len..].copy_from_slice(&c.to_le_bytes());
    }
    if let Ok(manifest) = SnapshotManifestPayload::decode_raw(&manifest_bytes) {
        let _ = manifest.validate_required_tables();
        let re = manifest.encode_raw();
        let again = SnapshotManifestPayload::decode_raw(&re)
            .expect("re-encoded snapshot manifest must decode");
        assert_eq!(again, manifest);
    }
});
