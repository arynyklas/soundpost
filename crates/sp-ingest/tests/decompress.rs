// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

// Covers: P-ingest-6

use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;
use sp_ingest::{
    MAX_COMPRESSED_BYTES, MAX_EXPANDED_BYTES, decode_body, decompress_gzip,
    decompress_gzip_bounded, decompress_gzip_reader,
};
use sp_model::Code;

fn gzip_bytes(plain: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(plain).unwrap();
    enc.finish().unwrap()
}

// obligation: P-ingest-6
#[test]
fn gzip_roundtrip_and_identity_encoding() {
    let payload = br#"{"version":1,"records":[]}"#;
    let gz = gzip_bytes(payload);

    assert_eq!(decompress_gzip(&gz).unwrap(), payload);
    assert_eq!(decode_body(&gz, Some("gzip")).unwrap(), payload);
    assert_eq!(decode_body(&gz, Some(" GZIP ")).unwrap(), payload);
    assert_eq!(decode_body(payload, None).unwrap(), payload);
    assert_eq!(decode_body(payload, Some("")).unwrap(), payload);
    assert_eq!(decode_body(payload, Some("identity")).unwrap(), payload);
    assert_eq!(decode_body(payload, Some("IDENTITY")).unwrap(), payload);

    // Gzip stream with optional header fields (FNAME, FCOMMENT, FEXTRA) decodes cleanly.
    let mut builder = flate2::GzBuilder::new()
        .filename("batch.json")
        .comment("soundpost-v1")
        .extra(b"meta")
        .write(Vec::new(), Compression::default());
    builder.write_all(payload).unwrap();
    let gz_with_headers = builder.finish().unwrap();
    assert_eq!(decompress_gzip(&gz_with_headers).unwrap(), payload);

    // Unsupported and multi-token encodings return Code::Unsupported (HTTP 415).
    for bad in ["br", "deflate", "gzip, gzip", "zstd"] {
        let err = decode_body(payload, Some(bad)).unwrap_err();
        assert_eq!(err.code(), Code::Unsupported, "encoding {bad}");
        assert!(!err.retryable());
    }
}

// obligation: P-ingest-6
#[test]
fn gzip_bomb_stopped_at_4_mib_expanded_limit() {
    // 5 MiB of zeroes compresses to only ~5 KiB (far under the 1 MiB compressed cap),
    // but exceeds MAX_EXPANDED_BYTES (4 MiB) on expansion.
    let five_mib = vec![0u8; MAX_EXPANDED_BYTES + 1024 * 1024];
    let bomb = gzip_bytes(&five_mib);
    assert!(
        bomb.len() < 32 * 1024,
        "bomb should be tiny compressed: {}",
        bomb.len()
    );

    let err = decompress_gzip(&bomb).unwrap_err();
    assert_eq!(err.code(), Code::TooLarge);
    assert!(!err.retryable());

    // Exact 4 MiB boundary succeeds; 4 MiB + 1 byte fails with TooLarge.
    let exact = gzip_bytes(&vec![b'a'; MAX_EXPANDED_BYTES]);
    assert_eq!(decompress_gzip(&exact).unwrap().len(), MAX_EXPANDED_BYTES);

    let one_over = gzip_bytes(&vec![b'a'; MAX_EXPANDED_BYTES + 1]);
    assert_eq!(
        decompress_gzip(&one_over).unwrap_err().code(),
        Code::TooLarge
    );
}

// obligation: P-ingest-6
#[test]
fn compressed_limit_enforced_before_decoding() {
    let oversized = vec![0u8; MAX_COMPRESSED_BYTES + 1];
    let err = decompress_gzip(&oversized).unwrap_err();
    assert_eq!(err.code(), Code::TooLarge);

    // Uncompressed body over 4 MiB also rejected with TooLarge.
    let huge_plain = vec![b'x'; MAX_EXPANDED_BYTES + 1];
    assert_eq!(
        decode_body(&huge_plain, None).unwrap_err().code(),
        Code::TooLarge
    );

    // Reader variant enforces compressed cap before decoding.
    let err = decompress_gzip_reader(&oversized[..], MAX_COMPRESSED_BYTES, MAX_EXPANDED_BYTES)
        .unwrap_err();
    assert_eq!(err.code(), Code::TooLarge);
}

// obligation: P-ingest-6
#[test]
fn malformed_truncated_and_trailing_garbage_gzip_rejected() {
    // Empty input
    assert_eq!(decompress_gzip(&[]).unwrap_err().code(), Code::Invalid);

    // Random non-gzip bytes
    assert_eq!(
        decompress_gzip(b"not a gzip stream").unwrap_err().code(),
        Code::Invalid
    );

    // Truncated valid gzip stream
    let valid = gzip_bytes(b"hello soundpost ingestion");
    let truncated = &valid[..valid.len() - 4];
    assert_eq!(
        decompress_gzip(truncated).unwrap_err().code(),
        Code::Invalid
    );

    // Corrupted CRC byte
    let mut bad_crc = valid.clone();
    let idx = bad_crc.len() - 6;
    bad_crc[idx] ^= 0xff;
    assert_eq!(decompress_gzip(&bad_crc).unwrap_err().code(), Code::Invalid);

    // Trailing garbage after a complete valid gzip member MUST be rejected!
    let mut trailing = valid.clone();
    trailing.extend_from_slice(b"trailing-garbage");
    assert_eq!(
        decompress_gzip(&trailing).unwrap_err().code(),
        Code::Invalid
    );

    // Concatenated second gzip member MUST also be rejected!
    let mut concat = valid.clone();
    concat.extend_from_slice(&valid);
    assert_eq!(decompress_gzip(&concat).unwrap_err().code(), Code::Invalid);

    // Bounded helper respects small custom limits.
    let small_gz = gzip_bytes(b"0123456789");
    assert_eq!(
        decompress_gzip_bounded(&small_gz, 1024, 9)
            .unwrap_err()
            .code(),
        Code::TooLarge
    );
    assert_eq!(
        decompress_gzip_bounded(&small_gz, 1024, 10).unwrap(),
        b"0123456789"
    );
}
