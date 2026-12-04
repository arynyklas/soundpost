// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Bounded gzip decompression for native ingestion and input adapters (`D6-9`, `P-ingest-6`).
//!
//! Strictly enforces the 1 MiB compressed wire cap BEFORE reading or decoding, caps expanded
//! output at 4 MiB via `.take(MAX_EXPANDED_BYTES + 1)` to stop gzip bombs, and rejects malformed
//! streams, truncated streams, and trailing garbage after the gzip member.

use std::io::Read;

use flate2::bufread::GzDecoder;
use sp_model::{Cause, Fault, InvalidReason};

/// Maximum compressed wire body size for `POST /ingest/v1/batches` (1 MiB, `P-ingest-6`).
pub const MAX_COMPRESSED_BYTES: usize = 1024 * 1024;

/// Maximum expanded body size for `POST /ingest/v1/batches` (4 MiB, `P-ingest-6`).
pub const MAX_EXPANDED_BYTES: usize = 4 * 1024 * 1024;

/// Decodes a native ingestion HTTP body according to its optional `Content-Encoding` header.
///
/// Accepts absent/empty/`"identity"` (bounded at [`MAX_EXPANDED_BYTES`]) and `"gzip"` (bounded at
/// [`MAX_COMPRESSED_BYTES`] compressed and [`MAX_EXPANDED_BYTES`] expanded). Any other encoding
/// returns `Fault` with `Code::Unsupported` (HTTP 415).
pub fn decode_body(raw: &[u8], content_encoding: Option<&str>) -> Result<Vec<u8>, Fault> {
    let enc = content_encoding.map(str::trim).unwrap_or("");
    if enc.is_empty() || enc.eq_ignore_ascii_case("identity") {
        if raw.len() > MAX_EXPANDED_BYTES {
            return Err(Fault::from(Cause::TooLarge));
        }
        Ok(raw.to_vec())
    } else if enc.eq_ignore_ascii_case("gzip") {
        decompress_gzip(raw)
    } else {
        Err(Fault::from(Cause::Unsupported))
    }
}

/// Decompresses a gzip wire payload under the native ingestion limits ([`MAX_COMPRESSED_BYTES`]
/// compressed, [`MAX_EXPANDED_BYTES`] expanded).
///
/// * Returns `Code::TooLarge` if `compressed.len() > MAX_COMPRESSED_BYTES` (checked BEFORE
///   decoding) or if expanded output exceeds `MAX_EXPANDED_BYTES`.
/// * Returns `Code::Invalid` on empty input, malformed gzip headers/data, CRC/length mismatch,
///   truncated streams, or any trailing bytes after the gzip member.
pub fn decompress_gzip(compressed: &[u8]) -> Result<Vec<u8>, Fault> {
    decompress_gzip_bounded(compressed, MAX_COMPRESSED_BYTES, MAX_EXPANDED_BYTES)
}

/// Decompresses a gzip byte slice with explicit caller-provided compressed and expanded bounds.
pub fn decompress_gzip_bounded(
    compressed: &[u8],
    max_compressed_bytes: usize,
    max_expanded_bytes: usize,
) -> Result<Vec<u8>, Fault> {
    if compressed.len() > max_compressed_bytes {
        return Err(Fault::from(Cause::TooLarge));
    }
    if compressed.is_empty() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let decoder = GzDecoder::new(compressed);
    let cap = max_expanded_bytes.saturating_add(1);
    let mut limited = decoder.take(cap as u64);
    let mut out = Vec::new();
    let read_res = limited.read_to_end(&mut out);

    // Check overflow BEFORE inspecting read errors or trailing bytes so a gzip bomb that fills
    // `max_expanded_bytes + 1` bytes always classifies cleanly as `Code::TooLarge`.
    if out.len() > max_expanded_bytes {
        return Err(Fault::from(Cause::TooLarge));
    }
    if read_res.is_err() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }

    // `flate2::bufread::GzDecoder<&[u8]>` consumes only the first gzip member without extra
    // read-ahead buffering, so any unconsumed bytes in the inner slice are trailing garbage or
    // an unexpected concatenated member.
    let inner = limited.into_inner();
    if inner.header().is_none() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let remaining = inner.into_inner();
    if !remaining.is_empty() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }

    Ok(out)
}

/// Reads at most `max_compressed_bytes` bytes from `reader`, returning `Code::TooLarge` if the
/// stream carries more, then decompresses with [`decompress_gzip_bounded`].
pub fn decompress_gzip_reader<R: Read>(
    reader: R,
    max_compressed_bytes: usize,
    max_expanded_bytes: usize,
) -> Result<Vec<u8>, Fault> {
    let mut compressed = Vec::new();
    let cap = max_compressed_bytes.saturating_add(1);
    reader
        .take(cap as u64)
        .read_to_end(&mut compressed)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    if compressed.len() > max_compressed_bytes {
        return Err(Fault::from(Cause::TooLarge));
    }
    decompress_gzip_bounded(&compressed, max_compressed_bytes, max_expanded_bytes)
}

/// Reads at most `max_bytes` bytes from `reader`, returning `Code::TooLarge` if the stream carries
/// more than `max_bytes` bytes.
pub fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, Fault> {
    let mut buf = Vec::new();
    let cap = max_bytes.saturating_add(1);
    reader
        .take(cap as u64)
        .read_to_end(&mut buf)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    if buf.len() > max_bytes {
        return Err(Fault::from(Cause::TooLarge));
    }
    Ok(buf)
}
