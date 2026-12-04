//! Optional RFC 8878 Zstandard compression/decompression for typed sealed pages
//! (design §7.3; Task 2.20; obligation `D7.3-2`; `docs/support/rust-dependencies.md`).
//!
//! Backed by `ruzstd` 0.9.1 (`default-features = false`, `features = ["std"]`): a single pure-Rust,
//! MIT-licensed crate with zero transitive dependencies, zero C compilation, and deterministic
//! reproducible static musl builds.
//!
//! Decompression enforces hard bounds **before** allocating any large buffer:
//! 1. The RFC 8878 frame header is parsed first; any window size above [`MAX_WINDOW_BYTES`] or
//!    declared frame content size above `max_decoded` is rejected immediately as `corrupt`.
//! 2. Streaming output is hard-capped at `max_decoded` bytes (`Read::take(max_decoded + 1)`),
//!    rejecting decompression bombs cleanly without unbounded memory growth.
//! 3. Incomplete frames and trailing garbage bytes after the zstd frame are rejected as `corrupt`.

use std::io::Read;

use ruzstd::decoding::{FrameDecoder, StreamingDecoder};
use ruzstd::encoding::{CompressionLevel, compress_to_vec};
use sp_model::{Cause, Fault};

/// Hard maximum decoded page payload size accepted by zstd decompression (16 MiB).
pub const MAX_DECODED_PAGE_BYTES: usize = 16 * 1024 * 1024;

/// Hard maximum RFC 8878 sliding-window size accepted in a compressed page frame header (16 MiB).
pub const MAX_WINDOW_BYTES: u64 = MAX_DECODED_PAGE_BYTES as u64;

/// Standard RFC 8878 Zstandard frame magic number (little-endian `0xFD2FB528`).
const ZSTD_MAGIC: [u8; 4] = 0xFD2F_B528u32.to_le_bytes();

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// Validates an RFC 8878 Zstandard frame header BEFORE initializing the decoder's ring buffer so
/// any crafted header declaring an oversized window, oversized frame content size, reserved bit,
/// or external dictionary is rejected with zero large allocation.
fn check_frame_header(compressed: &[u8], max_decoded: usize) -> Result<(), Fault> {
    if compressed.len() < 5 || compressed[..4] != ZSTD_MAGIC {
        return Err(corrupt());
    }
    let fhd = compressed[4];
    let fcs_flag = (fhd >> 6) & 0x03;
    let single_segment = (fhd & 0x20) != 0;
    let reserved = (fhd & 0x08) != 0;
    let dict_id_flag = fhd & 0x03;
    if reserved || dict_id_flag != 0 {
        return Err(corrupt());
    }
    let mut pos = 5usize;
    if !single_segment {
        let wd = *compressed.get(pos).ok_or_else(corrupt)?;
        pos += 1;
        let exponent = wd >> 3;
        let mantissa = wd & 0x07;
        let window_log = 10u32 + u32::from(exponent);
        if window_log >= 63 {
            return Err(corrupt());
        }
        let window_base = 1u64 << window_log;
        let window_add = (window_base >> 3).saturating_mul(u64::from(mantissa));
        let window_size = window_base.saturating_add(window_add);
        if window_size > MAX_WINDOW_BYTES {
            return Err(corrupt());
        }
    }
    let fcs_len = match (fcs_flag, single_segment) {
        (0, false) => 0usize,
        (0, true) => 1usize,
        (1, _) => 2usize,
        (2, _) => 4usize,
        (3, _) => 8usize,
        _ => return Err(corrupt()),
    };
    if fcs_len > 0 {
        let end = pos.checked_add(fcs_len).ok_or_else(corrupt)?;
        let fcs_bytes = compressed.get(pos..end).ok_or_else(corrupt)?;
        let content_size = match fcs_len {
            1 => u64::from(fcs_bytes[0]),
            2 => u64::from(u16::from_le_bytes([fcs_bytes[0], fcs_bytes[1]])) + 256,
            4 => u64::from(u32::from_le_bytes([
                fcs_bytes[0],
                fcs_bytes[1],
                fcs_bytes[2],
                fcs_bytes[3],
            ])),
            8 => u64::from_le_bytes([
                fcs_bytes[0],
                fcs_bytes[1],
                fcs_bytes[2],
                fcs_bytes[3],
                fcs_bytes[4],
                fcs_bytes[5],
                fcs_bytes[6],
                fcs_bytes[7],
            ]),
            _ => return Err(corrupt()),
        };
        if content_size > max_decoded as u64 {
            return Err(corrupt());
        }
    }
    Ok(())
}

/// Compresses `input` into a deterministic RFC 8878 Zstandard frame.
pub fn compress(input: &[u8]) -> Vec<u8> {
    compress_to_vec(input, CompressionLevel::Fastest)
}

/// Compresses `input` with zstd and returns `(true, compressed)` only if the compressed frame is
/// strictly smaller than `input`; otherwise returns `(false, input.to_vec())` so incompressible
/// pages never grow.
pub fn compress_if_smaller(input: &[u8]) -> (bool, Vec<u8>) {
    if input.is_empty() {
        return (false, Vec::new());
    }
    let compressed = compress(input);
    if compressed.len() < input.len() {
        (true, compressed)
    } else {
        (false, input.to_vec())
    }
}

/// Decompresses a single RFC 8878 Zstandard frame from `compressed`, refusing any frame whose
/// header window exceeds [`MAX_WINDOW_BYTES`], whose declared or actual decoded length exceeds
/// `max_decoded` (capped at [`MAX_DECODED_PAGE_BYTES`]), or that is truncated or has trailing bytes.
pub fn decompress(compressed: &[u8], max_decoded: usize) -> Result<Vec<u8>, Fault> {
    if compressed.is_empty() || max_decoded > MAX_DECODED_PAGE_BYTES {
        return Err(corrupt());
    }
    // 1. Inspect the RFC 8878 frame header BEFORE initializing the decoder's ring buffer so a
    //    crafted frame with a huge window descriptor or content size is refused with zero large
    //    allocation.
    check_frame_header(compressed, max_decoded)?;

    // 2. Stream-decode with a hard cap of `max_decoded + 1` bytes so a decompression bomb whose
    //    header omits or lies about frame content size cannot force unbounded allocation.
    let mut frame_decoder = FrameDecoder::new();
    frame_decoder.set_max_window_size(MAX_WINDOW_BYTES);
    let mut decoder =
        StreamingDecoder::new_with_decoder(compressed, frame_decoder).map_err(|_| corrupt())?;

    let initial_cap = compressed
        .len()
        .saturating_mul(2)
        .min(max_decoded)
        .min(64 * 1024);
    let mut out = Vec::with_capacity(initial_cap);
    let cap = (max_decoded as u64).saturating_add(1);
    let mut limited = (&mut decoder).take(cap);
    limited.read_to_end(&mut out).map_err(|_| corrupt())?;

    if out.len() > max_decoded {
        return Err(corrupt());
    }
    // 3. Require the zstd frame to be cleanly finished with zero trailing bytes.
    if !decoder.decoder.is_finished() || !decoder.into_inner().is_empty() {
        return Err(corrupt());
    }
    Ok(out)
}
