//! Helpers the fuzz targets share: byte-level edits driven by the fuzzer's own input.

use libfuzzer_sys::arbitrary::Unstructured;

/// Edits `bytes` the way a damaged or hand-made file differs from a valid one: up to four edits, each flipping a bit,
/// overwriting a byte, overwriting a little-endian word, truncating, or extending with zeros or with input bytes.
pub fn edit(bytes: &mut Vec<u8>, u: &mut Unstructured<'_>) {
    let edits = u.int_in_range(0..=4u8).unwrap_or(0);
    for _ in 0..edits {
        let kind = u.int_in_range(0..=5u8).unwrap_or(0);
        let at = if bytes.is_empty() {
            0
        } else {
            u.choose_index(bytes.len()).unwrap_or(0)
        };
        match kind {
            0 if !bytes.is_empty() => bytes[at] ^= 1 << u.int_in_range(0..=7u8).unwrap_or(0),
            1 if !bytes.is_empty() => bytes[at] = u.arbitrary().unwrap_or(0),
            2 if bytes.len() >= 8 => {
                let at = at.min(bytes.len() - 8);
                let word: u64 = u.arbitrary().unwrap_or(0);
                bytes[at..at + 8].copy_from_slice(&word.to_le_bytes());
            }
            3 => bytes.truncate(at),
            4 => {
                let more = u.int_in_range(1..=64usize).unwrap_or(1);
                bytes.resize(bytes.len() + more, 0);
            }
            5 => {
                let more = u.int_in_range(1..=64usize).unwrap_or(1);
                let extra = u.bytes(more).unwrap_or(&[]);
                bytes.extend_from_slice(extra);
            }
            _ => {}
        }
    }
}
