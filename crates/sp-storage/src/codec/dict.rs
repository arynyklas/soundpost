//! Deterministic dictionary coding for safe byte strings (design §7.3; Task 2.20; `D7.3-2`).
//!
//! Unique values in a column are sorted lexicographically so the dictionary and its assigned
//! integer IDs are a pure deterministic function of the logical values (independent of hash seeds
//! or insertion order). Decoding verifies strict lexicographic ordering, bounded dictionary entry
//! and byte limits before allocation, valid index bounds, and exact byte consumption.

use std::collections::BTreeMap;

use sp_model::{Cause, Fault};

use crate::codec::delta::{
    MAX_COLUMN_LEN, read_bitpacked_u64s, read_uvarint, write_bitpacked_u64s, write_uvarint,
};
use crate::entry::{Reader, Writer};

/// Maximum distinct entries in one page dictionary.
pub const MAX_DICT_ENTRIES: usize = 65_536;

/// Maximum aggregate raw bytes across all unique entries in one page dictionary (16 MiB).
pub const MAX_DICT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum aggregate materialized bytes across all decoded items of one dictionary column (16 MiB).
/// Bounds memory amplification when a single large dictionary entry is referenced many times.
pub const MAX_DICT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// Encodes a column of byte slices using a deterministically ordered dictionary plus bit-packed
/// dictionary indices.
pub fn encode_dict<S: AsRef<[u8]>>(items: &[S]) -> Vec<u8> {
    let mut w = Writer::default();
    write_dict(&mut w, items);
    w.0
}

/// Decodes a dictionary-coded column of exact length `count` encoded by [`encode_dict`].
pub fn decode_dict(bytes: &[u8], count: usize) -> Result<Vec<Vec<u8>>, Fault> {
    let mut r = Reader::new(bytes);
    let out = read_dict(&mut r, count)?;
    if r.left() != 0 {
        return Err(corrupt());
    }
    Ok(out)
}

pub(crate) fn write_dict<S: AsRef<[u8]>>(w: &mut Writer, items: &[S]) {
    if items.is_empty() {
        write_uvarint(w, 0);
        return;
    }
    // Collect unique byte strings in strictly ascending lexicographic order.
    let mut unique: BTreeMap<&[u8], u32> = BTreeMap::new();
    for item in items {
        unique.entry(item.as_ref()).or_insert(0);
    }
    let mut total_bytes: usize = 0;
    for (id, (bytes, slot)) in unique.iter_mut().enumerate() {
        *slot = u32::try_from(id).unwrap_or(u32::MAX);
        total_bytes = total_bytes.saturating_add(bytes.len());
    }
    write_uvarint(w, unique.len() as u64);
    write_uvarint(w, total_bytes as u64);
    for bytes in unique.keys() {
        write_uvarint(w, bytes.len() as u64);
        w.raw(bytes);
    }
    let indices: Vec<u64> = items
        .iter()
        .map(|item| u64::from(unique[item.as_ref()]))
        .collect();
    write_bitpacked_u64s(w, &indices);
}

pub(crate) fn read_dict(r: &mut Reader<'_>, count: usize) -> Result<Vec<Vec<u8>>, Fault> {
    read_dict_bounded(r, count, MAX_DICT_OUTPUT_BYTES)
}

pub(crate) fn read_dict_bounded(
    r: &mut Reader<'_>,
    count: usize,
    max_output_bytes: usize,
) -> Result<Vec<Vec<u8>>, Fault> {
    if count > MAX_COLUMN_LEN {
        return Err(corrupt());
    }
    let entry_count = usize::try_from(read_uvarint(r)?).map_err(|_| corrupt())?;
    if count == 0 {
        return if entry_count == 0 {
            Ok(Vec::new())
        } else {
            Err(corrupt())
        };
    }
    if entry_count == 0 || entry_count > MAX_DICT_ENTRIES || entry_count > count {
        return Err(corrupt());
    }
    let total_bytes = usize::try_from(read_uvarint(r)?).map_err(|_| corrupt())?;
    if total_bytes > MAX_DICT_BYTES || total_bytes > r.left() {
        return Err(corrupt());
    }
    // Each entry has at least a 1-byte length prefix.
    if entry_count > r.left() {
        return Err(corrupt());
    }
    let mut dict: Vec<&[u8]> = Vec::with_capacity(entry_count);
    let mut seen_bytes: usize = 0;
    for _ in 0..entry_count {
        let len = usize::try_from(read_uvarint(r)?).map_err(|_| corrupt())?;
        seen_bytes = seen_bytes.checked_add(len).ok_or_else(corrupt)?;
        if seen_bytes > total_bytes {
            return Err(corrupt());
        }
        let slice = r.raw(len)?;
        // Dictionary entries must be strictly ascending (deterministic canonical order, no duplicates).
        if let Some(prev) = dict.last()
            && *prev >= slice
        {
            return Err(corrupt());
        }
        dict.push(slice);
    }
    if seen_bytes != total_bytes {
        return Err(corrupt());
    }
    let indices = read_bitpacked_u64s(r, count)?;
    // Verify every index and total materialized byte volume BEFORE allocating any entry copies
    // so a small dictionary referenced `MAX_PAGE_ROWS` times cannot trigger an OOM bomb.
    let mut output_bytes = 0usize;
    for &idx in &indices {
        let idx = usize::try_from(idx).map_err(|_| corrupt())?;
        let entry = dict.get(idx).ok_or_else(corrupt)?;
        output_bytes = output_bytes.checked_add(entry.len()).ok_or_else(corrupt)?;
        if output_bytes > max_output_bytes {
            return Err(corrupt());
        }
    }
    let mut out = Vec::with_capacity(count);
    for idx in indices {
        out.push(dict[idx as usize].to_vec());
    }
    Ok(out)
}
