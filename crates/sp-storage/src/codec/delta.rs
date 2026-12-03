//! Overflow-safe varint, zigzag, delta/delta-of-delta, block bit-packing, and bit-exact float
//! codecs (design §7.3; Task 2.20; obligation `D7.3-2`).
//!
//! All signed `i64` delta and delta-of-delta transforms operate in `Z / 2^64 Z` via
//! `wrapping_sub` / `wrapping_add`, making them exact bijections for every possible input sequence
//! including out-of-order negative deltas and `i64::MIN` / `i64::MAX` jumps with zero overflow.
//! Float columns operate strictly on `u64` IEEE-754 bit patterns (never `f64` arithmetic),
//! preserving every NaN payload, `-0.0` vs `+0.0`, and `STALE_NAN_BITS`.

use sp_model::{Cause, Fault};

use crate::entry::{Reader, Writer};

/// Number of values per bit-packed block: bounds the bit-width blast radius of a single outlier
/// (e.g. an out-of-order timestamp jump or counter reset) to 64 values.
pub const BITPACK_BLOCK: usize = 64;

/// Maximum elements accepted in any single decoded column (matches page row / bucket ceilings).
pub const MAX_COLUMN_LEN: usize = 1 << 20;

const MODE_RAW: u8 = 0;
const MODE_DELTA_BITPACK: u8 = 1;
const MODE_DOD_BITPACK: u8 = 2;

const FLOAT_MODE_RAW: u8 = 0;
const FLOAT_MODE_XOR_BITPACK: u8 = 1;

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

/// ZigZag encodes a signed `i64` into an unsigned `u64`: `0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, ...`.
#[inline]
pub const fn zigzag_encode_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

/// Inverse of [`zigzag_encode_i64`].
#[inline]
pub const fn zigzag_decode_i64(u: u64) -> i64 {
    ((u >> 1) as i64) ^ (-((u & 1) as i64))
}

/// Writes an unsigned LEB128 varint (1 to 10 bytes).
pub(crate) fn write_uvarint(w: &mut Writer, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            w.u8(byte);
            break;
        }
        w.u8(byte | 0x80);
    }
}

/// Reads a canonical unsigned LEB128 varint; rejects truncated, overflowing (> 64 bits), and
/// non-canonical (overlong zero-extended) encodings as `corrupt`.
pub(crate) fn read_uvarint(r: &mut Reader<'_>) -> Result<u64, Fault> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for i in 0..10u32 {
        let byte = r.u8()?;
        if i == 9 && byte > 1 {
            return Err(corrupt());
        }
        let low = u64::from(byte & 0x7f);
        // Reject non-canonical overlong encodings (trailing zero continuation byte).
        if i > 0 && byte == 0 {
            return Err(corrupt());
        }
        out |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
    }
    Err(corrupt())
}

/// Encodes `values` into `w` using 64-value bit-packed blocks: each block stores its minimal
/// bit-width `bits: u8` (`0..=64`) followed by tightly packed little-endian bit words (with zero
/// padding in unused high bits of the final byte).
pub(crate) fn write_bitpacked_u64s(w: &mut Writer, values: &[u64]) {
    for chunk in values.chunks(BITPACK_BLOCK) {
        let max_val = chunk.iter().copied().max().unwrap_or(0);
        let bits = if max_val == 0 {
            0u8
        } else {
            (64 - max_val.leading_zeros()) as u8
        };
        w.u8(bits);
        if bits == 0 {
            continue;
        }
        if bits == 64 {
            for &v in chunk {
                w.u64(v);
            }
            continue;
        }
        let mut acc = 0u128;
        let mut acc_bits = 0u32;
        let width = u32::from(bits);
        for &v in chunk {
            acc |= u128::from(v) << acc_bits;
            acc_bits += width;
            while acc_bits >= 8 {
                w.u8((acc & 0xff) as u8);
                acc >>= 8;
                acc_bits -= 8;
            }
        }
        if acc_bits > 0 {
            w.u8((acc & 0xff) as u8);
        }
    }
}

/// Decodes exactly `count` bit-packed `u64` values written by [`write_bitpacked_u64s`], checking
/// that `bits <= 64`, input length suffices before allocation, and trailing pad bits are zero.
pub(crate) fn read_bitpacked_u64s(r: &mut Reader<'_>, count: usize) -> Result<Vec<u64>, Fault> {
    if count > MAX_COLUMN_LEN {
        return Err(corrupt());
    }
    // Every block of up to 64 values takes at least 1 byte (the width byte).
    let min_blocks = count.div_ceil(BITPACK_BLOCK);
    if min_blocks > r.left() {
        return Err(corrupt());
    }
    let mut out = Vec::with_capacity(count);
    let mut remaining = count;
    while remaining > 0 {
        let chunk_len = remaining.min(BITPACK_BLOCK);
        let bits = r.u8()?;
        if bits > 64 {
            return Err(corrupt());
        }
        if bits == 0 {
            out.resize(out.len() + chunk_len, 0);
            remaining -= chunk_len;
            continue;
        }
        if bits == 64 {
            let need = chunk_len.checked_mul(8).ok_or_else(corrupt)?;
            if need > r.left() {
                return Err(corrupt());
            }
            for _ in 0..chunk_len {
                out.push(r.u64()?);
            }
            remaining -= chunk_len;
            continue;
        }
        let width = usize::from(bits);
        let total_bits = chunk_len.checked_mul(width).ok_or_else(corrupt)?;
        let byte_len = total_bits.div_ceil(8);
        let raw = r.raw(byte_len)?;
        let mask = (1u128 << width) - 1;
        let mut acc = 0u128;
        let mut acc_bits = 0usize;
        let mut byte_idx = 0usize;
        for _ in 0..chunk_len {
            while acc_bits < width {
                acc |= u128::from(raw[byte_idx]) << acc_bits;
                byte_idx += 1;
                acc_bits += 8;
            }
            out.push((acc & mask) as u64);
            acc >>= width;
            acc_bits -= width;
        }
        // Any remaining unused padding bits in the final byte must be zero.
        if acc != 0 || byte_idx != byte_len {
            return Err(corrupt());
        }
        remaining -= chunk_len;
    }
    Ok(out)
}

/// Encodes a signed `i64` column (such as timestamps with out-of-order negative deltas or extreme
/// values), deterministically choosing the smallest representation among raw, zigzag-delta
/// bit-packed, and zigzag-delta-of-delta bit-packed.
pub fn encode_i64_column(values: &[i64]) -> Vec<u8> {
    let mut out = Writer::default();
    write_i64_column(&mut out, values);
    out.0
}

/// Decodes a signed `i64` column of exact length `count` encoded by [`encode_i64_column`].
pub fn decode_i64_column(bytes: &[u8], count: usize) -> Result<Vec<i64>, Fault> {
    let mut r = Reader::new(bytes);
    let out = read_i64_column(&mut r, count)?;
    if r.left() != 0 {
        return Err(corrupt());
    }
    Ok(out)
}

pub(crate) fn write_i64_column(w: &mut Writer, values: &[i64]) {
    if values.is_empty() {
        w.u8(MODE_RAW);
        return;
    }
    if values.len() == 1 {
        w.u8(MODE_RAW);
        w.i64(values[0]);
        return;
    }

    // Candidate 1: delta + zigzag + block bit-pack.
    let mut delta_buf = Writer::default();
    delta_buf.i64(values[0]);
    let mut deltas = Vec::with_capacity(values.len() - 1);
    for pair in values.windows(2) {
        deltas.push(zigzag_encode_i64(pair[1].wrapping_sub(pair[0])));
    }
    write_bitpacked_u64s(&mut delta_buf, &deltas);

    // Candidate 2: delta-of-delta + zigzag + block bit-pack (if len >= 3).
    let mut best_mode = MODE_DELTA_BITPACK;
    let mut best_payload = delta_buf.0;

    if values.len() >= 3 {
        let mut dod_buf = Writer::default();
        let d1 = values[1].wrapping_sub(values[0]);
        dod_buf.i64(values[0]);
        dod_buf.i64(d1);
        let mut dods = Vec::with_capacity(values.len() - 2);
        let mut prev_d = d1;
        for i in 2..values.len() {
            let d = values[i].wrapping_sub(values[i - 1]);
            dods.push(zigzag_encode_i64(d.wrapping_sub(prev_d)));
            prev_d = d;
        }
        write_bitpacked_u64s(&mut dod_buf, &dods);
        if dod_buf.0.len() < best_payload.len() {
            best_mode = MODE_DOD_BITPACK;
            best_payload = dod_buf.0;
        }
    }

    // Candidate 0: raw LE i64s (only if strictly smaller than both compressed forms).
    let raw_len = values.len().saturating_mul(8);
    if raw_len < best_payload.len() {
        w.u8(MODE_RAW);
        for &v in values {
            w.i64(v);
        }
    } else {
        w.u8(best_mode);
        w.raw(&best_payload);
    }
}

pub(crate) fn read_i64_column(r: &mut Reader<'_>, count: usize) -> Result<Vec<i64>, Fault> {
    if count > MAX_COLUMN_LEN {
        return Err(corrupt());
    }
    let mode = r.u8()?;
    if count == 0 {
        return if mode == MODE_RAW {
            Ok(Vec::new())
        } else {
            Err(corrupt())
        };
    }
    match mode {
        MODE_RAW => {
            let need = count.checked_mul(8).ok_or_else(corrupt)?;
            if need > r.left() {
                return Err(corrupt());
            }
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(r.i64()?);
            }
            Ok(out)
        }
        MODE_DELTA_BITPACK => {
            if count < 2 {
                return Err(corrupt());
            }
            let first = r.i64()?;
            let deltas = read_bitpacked_u64s(r, count - 1)?;
            let mut out = Vec::with_capacity(count);
            out.push(first);
            let mut cur = first;
            for zz in deltas {
                cur = cur.wrapping_add(zigzag_decode_i64(zz));
                out.push(cur);
            }
            Ok(out)
        }
        MODE_DOD_BITPACK => {
            if count < 3 {
                return Err(corrupt());
            }
            let first = r.i64()?;
            let d1 = r.i64()?;
            let dods = read_bitpacked_u64s(r, count - 2)?;
            let mut out = Vec::with_capacity(count);
            out.push(first);
            let mut cur = first.wrapping_add(d1);
            out.push(cur);
            let mut prev_d = d1;
            for zz in dods {
                let d = prev_d.wrapping_add(zigzag_decode_i64(zz));
                cur = cur.wrapping_add(d);
                out.push(cur);
                prev_d = d;
            }
            Ok(out)
        }
        _ => Err(corrupt()),
    }
}

/// Encodes an unsigned `u64` column (monotonic counters, counter resets, entry indexes,
/// admission/retention timestamps) losslessly without narrowing precision.
pub fn encode_u64_column(values: &[u64]) -> Vec<u8> {
    let mut out = Writer::default();
    write_u64_column(&mut out, values);
    out.0
}

/// Decodes an unsigned `u64` column of exact length `count` encoded by [`encode_u64_column`].
pub fn decode_u64_column(bytes: &[u8], count: usize) -> Result<Vec<u64>, Fault> {
    let mut r = Reader::new(bytes);
    let out = read_u64_column(&mut r, count)?;
    if r.left() != 0 {
        return Err(corrupt());
    }
    Ok(out)
}

pub(crate) fn write_u64_column(w: &mut Writer, values: &[u64]) {
    // Reinterpret `u64` in `Z / 2^64 Z` as `i64` for identical overflow-free delta / delta-of-delta
    // wrapping arithmetic; full 64-bit precision is preserved verbatim.
    let signed: Vec<i64> = values.iter().map(|&v| v as i64).collect();
    write_i64_column(w, &signed);
}

pub(crate) fn read_u64_column(r: &mut Reader<'_>, count: usize) -> Result<Vec<u64>, Fault> {
    let signed = read_i64_column(r, count)?;
    Ok(signed.into_iter().map(|v| v as u64).collect())
}

/// Encodes exact IEEE-754 `u64` float bit patterns (preserving every NaN payload, `-0.0` vs
/// `+0.0`, subnormals, infinities, and `STALE_NAN_BITS`) via bit-exact XOR block bit-packing or
/// raw 64-bit words, whichever is smaller.
pub fn encode_float_bits_column(bits: &[u64]) -> Vec<u8> {
    let mut out = Writer::default();
    write_float_bits_column(&mut out, bits);
    out.0
}

/// Decodes exact IEEE-754 `u64` float bit patterns encoded by [`encode_float_bits_column`].
pub fn decode_float_bits_column(bytes: &[u8], count: usize) -> Result<Vec<u64>, Fault> {
    let mut r = Reader::new(bytes);
    let out = read_float_bits_column(&mut r, count)?;
    if r.left() != 0 {
        return Err(corrupt());
    }
    Ok(out)
}

pub(crate) fn write_float_bits_column(w: &mut Writer, bits: &[u64]) {
    if bits.is_empty() {
        w.u8(FLOAT_MODE_RAW);
        return;
    }
    if bits.len() == 1 {
        w.u8(FLOAT_MODE_RAW);
        w.u64(bits[0]);
        return;
    }
    let mut xor_buf = Writer::default();
    xor_buf.u64(bits[0]);
    // Bit-reverse XORs so trailing zeros of similar IEEE-754 mantissas become leading zeros,
    // shrinking the minimal bit-width of each 64-value block while remaining a 100% lossless
    // involution across all 2^64 bit patterns.
    let mut xors = Vec::with_capacity(bits.len() - 1);
    for pair in bits.windows(2) {
        xors.push((pair[1] ^ pair[0]).reverse_bits());
    }
    write_bitpacked_u64s(&mut xor_buf, &xors);

    let raw_len = bits.len().saturating_mul(8);
    if raw_len < xor_buf.0.len() {
        w.u8(FLOAT_MODE_RAW);
        for &b in bits {
            w.u64(b);
        }
    } else {
        w.u8(FLOAT_MODE_XOR_BITPACK);
        w.raw(&xor_buf.0);
    }
}

pub(crate) fn read_float_bits_column(r: &mut Reader<'_>, count: usize) -> Result<Vec<u64>, Fault> {
    if count > MAX_COLUMN_LEN {
        return Err(corrupt());
    }
    let mode = r.u8()?;
    if count == 0 {
        return if mode == FLOAT_MODE_RAW {
            Ok(Vec::new())
        } else {
            Err(corrupt())
        };
    }
    match mode {
        FLOAT_MODE_RAW => {
            let need = count.checked_mul(8).ok_or_else(corrupt)?;
            if need > r.left() {
                return Err(corrupt());
            }
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(r.u64()?);
            }
            Ok(out)
        }
        FLOAT_MODE_XOR_BITPACK => {
            if count < 2 {
                return Err(corrupt());
            }
            let first = r.u64()?;
            let xors = read_bitpacked_u64s(r, count - 1)?;
            let mut out = Vec::with_capacity(count);
            out.push(first);
            let mut cur = first;
            for rev in xors {
                cur ^= rev.reverse_bits();
                out.push(cur);
            }
            Ok(out)
        }
        _ => Err(corrupt()),
    }
}
