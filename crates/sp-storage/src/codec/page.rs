//! Typed sealed page encoder and decoder (`SPPG`, format version 1; design §7.3; Task 2.20;
//! obligation `D7.3-2`).
//!
//! # On-disk page envelope (28 bytes + payload)
//!
//! ```text
//!   0  4  magic "SPPG"
//!   4  1  version (1)
//!   5  1  flags: bit 0 = zstd compressed (0 = raw typed payload, 1 = zstd frame); bits 1..7 = 0
//!   6  1  signal kind code (0..10)
//!   7  1  reserved (0)
//!   8  4  row_count (u32, <= MAX_PAGE_ROWS)
//!  12  4  uncompressed_len (u32, <= MAX_DECODED_PAGE_BYTES)
//!  16  4  payload_len (u32, exact byte length of payload following this 28-byte header)
//!  20  4  uncompressed_crc32c (CRC-32C of the uncompressed typed payload)
//!  24  4  wire_crc32c (CRC-32C of header bytes 0..24 concatenated with on-wire payload)
//!  28 ..  payload (payload_len bytes)
//! ```
//!
//! Inside the uncompressed typed payload:
//! * `entry_indexes`: `u64` delta/delta-of-delta bit-packed;
//! * `record_nos`: `u16` delta/delta-of-delta bit-packed;
//! * `batches`, `sources`, `owner_keys`: deterministic lexicographic dictionaries + bit-packed IDs;
//! * `time_ns`: overflow-safe signed `i64` delta/delta-of-delta bit-packed;
//! * `admitted_ns`, `retain_until_ns`: `u64` delta/delta-of-delta bit-packed;
//! * values:
//!   * for `Signal::Metric`: 2-bit packed tags (`0 = Float`, `1 = Count`, `2 = NativeHistogram`),
//!     bit-exact IEEE-754 float bits column, 64-bit unsigned counter column, and typed
//!     [`NativeHistogram`] column preserving integer/float flavor, schema, zero threshold, exact
//!     sum bits, counter reset hint, spans, custom bounds, bucket counts, and stale distinctions;
//!   * for every other signal: deterministically chosen raw length-prefixed or dictionary-coded
//!     byte bodies (bit-for-bit exact).

use sp_model::{
    Cause, CounterResetHint, Fault, HistogramFlavor, HistogramSpan, Id, IntegerBuckets, MAX_BODY,
    MAX_OWNER_KEY, NativeHistogram, Payload, Record, Signal, Value,
};

use crate::codec::delta::{
    read_bitpacked_u64s, read_float_bits_column, read_i64_column, read_u64_column, read_uvarint,
    write_bitpacked_u64s, write_float_bits_column, write_i64_column, write_u64_column,
    write_uvarint,
};
use crate::codec::dict::{MAX_DICT_OUTPUT_BYTES, read_dict, write_dict};
use crate::codec::zstd::{self, MAX_DECODED_PAGE_BYTES};
use crate::entry::{Reader, Writer};
use crate::segment::SegRow;
use crate::wal::frame::crc32c;

/// Page magic bytes.
pub const PAGE_MAGIC: [u8; 4] = *b"SPPG";

/// Page format version 1.
pub const PAGE_VERSION: u8 = 1;

/// Fixed page envelope header size in bytes.
pub const PAGE_HEADER_LEN: usize = 28;

/// Default number of rows packed into one sealed page.
pub const DEFAULT_PAGE_ROWS: usize = 1024;

/// Maximum rows allowed in a single sealed page.
pub const MAX_PAGE_ROWS: usize = 65_536;

const FLAG_ZSTD: u8 = 0x01;

const VALUE_TAG_FLOAT: u64 = 0;
const VALUE_TAG_COUNT: u64 = 1;
const VALUE_TAG_HISTOGRAM: u64 = 2;

const BODY_MODE_RAW: u8 = 0;
const BODY_MODE_DICT: u8 = 1;

/// Optional page compression mode applied after typed column encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageCompression {
    /// Typed column encoding only (no zstd).
    None,
    /// Apply RFC 8878 zstd after typed encoding when it strictly reduces payload size.
    ZstdIfSmaller,
    /// Always wrap the typed payload in an RFC 8878 zstd frame (useful for codec testing).
    ZstdAlways,
}

/// Parsed 28-byte sealed page header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageHeader {
    pub version: u8,
    pub compressed: bool,
    pub kind: Signal,
    pub row_count: u32,
    pub uncompressed_len: u32,
    pub payload_len: u32,
    pub uncompressed_crc32c: u32,
    pub wire_crc32c: u32,
}

impl PageHeader {
    /// Total byte length of this page on disk (`PAGE_HEADER_LEN + payload_len`).
    pub fn total_len(&self) -> Option<usize> {
        PAGE_HEADER_LEN.checked_add(self.payload_len as usize)
    }
}

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

fn compute_wire_crc(header_prefix: &[u8], payload: &[u8]) -> u32 {
    let mut buf = Vec::with_capacity(header_prefix.len() + payload.len());
    buf.extend_from_slice(header_prefix);
    buf.extend_from_slice(payload);
    crc32c(&buf)
}

/// Parses and validates a 28-byte `SPPG` v1 page header without reading the payload.
pub fn decode_page_header(bytes: &[u8]) -> Result<PageHeader, Fault> {
    if bytes.len() < PAGE_HEADER_LEN {
        return Err(corrupt());
    }
    let mut r = Reader::new(&bytes[..PAGE_HEADER_LEN]);
    if r.array::<4>()? != PAGE_MAGIC || r.u8()? != PAGE_VERSION {
        return Err(corrupt());
    }
    let flags = r.u8()?;
    if flags & !FLAG_ZSTD != 0 {
        return Err(corrupt());
    }
    let compressed = (flags & FLAG_ZSTD) != 0;
    let kind = Signal::from_code(r.u8()?).ok_or_else(corrupt)?;
    if r.u8()? != 0 {
        return Err(corrupt());
    }
    let row_count = r.u32()?;
    let uncompressed_len = r.u32()?;
    let payload_len = r.u32()?;
    let uncompressed_crc32c = r.u32()?;
    let wire_crc32c = r.u32()?;
    if row_count as usize > MAX_PAGE_ROWS || uncompressed_len as usize > MAX_DECODED_PAGE_BYTES {
        return Err(corrupt());
    }
    if !compressed && payload_len != uncompressed_len {
        return Err(corrupt());
    }
    if compressed && payload_len == 0 {
        return Err(corrupt());
    }
    Ok(PageHeader {
        version: PAGE_VERSION,
        compressed,
        kind,
        row_count,
        uncompressed_len,
        payload_len,
        uncompressed_crc32c,
        wire_crc32c,
    })
}

/// Encodes `rows` (all of signal `kind`, at most [`MAX_PAGE_ROWS`]) into a self-contained `SPPG`
/// v1 sealed page with typed columns and optional zstd compression.
pub fn encode_page(
    kind: Signal,
    rows: &[SegRow],
    compression: PageCompression,
) -> Result<Vec<u8>, Fault> {
    if rows.len() > MAX_PAGE_ROWS {
        return Err(Fault::from(Cause::TooLarge));
    }
    let mut owner_key_bytes = 0usize;
    let mut payload_bytes = 0usize;
    for row in rows {
        if row.record.kind != kind || row.record.owner_key.len() > MAX_OWNER_KEY {
            return Err(corrupt());
        }
        owner_key_bytes = owner_key_bytes.saturating_add(row.record.owner_key.len());
        match (kind, &row.record.payload) {
            (Signal::Metric, Payload::Sample(Value::Float { .. } | Value::Count(_))) => {}
            (Signal::Metric, Payload::Sample(Value::Histogram(h))) => {
                let hlen = h.encoded_len();
                if hlen > MAX_BODY {
                    return Err(Fault::from(Cause::TooLarge));
                }
                payload_bytes = payload_bytes.saturating_add(hlen);
            }
            (Signal::Metric, Payload::Body(_)) => return Err(corrupt()),
            (_, Payload::Body(body)) => {
                if body.len() > MAX_BODY {
                    return Err(Fault::from(Cause::TooLarge));
                }
                payload_bytes = payload_bytes.saturating_add(body.len());
            }
            (_, Payload::Sample(_)) => return Err(corrupt()),
        }
    }
    if owner_key_bytes > MAX_DICT_OUTPUT_BYTES || payload_bytes > MAX_DECODED_PAGE_BYTES {
        return Err(Fault::from(Cause::TooLarge));
    }

    let typed = encode_typed_payload(kind, rows);
    if typed.len() > MAX_DECODED_PAGE_BYTES {
        return Err(Fault::from(Cause::TooLarge));
    }
    let crc = crc32c(&typed);
    let uncompressed_len = u32::try_from(typed.len()).map_err(|_| Fault::from(Cause::TooLarge))?;
    let (is_zstd, payload) = match compression {
        PageCompression::None => (false, typed),
        PageCompression::ZstdIfSmaller => zstd::compress_if_smaller(&typed),
        PageCompression::ZstdAlways => (true, zstd::compress(&typed)),
    };
    let payload_len = u32::try_from(payload.len()).map_err(|_| Fault::from(Cause::TooLarge))?;

    let mut out = Writer(Vec::with_capacity(PAGE_HEADER_LEN + payload.len()));
    out.raw(&PAGE_MAGIC);
    out.u8(PAGE_VERSION);
    out.u8(if is_zstd { FLAG_ZSTD } else { 0 });
    out.u8(kind.code());
    out.u8(0);
    out.u32(rows.len() as u32);
    out.u32(uncompressed_len);
    out.u32(payload_len);
    out.u32(crc);
    let wire_crc = compute_wire_crc(&out.0, &payload);
    out.u32(wire_crc);
    debug_assert_eq!(out.0.len(), PAGE_HEADER_LEN);
    out.raw(&payload);
    Ok(out.0)
}

/// Decodes one complete `SPPG` v1 page (verifying magic, version, flags, exact length, on-wire
/// header+payload CRC-32C before decompression, zstd bounds, uncompressed length, uncompressed
/// CRC-32C, and every typed column).
pub fn decode_page(bytes: &[u8]) -> Result<(PageHeader, Vec<SegRow>), Fault> {
    let header = decode_page_header(bytes)?;
    let total = header.total_len().ok_or_else(corrupt)?;
    if bytes.len() != total {
        return Err(corrupt());
    }
    let payload = &bytes[PAGE_HEADER_LEN..];
    if compute_wire_crc(&bytes[..24], payload) != header.wire_crc32c {
        return Err(corrupt());
    }
    let typed_owned;
    let typed: &[u8] = if header.compressed {
        typed_owned = zstd::decompress(payload, header.uncompressed_len as usize)?;
        if typed_owned.len() != header.uncompressed_len as usize {
            return Err(corrupt());
        }
        &typed_owned
    } else {
        payload
    };
    if crc32c(typed) != header.uncompressed_crc32c {
        return Err(corrupt());
    }
    let rows = decode_typed_payload(header.kind, header.row_count as usize, typed)?;
    Ok((header, rows))
}

fn encode_typed_payload(kind: Signal, rows: &[SegRow]) -> Vec<u8> {
    let mut w = Writer::default();
    if rows.is_empty() {
        return w.0;
    }

    // 1. Metadata columns (delta/bit-packed + dictionary-coded IDs & safe strings).
    let indexes: Vec<u64> = rows.iter().map(|r| r.index).collect();
    let record_nos: Vec<u64> = rows.iter().map(|r| u64::from(r.record_no)).collect();
    let batches: Vec<&[u8]> = rows.iter().map(|r| r.batch.as_bytes().as_slice()).collect();
    let sources: Vec<&[u8]> = rows
        .iter()
        .map(|r| r.source.as_bytes().as_slice())
        .collect();
    let owner_keys: Vec<&[u8]> = rows.iter().map(|r| r.record.owner_key.as_slice()).collect();
    let times: Vec<i64> = rows.iter().map(|r| r.record.time_ns).collect();
    let admitted: Vec<u64> = rows.iter().map(|r| r.record.admitted_ns).collect();
    let retain: Vec<u64> = rows.iter().map(|r| r.record.retain_until_ns).collect();

    write_u64_column(&mut w, &indexes);
    write_u64_column(&mut w, &record_nos);
    write_dict(&mut w, &batches);
    write_dict(&mut w, &sources);
    write_dict(&mut w, &owner_keys);
    write_i64_column(&mut w, &times);
    write_u64_column(&mut w, &admitted);
    write_u64_column(&mut w, &retain);

    // 2. Typed value / body columns.
    if kind == Signal::Metric {
        let mut tags = Vec::with_capacity(rows.len());
        let mut float_bits = Vec::new();
        let mut counts = Vec::new();
        let mut histograms: Vec<&NativeHistogram> = Vec::new();

        for row in rows {
            match &row.record.payload {
                Payload::Sample(Value::Float { bits }) => {
                    tags.push(VALUE_TAG_FLOAT);
                    float_bits.push(*bits);
                }
                Payload::Sample(Value::Count(n)) => {
                    tags.push(VALUE_TAG_COUNT);
                    counts.push(*n);
                }
                Payload::Sample(Value::Histogram(h)) => {
                    tags.push(VALUE_TAG_HISTOGRAM);
                    histograms.push(h);
                }
                Payload::Body(_) => unreachable!("validated before encode_typed_payload"),
            }
        }
        write_bitpacked_u64s(&mut w, &tags);
        write_float_bits_column(&mut w, &float_bits);
        write_u64_column(&mut w, &counts);
        write_histograms_column(&mut w, &histograms);
    } else {
        let bodies: Vec<&[u8]> = rows
            .iter()
            .map(|r| match &r.record.payload {
                Payload::Body(b) => b.as_slice(),
                Payload::Sample(_) => unreachable!("validated before encode_typed_payload"),
            })
            .collect();
        // Choose deterministically between dictionary-coded bodies and raw length-prefixed bodies.
        let mut raw_buf = Writer::default();
        for b in &bodies {
            write_uvarint(&mut raw_buf, b.len() as u64);
            raw_buf.raw(b);
        }
        let mut dict_buf = Writer::default();
        write_dict(&mut dict_buf, &bodies);
        if dict_buf.0.len() < raw_buf.0.len() {
            w.u8(BODY_MODE_DICT);
            w.raw(&dict_buf.0);
        } else {
            w.u8(BODY_MODE_RAW);
            w.raw(&raw_buf.0);
        }
    }

    w.0
}

fn decode_typed_payload(kind: Signal, count: usize, bytes: &[u8]) -> Result<Vec<SegRow>, Fault> {
    if count == 0 {
        return if bytes.is_empty() {
            Ok(Vec::new())
        } else {
            Err(corrupt())
        };
    }
    let mut r = Reader::new(bytes);

    let indexes = read_u64_column(&mut r, count)?;
    let record_nos_u64 = read_u64_column(&mut r, count)?;
    let batches_raw = read_dict(&mut r, count)?;
    let sources_raw = read_dict(&mut r, count)?;
    let owner_keys = read_dict(&mut r, count)?;
    let times = read_i64_column(&mut r, count)?;
    let admitted = read_u64_column(&mut r, count)?;
    let retain = read_u64_column(&mut r, count)?;

    let mut batches = Vec::with_capacity(count);
    for raw in batches_raw {
        let arr: [u8; 16] = raw.try_into().map_err(|_| corrupt())?;
        batches.push(Id::from_bytes(arr).map_err(|_| corrupt())?);
    }
    let mut sources = Vec::with_capacity(count);
    for raw in sources_raw {
        let arr: [u8; 16] = raw.try_into().map_err(|_| corrupt())?;
        sources.push(Id::from_bytes(arr).map_err(|_| corrupt())?);
    }
    for key in &owner_keys {
        if key.len() > MAX_OWNER_KEY {
            return Err(corrupt());
        }
    }
    let mut record_nos = Vec::with_capacity(count);
    for rn in record_nos_u64 {
        record_nos.push(u16::try_from(rn).map_err(|_| corrupt())?);
    }

    let payloads: Vec<Payload> = if kind == Signal::Metric {
        let tags = read_bitpacked_u64s(&mut r, count)?;
        let (mut n_float, mut n_count, mut n_hist) = (0usize, 0usize, 0usize);
        for &tag in &tags {
            match tag {
                VALUE_TAG_FLOAT => n_float += 1,
                VALUE_TAG_COUNT => n_count += 1,
                VALUE_TAG_HISTOGRAM => n_hist += 1,
                _ => return Err(corrupt()),
            }
        }
        let float_bits = read_float_bits_column(&mut r, n_float)?;
        let counts = read_u64_column(&mut r, n_count)?;
        let histograms = read_histograms_column(&mut r, n_hist)?;

        let (mut fi, mut ci, mut hi) = (0usize, 0usize, 0usize);
        let mut out = Vec::with_capacity(count);
        for tag in tags {
            match tag {
                VALUE_TAG_FLOAT => {
                    out.push(Payload::Sample(Value::Float {
                        bits: float_bits[fi],
                    }));
                    fi += 1;
                }
                VALUE_TAG_COUNT => {
                    out.push(Payload::Sample(Value::Count(counts[ci])));
                    ci += 1;
                }
                VALUE_TAG_HISTOGRAM => {
                    out.push(Payload::Sample(Value::Histogram(Box::new(
                        histograms[hi].clone(),
                    ))));
                    hi += 1;
                }
                _ => unreachable!("validated above"),
            }
        }
        out
    } else {
        match r.u8()? {
            BODY_MODE_RAW => {
                let mut out = Vec::with_capacity(count);
                for _ in 0..count {
                    let len = usize::try_from(read_uvarint(&mut r)?).map_err(|_| corrupt())?;
                    if len > MAX_BODY {
                        return Err(corrupt());
                    }
                    out.push(Payload::Body(r.raw(len)?.to_vec()));
                }
                out
            }
            BODY_MODE_DICT => {
                let bodies = read_dict(&mut r, count)?;
                let mut out = Vec::with_capacity(count);
                for b in bodies {
                    if b.len() > MAX_BODY {
                        return Err(corrupt());
                    }
                    out.push(Payload::Body(b));
                }
                out
            }
            _ => return Err(corrupt()),
        }
    };

    if r.left() != 0 {
        return Err(corrupt());
    }

    let mut rows = Vec::with_capacity(count);
    for (i, (owner_key, payload)) in owner_keys.into_iter().zip(payloads).enumerate() {
        rows.push(SegRow {
            index: indexes[i],
            batch: batches[i],
            source: sources[i],
            record_no: record_nos[i],
            record: Record {
                kind,
                owner_key,
                time_ns: times[i],
                admitted_ns: admitted[i],
                retain_until_ns: retain[i],
                payload,
            },
        });
    }
    Ok(rows)
}

fn write_histograms_column(w: &mut Writer, histograms: &[&NativeHistogram]) {
    if histograms.is_empty() {
        return;
    }
    // 1. Per-histogram header columns (bit-packed flags, delta schemas, exact float bits).
    let mut flags = Vec::with_capacity(histograms.len());
    let mut schemas = Vec::with_capacity(histograms.len());
    let mut zero_thresholds = Vec::with_capacity(histograms.len());
    let mut sums = Vec::with_capacity(histograms.len());
    let mut pos_span_counts = Vec::with_capacity(histograms.len());
    let mut neg_span_counts = Vec::with_capacity(histograms.len());
    let mut custom_bounds_counts = Vec::with_capacity(histograms.len());

    let mut all_pos_span_offsets = Vec::new();
    let mut all_pos_span_lengths = Vec::new();
    let mut all_neg_span_offsets = Vec::new();
    let mut all_neg_span_lengths = Vec::new();
    let mut all_custom_bounds = Vec::new();

    let mut int_counts = Vec::new();
    let mut int_zero_counts = Vec::new();
    let mut int_pos_lens = Vec::new();
    let mut int_neg_lens = Vec::new();
    let mut int_delta_buckets = Vec::new();
    let mut int_abs_buckets = Vec::new();

    let mut float_counts = Vec::new();
    let mut float_zero_counts = Vec::new();
    let mut float_pos_lens = Vec::new();
    let mut float_neg_lens = Vec::new();
    let mut float_buckets = Vec::new();

    for h in histograms {
        let is_float = u64::from(h.is_float());
        let stale = u64::from(h.stale) << 1;
        let reset = u64::from(h.reset_hint.code()) << 2;
        let (pos_abs, neg_abs) = match &h.flavor {
            HistogramFlavor::Integer {
                positive_buckets,
                negative_buckets,
                ..
            } => (
                u64::from(matches!(positive_buckets, IntegerBuckets::Absolute(_))) << 4,
                u64::from(matches!(negative_buckets, IntegerBuckets::Absolute(_))) << 5,
            ),
            HistogramFlavor::Float { .. } => (0, 0),
        };
        flags.push(is_float | stale | reset | pos_abs | neg_abs);
        schemas.push(i64::from(h.schema));
        zero_thresholds.push(h.zero_threshold_bits);
        sums.push(h.sum_bits);

        pos_span_counts.push(h.positive_spans.len() as u64);
        for s in &h.positive_spans {
            all_pos_span_offsets.push(i64::from(s.offset));
            all_pos_span_lengths.push(u64::from(s.length));
        }
        neg_span_counts.push(h.negative_spans.len() as u64);
        for s in &h.negative_spans {
            all_neg_span_offsets.push(i64::from(s.offset));
            all_neg_span_lengths.push(u64::from(s.length));
        }
        custom_bounds_counts.push(h.custom_bounds_bits.len() as u64);
        all_custom_bounds.extend_from_slice(&h.custom_bounds_bits);

        match &h.flavor {
            HistogramFlavor::Integer {
                count,
                zero_count,
                positive_buckets,
                negative_buckets,
            } => {
                int_counts.push(*count);
                int_zero_counts.push(*zero_count);
                int_pos_lens.push(positive_buckets.len() as u64);
                int_neg_lens.push(negative_buckets.len() as u64);
                match positive_buckets {
                    IntegerBuckets::Delta(v) => int_delta_buckets.extend_from_slice(v),
                    IntegerBuckets::Absolute(v) => int_abs_buckets.extend_from_slice(v),
                }
                match negative_buckets {
                    IntegerBuckets::Delta(v) => int_delta_buckets.extend_from_slice(v),
                    IntegerBuckets::Absolute(v) => int_abs_buckets.extend_from_slice(v),
                }
            }
            HistogramFlavor::Float {
                count_bits,
                zero_count_bits,
                positive_buckets,
                negative_buckets,
            } => {
                float_counts.push(*count_bits);
                float_zero_counts.push(*zero_count_bits);
                float_pos_lens.push(positive_buckets.len() as u64);
                float_neg_lens.push(negative_buckets.len() as u64);
                float_buckets.extend_from_slice(positive_buckets);
                float_buckets.extend_from_slice(negative_buckets);
            }
        }
    }

    write_bitpacked_u64s(w, &flags);
    write_i64_column(w, &schemas);
    write_float_bits_column(w, &zero_thresholds);
    write_float_bits_column(w, &sums);

    write_u64_column(w, &pos_span_counts);
    write_i64_column(w, &all_pos_span_offsets);
    write_u64_column(w, &all_pos_span_lengths);

    write_u64_column(w, &neg_span_counts);
    write_i64_column(w, &all_neg_span_offsets);
    write_u64_column(w, &all_neg_span_lengths);

    write_u64_column(w, &custom_bounds_counts);
    write_float_bits_column(w, &all_custom_bounds);

    write_u64_column(w, &int_counts);
    write_u64_column(w, &int_zero_counts);
    write_u64_column(w, &int_pos_lens);
    write_u64_column(w, &int_neg_lens);
    write_i64_column(w, &int_delta_buckets);
    write_u64_column(w, &int_abs_buckets);

    write_float_bits_column(w, &float_counts);
    write_float_bits_column(w, &float_zero_counts);
    write_u64_column(w, &float_pos_lens);
    write_u64_column(w, &float_neg_lens);
    write_float_bits_column(w, &float_buckets);
}

fn checked_sum_usize(counts: &[u64]) -> Result<usize, Fault> {
    let mut total = 0usize;
    for &c in counts {
        let c = usize::try_from(c).map_err(|_| corrupt())?;
        total = total.checked_add(c).ok_or_else(corrupt)?;
    }
    Ok(total)
}

fn read_histograms_column(r: &mut Reader<'_>, count: usize) -> Result<Vec<NativeHistogram>, Fault> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let flags = read_bitpacked_u64s(r, count)?;
    let mut n_int = 0usize;
    let mut n_float = 0usize;
    for &f in &flags {
        if f & !0x3f != 0 {
            return Err(corrupt());
        }
        let is_float = (f & 1) != 0;
        let pos_abs = (f & 0x10) != 0;
        let neg_abs = (f & 0x20) != 0;
        if is_float && (pos_abs || neg_abs) {
            return Err(corrupt());
        }
        if is_float {
            n_float += 1;
        } else {
            n_int += 1;
        }
    }

    let schemas_i64 = read_i64_column(r, count)?;
    let mut schemas = Vec::with_capacity(count);
    for s in schemas_i64 {
        schemas.push(i32::try_from(s).map_err(|_| corrupt())?);
    }
    let zero_thresholds = read_float_bits_column(r, count)?;
    let sums = read_float_bits_column(r, count)?;

    let pos_span_counts = read_u64_column(r, count)?;
    let total_pos_spans = checked_sum_usize(&pos_span_counts)?;
    let all_pos_offsets = read_i64_column(r, total_pos_spans)?;
    let all_pos_lengths = read_u64_column(r, total_pos_spans)?;

    let neg_span_counts = read_u64_column(r, count)?;
    let total_neg_spans = checked_sum_usize(&neg_span_counts)?;
    let all_neg_offsets = read_i64_column(r, total_neg_spans)?;
    let all_neg_lengths = read_u64_column(r, total_neg_spans)?;

    let custom_bounds_counts = read_u64_column(r, count)?;
    let total_custom_bounds = checked_sum_usize(&custom_bounds_counts)?;
    let all_custom_bounds = read_float_bits_column(r, total_custom_bounds)?;

    let int_counts = read_u64_column(r, n_int)?;
    let int_zero_counts = read_u64_column(r, n_int)?;
    let int_pos_lens = read_u64_column(r, n_int)?;
    let int_neg_lens = read_u64_column(r, n_int)?;
    let mut total_int_delta = 0usize;
    let mut total_int_abs = 0usize;
    let mut ii = 0usize;
    for &f in &flags {
        if (f & 1) == 0 {
            let pos_len = usize::try_from(int_pos_lens[ii]).map_err(|_| corrupt())?;
            let neg_len = usize::try_from(int_neg_lens[ii]).map_err(|_| corrupt())?;
            if (f & 0x10) != 0 {
                total_int_abs = total_int_abs.checked_add(pos_len).ok_or_else(corrupt)?;
            } else {
                total_int_delta = total_int_delta.checked_add(pos_len).ok_or_else(corrupt)?;
            }
            if (f & 0x20) != 0 {
                total_int_abs = total_int_abs.checked_add(neg_len).ok_or_else(corrupt)?;
            } else {
                total_int_delta = total_int_delta.checked_add(neg_len).ok_or_else(corrupt)?;
            }
            ii += 1;
        }
    }
    let int_delta_buckets = read_i64_column(r, total_int_delta)?;
    let int_abs_buckets = read_u64_column(r, total_int_abs)?;

    let float_counts = read_float_bits_column(r, n_float)?;
    let float_zero_counts = read_float_bits_column(r, n_float)?;
    let float_pos_lens = read_u64_column(r, n_float)?;
    let float_neg_lens = read_u64_column(r, n_float)?;
    let total_float_buckets = checked_sum_usize(&float_pos_lens)?
        .checked_add(checked_sum_usize(&float_neg_lens)?)
        .ok_or_else(corrupt)?;
    let float_buckets = read_float_bits_column(r, total_float_buckets)?;

    let mut out = Vec::with_capacity(count);
    let (mut ps_at, mut ns_at, mut cb_at) = (0usize, 0usize, 0usize);
    let (mut int_i, mut id_at, mut ia_at) = (0usize, 0usize, 0usize);
    let (mut flt_i, mut fb_at) = (0usize, 0usize);
    let mut total_hist_bytes = 0usize;

    for i in 0..count {
        let f = flags[i];
        let is_float = (f & 1) != 0;
        let stale = (f & 2) != 0;
        let reset_hint =
            CounterResetHint::from_code(((f >> 2) & 0x03) as u8).ok_or_else(corrupt)?;
        let pos_abs = (f & 0x10) != 0;
        let neg_abs = (f & 0x20) != 0;

        let ps_n = pos_span_counts[i] as usize;
        let ns_n = neg_span_counts[i] as usize;
        let cb_n = custom_bounds_counts[i] as usize;
        let (plen, nlen) = if is_float {
            (
                float_pos_lens[flt_i] as usize,
                float_neg_lens[flt_i] as usize,
            )
        } else {
            (int_pos_lens[int_i] as usize, int_neg_lens[int_i] as usize)
        };
        let hist_encoded_len = 57usize
            .checked_add(ps_n.checked_mul(8).ok_or_else(corrupt)?)
            .and_then(|v| v.checked_add(ns_n.checked_mul(8)?))
            .and_then(|v| v.checked_add(cb_n.checked_mul(8)?))
            .and_then(|v| v.checked_add(plen.checked_mul(8)?))
            .and_then(|v| v.checked_add(nlen.checked_mul(8)?))
            .ok_or_else(corrupt)?;
        if hist_encoded_len > MAX_BODY {
            return Err(corrupt());
        }
        total_hist_bytes = total_hist_bytes
            .checked_add(hist_encoded_len)
            .ok_or_else(corrupt)?;
        if total_hist_bytes > MAX_DECODED_PAGE_BYTES {
            return Err(corrupt());
        }

        let mut positive_spans = Vec::with_capacity(ps_n);
        for k in 0..ps_n {
            positive_spans.push(HistogramSpan {
                offset: i32::try_from(all_pos_offsets[ps_at + k]).map_err(|_| corrupt())?,
                length: u32::try_from(all_pos_lengths[ps_at + k]).map_err(|_| corrupt())?,
            });
        }
        ps_at += ps_n;

        let mut negative_spans = Vec::with_capacity(ns_n);
        for k in 0..ns_n {
            negative_spans.push(HistogramSpan {
                offset: i32::try_from(all_neg_offsets[ns_at + k]).map_err(|_| corrupt())?,
                length: u32::try_from(all_neg_lengths[ns_at + k]).map_err(|_| corrupt())?,
            });
        }
        ns_at += ns_n;

        let custom_bounds_bits = all_custom_bounds[cb_at..cb_at + cb_n].to_vec();
        cb_at += cb_n;

        let flavor = if is_float {
            let positive_buckets = float_buckets[fb_at..fb_at + plen].to_vec();
            fb_at += plen;
            let negative_buckets = float_buckets[fb_at..fb_at + nlen].to_vec();
            fb_at += nlen;
            let fl = HistogramFlavor::Float {
                count_bits: float_counts[flt_i],
                zero_count_bits: float_zero_counts[flt_i],
                positive_buckets,
                negative_buckets,
            };
            flt_i += 1;
            fl
        } else {
            let positive_buckets = if pos_abs {
                let v = int_abs_buckets[ia_at..ia_at + plen].to_vec();
                ia_at += plen;
                IntegerBuckets::Absolute(v)
            } else {
                let v = int_delta_buckets[id_at..id_at + plen].to_vec();
                id_at += plen;
                IntegerBuckets::Delta(v)
            };
            let negative_buckets = if neg_abs {
                let v = int_abs_buckets[ia_at..ia_at + nlen].to_vec();
                ia_at += nlen;
                IntegerBuckets::Absolute(v)
            } else {
                let v = int_delta_buckets[id_at..id_at + nlen].to_vec();
                id_at += nlen;
                IntegerBuckets::Delta(v)
            };
            let fl = HistogramFlavor::Integer {
                count: int_counts[int_i],
                zero_count: int_zero_counts[int_i],
                positive_buckets,
                negative_buckets,
            };
            int_i += 1;
            fl
        };

        out.push(NativeHistogram {
            schema: schemas[i],
            zero_threshold_bits: zero_thresholds[i],
            sum_bits: sums[i],
            reset_hint,
            positive_spans,
            negative_spans,
            custom_bounds_bits,
            stale,
            flavor,
        });
    }

    Ok(out)
}
