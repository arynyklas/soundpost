//! The normalized batch the storage seam appends and the receipt it answers with (contracts C03 and C01, ingestion
//! protocol v1: "Fixed routing and atomic apply" and "Receipts").
//!
//! A [`NormalizedBatch`] is what the ingest layer hands to the store after it normalized the received document: the
//! hash is the one of the **received** input (controller ruling R-12), the rest is the admission's own metadata
//! (policy epoch and hash, admission and retention times, the route slot and the durable quota-reservation consumption
//! fields). The store persists all of it with the batch as internal seam state; the public [`Receipt`] exposes none of
//! the internal fields.

use std::collections::BTreeSet;

use crate::cursor::Cursor;
use crate::fault::{Cause, Fault, InvalidReason};
use crate::id::Id;
use crate::json::BatchHash;
use crate::sha256::sha256;
use crate::signal::{SIGNALS, Signal};

/// The number of fixed route slots (contract C03: "64 fixed virtual slots").
pub const ROUTE_SLOTS: u16 = 64;

/// The longest batch: 512 records (design section 6).
pub const MAX_RECORDS: usize = 512;

/// The longest owner key of a record.
pub const MAX_OWNER_KEY: usize = 64 * 1024;

/// The longest body of a record: 256 KiB (design section 6).
pub const MAX_BODY: usize = 256 * 1024;

/// The largest aggregate payload of one normalized batch: 4 MiB (design section 6).
pub const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// The class of a source (design section 5): `structured` is the default, `restricted_raw` is a named source whose raw
/// logs and messages are read only by a scope that holds `telemetry.read`, `raw.read` and the reader grant of that source
/// (design section 4, controller ruling R-28). The batch and the segment header carry the class as a code, an internal
/// encoding: a code that is none of these (a test's, or a class a later phase adds) is an ordinary class that
/// needs `telemetry.read` only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceClass {
    Structured,
    RestrictedRaw,
}

impl SourceClass {
    /// The code of the class in a batch and a segment header.
    pub const fn code(self) -> u8 {
        match self {
            SourceClass::Structured => 1,
            SourceClass::RestrictedRaw => 3,
        }
    }

    /// The class a code stands for (`None`: a code of no class this build names).
    pub const fn from_code(code: u8) -> Option<SourceClass> {
        match code {
            1 => Some(SourceClass::Structured),
            3 => Some(SourceClass::RestrictedRaw),
            _ => None,
        }
    }
}

fn invalid(reason: InvalidReason) -> Fault {
    Fault::from(Cause::Invalid(reason))
}

/// One of the 64 fixed route slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteSlot(u16);

impl RouteSlot {
    /// The slot `slot`; anything but `0..64` is refused as `invalid`.
    pub fn new(slot: u16) -> Result<RouteSlot, Fault> {
        if slot < ROUTE_SLOTS {
            Ok(RouteSlot(slot))
        } else {
            Err(invalid(InvalidReason::Route))
        }
    }

    pub const fn get(self) -> u16 {
        self.0
    }

    /// The slot that owns a record: SHA-256 over four length-prefixed byte strings (the lower-case hex of the org, the
    /// lower-case hex of the project, the kind and the owner key, each prefixed with its length as a big-endian
    /// `u32`); the first eight bytes of the digest, big endian, modulo 64 (ingestion protocol, "Fixed routing and
    /// atomic apply").
    pub fn owner(org: &Id, project: &Id, kind: Signal, owner_key: &[u8]) -> RouteSlot {
        let org = org.to_string();
        let project = project.to_string();
        let parts: [&[u8]; 4] = [
            org.as_bytes(),
            project.as_bytes(),
            kind.as_str().as_bytes(),
            owner_key,
        ];
        let mut input = Vec::new();
        for part in parts {
            // An owner key is bounded by `MAX_OWNER_KEY` before it is routed; a longer one saturates and is refused.
            let len = u32::try_from(part.len()).unwrap_or(u32::MAX);
            input.extend_from_slice(&len.to_be_bytes());
            input.extend_from_slice(part);
        }
        let digest = sha256(&input);
        let mut word = [0u8; 8];
        word.copy_from_slice(&digest[..8]);
        // The remainder is below 64 by construction.
        RouteSlot((u64::from_be_bytes(word) % u64::from(ROUTE_SLOTS)) as u16)
    }
}

/// Prometheus stale marker bit pattern (C01: ordinary NaN payloads stay distinct from this marker).
pub const STALE_NAN_BITS: u64 = 0x7ff0_0000_0000_0002;

/// Minimum standard exponential native histogram schema (`C01-6`).
pub const MIN_STANDARD_SCHEMA: i32 = -4;

/// Maximum standard exponential native histogram schema (`C01-6`).
pub const MAX_STANDARD_SCHEMA: i32 = 8;

/// Custom-bounds native histogram schema (`C01-6`, Prometheus custom buckets).
pub const CUSTOM_BUCKETS_SCHEMA: i32 = -53;

/// Upper bound on total buckets per side in a validated native histogram (`C01-6`).
pub const MAX_HISTOGRAM_BUCKETS: usize = 16_384;

/// Counter reset hint carried by a native histogram sample (C01, design §7.3 & §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CounterResetHint {
    Unknown,
    Reset,
    NotReset,
    Gauge,
}

impl CounterResetHint {
    pub const fn code(self) -> u8 {
        match self {
            CounterResetHint::Unknown => 0,
            CounterResetHint::Reset => 1,
            CounterResetHint::NotReset => 2,
            CounterResetHint::Gauge => 3,
        }
    }

    pub const fn from_code(code: u8) -> Option<CounterResetHint> {
        match code {
            0 => Some(CounterResetHint::Unknown),
            1 => Some(CounterResetHint::Reset),
            2 => Some(CounterResetHint::NotReset),
            3 => Some(CounterResetHint::Gauge),
            _ => None,
        }
    }
}

/// One bucket span of a native histogram (`offset` is signed delta from the previous span's end).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HistogramSpan {
    pub offset: i32,
    pub length: u32,
}

/// Integer native histogram bucket counts (C01): delta-encoded signed `i64` counts for standard
/// exponential schemas or unsigned absolute `u64` counts (e.g. custom-bounds schema `-53`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum IntegerBuckets {
    Delta(Vec<i64>),
    Absolute(Vec<u64>),
}

impl IntegerBuckets {
    pub fn len(&self) -> usize {
        match self {
            IntegerBuckets::Delta(v) => v.len(),
            IntegerBuckets::Absolute(v) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Tagged union of integer and float native histogram counts (C01, `D7.3-2`): flavor is preserved
/// verbatim and integer counts above `2^53` never pass through `f64`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HistogramFlavor {
    Integer {
        count: u64,
        zero_count: u64,
        positive_buckets: IntegerBuckets,
        negative_buckets: IntegerBuckets,
    },
    Float {
        count_bits: u64,
        zero_count_bits: u64,
        positive_buckets: Vec<u64>,
        negative_buckets: Vec<u64>,
    },
}

/// Native histogram metric sample (C01, `D7.3-2`): preserves flavor (integer vs float), schema,
/// zero threshold, exact sum bits, counter reset hint, spans, custom bounds, bucket counts, and
/// explicit stale marker distinction without narrowing public precision.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NativeHistogram {
    pub schema: i32,
    pub zero_threshold_bits: u64,
    pub sum_bits: u64,
    pub reset_hint: CounterResetHint,
    pub positive_spans: Vec<HistogramSpan>,
    pub negative_spans: Vec<HistogramSpan>,
    pub custom_bounds_bits: Vec<u64>,
    pub stale: bool,
    pub flavor: HistogramFlavor,
}

impl NativeHistogram {
    /// Exact canonical binary length of this native histogram in entry framing.
    pub fn encoded_len(&self) -> usize {
        // flags (1) + schema (4) + zero_threshold_bits (8) + sum_bits (8)
        // + pos_spans_len (4) + neg_spans_len (4) + custom_bounds_len (4) = 33
        // + count (8) + zero_count (8) + pos_buckets_len (4) + neg_buckets_len (4) = 24
        let (pos_b, neg_b) = match &self.flavor {
            HistogramFlavor::Integer {
                positive_buckets,
                negative_buckets,
                ..
            } => (positive_buckets.len(), negative_buckets.len()),
            HistogramFlavor::Float {
                positive_buckets,
                negative_buckets,
                ..
            } => (positive_buckets.len(), negative_buckets.len()),
        };
        57usize
            .saturating_add(self.positive_spans.len().saturating_mul(8))
            .saturating_add(self.negative_spans.len().saturating_mul(8))
            .saturating_add(self.custom_bounds_bits.len().saturating_mul(8))
            .saturating_add(pos_b.saturating_mul(8))
            .saturating_add(neg_b.saturating_mul(8))
    }

    /// Whether this native histogram carries a stale distinction (explicit stale flag or stale sum bits).
    pub const fn is_stale(&self) -> bool {
        self.stale || self.sum_bits == STALE_NAN_BITS
    }

    /// Whether this native histogram uses float counts/buckets (as opposed to integer).
    pub const fn is_float(&self) -> bool {
        matches!(self.flavor, HistogramFlavor::Float { .. })
    }

    /// Validates this native histogram's schema, spans, custom bounds, and bucket counts before
    /// ACK (`C01-6`):
    /// - `schema` must be in `-4..=8` (standard exponential) or `-53` (custom bounds).
    /// - Span lengths must sum to the exact bucket count on both positive and negative sides,
    ///   with no negative offset after the first span, no index overflow, and schema-valid bucket
    ///   index ranges.
    /// - Standard schemas (`-4..=8`) forbid `custom_bounds_bits` and require a finite non-negative
    ///   `zero_threshold` when not stale.
    /// - Custom-bounds schema (`-53`) forbids negative spans/buckets, requires zero threshold `0.0`,
    ///   requires strictly increasing finite `custom_bounds_bits`, and bounds positive bucket
    ///   indices to `0..=custom_bounds_bits.len()`.
    /// - Integer histograms verify non-negative cumulative delta counts and
    ///   `zero_count + sum(buckets) <= count` using exact `u128` arithmetic (never `f64`).
    /// - Float histograms verify non-negative, non-NaN count/zero-count/bucket counts when not stale.
    pub fn validate(&self) -> Result<(), Fault> {
        if self.encoded_len() > MAX_BODY {
            return Err(invalid(InvalidReason::Batch));
        }
        let is_custom = self.schema == CUSTOM_BUCKETS_SCHEMA;
        let is_standard = (MIN_STANDARD_SCHEMA..=MAX_STANDARD_SCHEMA).contains(&self.schema);
        if !is_standard && !is_custom {
            return Err(invalid(InvalidReason::Batch));
        }

        let (pos_len, neg_len) = match &self.flavor {
            HistogramFlavor::Integer {
                positive_buckets,
                negative_buckets,
                ..
            } => (positive_buckets.len(), negative_buckets.len()),
            HistogramFlavor::Float {
                positive_buckets,
                negative_buckets,
                ..
            } => (positive_buckets.len(), negative_buckets.len()),
        };

        if pos_len > MAX_HISTOGRAM_BUCKETS || neg_len > MAX_HISTOGRAM_BUCKETS {
            return Err(invalid(InvalidReason::Batch));
        }

        if is_custom {
            if !self.negative_spans.is_empty() || neg_len != 0 {
                return Err(invalid(InvalidReason::Batch));
            }
            if self.zero_threshold_bits != 0 {
                return Err(invalid(InvalidReason::Batch));
            }
            let mut prev: Option<f64> = None;
            for &bits in &self.custom_bounds_bits {
                let bound = f64::from_bits(bits);
                if !bound.is_finite() {
                    return Err(invalid(InvalidReason::Batch));
                }
                if let Some(p) = prev
                    && p >= bound
                {
                    return Err(invalid(InvalidReason::Batch));
                }
                prev = Some(bound);
            }
            let max_buckets = i64::try_from(self.custom_bounds_bits.len())
                .map_err(|_| invalid(InvalidReason::Batch))?
                .saturating_add(1);
            validate_spans(&self.positive_spans, pos_len, 0, max_buckets)?;
        } else {
            if !self.custom_bounds_bits.is_empty() {
                return Err(invalid(InvalidReason::Batch));
            }
            if !self.is_stale() {
                let zt = f64::from_bits(self.zero_threshold_bits);
                if !zt.is_finite() || zt < 0.0 {
                    return Err(invalid(InvalidReason::Batch));
                }
            }
            let (min_idx, max_idx) = standard_schema_index_bounds(self.schema);
            validate_spans(&self.positive_spans, pos_len, min_idx, max_idx)?;
            validate_spans(&self.negative_spans, neg_len, min_idx, max_idx)?;
        }

        if self.is_stale() {
            return Ok(());
        }

        match &self.flavor {
            HistogramFlavor::Integer {
                count,
                zero_count,
                positive_buckets,
                negative_buckets,
            } => {
                if is_custom && *zero_count != 0 {
                    return Err(invalid(InvalidReason::Batch));
                }
                // Reject mixed delta/absolute between positive and negative sides.
                let same_encoding = matches!(
                    (positive_buckets, negative_buckets),
                    (IntegerBuckets::Delta(_), IntegerBuckets::Delta(_))
                        | (IntegerBuckets::Absolute(_), IntegerBuckets::Absolute(_))
                );
                if !same_encoding {
                    return Err(invalid(InvalidReason::Batch));
                }
                let pos_sum = validate_int_buckets(positive_buckets)?;
                let neg_sum = validate_int_buckets(negative_buckets)?;
                let total_buckets = u128::from(*zero_count)
                    .checked_add(pos_sum)
                    .and_then(|v| v.checked_add(neg_sum))
                    .ok_or_else(|| invalid(InvalidReason::Batch))?;
                if total_buckets > u128::from(*count) {
                    return Err(invalid(InvalidReason::Batch));
                }
            }
            HistogramFlavor::Float {
                count_bits,
                zero_count_bits,
                positive_buckets,
                negative_buckets,
            } => {
                let count = f64::from_bits(*count_bits);
                let zero_count = f64::from_bits(*zero_count_bits);
                if !count.is_finite()
                    || count < 0.0
                    || !zero_count.is_finite()
                    || zero_count < 0.0
                    || zero_count > count
                {
                    return Err(invalid(InvalidReason::Batch));
                }
                if is_custom && zero_count != 0.0 {
                    return Err(invalid(InvalidReason::Batch));
                }
                let mut total = zero_count;
                for &bits in positive_buckets.iter().chain(negative_buckets.iter()) {
                    let v = f64::from_bits(bits);
                    if !v.is_finite() || v < 0.0 {
                        return Err(invalid(InvalidReason::Batch));
                    }
                    total += v;
                }
                if !total.is_finite() || total > count {
                    return Err(invalid(InvalidReason::Batch));
                }
            }
        }
        Ok(())
    }
}

fn standard_schema_index_bounds(schema: i32) -> (i64, i64) {
    if schema >= 0 {
        let shift = schema as u32;
        let min_idx = -((1074i64 << shift) + 1);
        let max_idx = (1024i64 << shift) + 1;
        (min_idx, max_idx)
    } else {
        let shift = (-schema) as u32;
        let min_idx = -((1074i64 >> shift) + 2);
        let max_idx = (1024i64 >> shift) + 2;
        (min_idx, max_idx)
    }
}

fn validate_spans(
    spans: &[HistogramSpan],
    expected_buckets: usize,
    min_index: i64,
    max_index_exclusive: i64,
) -> Result<(), Fault> {
    let mut total: usize = 0;
    let mut cursor: Option<i64> = None;
    for (i, span) in spans.iter().enumerate() {
        if span.length == 0 || (i > 0 && span.offset < 0) {
            return Err(invalid(InvalidReason::Batch));
        }
        let start = match cursor {
            None => i64::from(span.offset),
            Some(prev_end) => prev_end
                .checked_add(i64::from(span.offset))
                .ok_or_else(|| invalid(InvalidReason::Batch))?,
        };
        let end = start
            .checked_add(i64::from(span.length))
            .ok_or_else(|| invalid(InvalidReason::Batch))?;
        if start < min_index || end > max_index_exclusive {
            return Err(invalid(InvalidReason::Batch));
        }
        total = total
            .checked_add(span.length as usize)
            .ok_or_else(|| invalid(InvalidReason::Batch))?;
        cursor = Some(end);
    }
    if total != expected_buckets {
        return Err(invalid(InvalidReason::Batch));
    }
    Ok(())
}

fn validate_int_buckets(buckets: &IntegerBuckets) -> Result<u128, Fault> {
    match buckets {
        IntegerBuckets::Delta(deltas) => {
            let mut cur: u64 = 0;
            let mut sum: u128 = 0;
            for &d in deltas {
                cur = if d < 0 {
                    cur.checked_sub(d.unsigned_abs())
                        .ok_or_else(|| invalid(InvalidReason::Batch))?
                } else {
                    cur.checked_add(d as u64)
                        .ok_or_else(|| invalid(InvalidReason::Batch))?
                };
                sum = sum
                    .checked_add(u128::from(cur))
                    .ok_or_else(|| invalid(InvalidReason::Batch))?;
            }
            Ok(sum)
        }
        IntegerBuckets::Absolute(counts) => {
            let mut sum: u128 = 0;
            for &c in counts {
                sum = sum
                    .checked_add(u128::from(c))
                    .ok_or_else(|| invalid(InvalidReason::Batch))?;
            }
            Ok(sum)
        }
    }
}

/// A metric sample value as the protocol carries it: exact IEEE-754 float bits (an ordinary NaN
/// payload stays distinct from [`STALE_NAN_BITS`]), an unsigned 64-bit counter (never narrowed to
/// `f64`), or a lossless [`NativeHistogram`] (integer or float flavor).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Value {
    Float { bits: u64 },
    Count(u64),
    Histogram(Box<NativeHistogram>),
}

impl Value {
    /// Exact IEEE-754 bit representation of `v` (preserving `-0.0`, NaN payloads, etc.).
    pub const fn from_f64(v: f64) -> Value {
        Value::Float { bits: v.to_bits() }
    }

    /// A float sample carrying the canonical Prometheus stale marker (`0x7ff0000000000002`).
    pub const fn stale_float() -> Value {
        Value::Float {
            bits: STALE_NAN_BITS,
        }
    }

    /// Whether this value carries a stale marker (distinct from ordinary NaN payloads).
    pub fn is_stale(&self) -> bool {
        match self {
            Value::Float { bits } => *bits == STALE_NAN_BITS,
            Value::Count(_) => false,
            Value::Histogram(h) => h.is_stale(),
        }
    }
}

/// What a record carries: a metric sample, or the typed body of any other kind (opaque to the store, which keeps it
/// exactly; the payload types are the ingest layer's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    Sample(Value),
    Body(Vec<u8>),
}

/// One record of a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub kind: Signal,
    /// The owner key the route slot hashes (a metric's canonical name and sorted labels, a stream's labels, a trace
    /// ID, ...).
    pub owner_key: Vec<u8>,
    /// The time of the record, nanoseconds since the Unix epoch.
    pub time_ns: i64,
    /// When the record was admitted.
    pub admitted_ns: u64,
    /// The retention deadline declared at admission.
    pub retain_until_ns: u64,
    pub payload: Payload,
}

/// The durable quota-reservation consumption fields carried by a replicated batch entry
/// (design section 6, contracts C03 and C12, obligation `D6-18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct QuotaConsumption {
    /// The durable reservation ID allocated by the control group (nonzero 128-bit ID).
    pub reservation_id: Id,
    /// Canonical admitted payload bytes charged to the reservation, matching the batch's records.
    pub admitted_bytes: u64,
    /// Number of new canonical metric series charged to the reservation for this batch.
    pub new_series_count: u64,
}

impl QuotaConsumption {
    /// Derives canonical consumption fields for `records` under `reservation_id`: exact canonical
    /// admitted bytes and the full count of distinct metric series present in `records`.
    pub fn for_records(reservation_id: Id, records: &[Record]) -> QuotaConsumption {
        QuotaConsumption {
            reservation_id,
            admitted_bytes: records_admitted_bytes(records),
            new_series_count: records_distinct_metric_series(records),
        }
    }
}

fn record_canonical_bytes(record: &Record) -> u64 {
    let payload_len: u64 = match &record.payload {
        Payload::Sample(Value::Float { .. } | Value::Count(_)) => 16,
        Payload::Sample(Value::Histogram(h)) => h.encoded_len() as u64,
        Payload::Body(body) => body.len() as u64,
    };
    (record.owner_key.len() as u64).saturating_add(payload_len)
}

fn records_admitted_bytes(records: &[Record]) -> u64 {
    records
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(record_canonical_bytes(r)))
}

fn records_distinct_metric_series(records: &[Record]) -> u64 {
    let mut series: BTreeSet<&[u8]> = BTreeSet::new();
    for record in records {
        if record.kind == Signal::Metric {
            series.insert(&record.owner_key);
        }
    }
    series.len() as u64
}

/// A normalized batch (contract C03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedBatch {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub producer: Id,
    pub slot: RouteSlot,
    pub batch: Id,
    /// The canonical hash of the received input (never of this normalized form).
    pub hash: BatchHash,
    pub policy_epoch: u64,
    pub policy_hash: [u8; 32],
    /// The class of the source (a code of the source policy; the store keeps it in the segment header).
    pub source_class: u8,
    /// Durable quota-reservation consumption fields verified at ordered apply (obligation `D6-18`).
    pub consumption: QuotaConsumption,
    /// When the batch was admitted.
    pub admitted_ns: u64,
    /// The deadline of the dedup identity: seven days after admission (ruling R-7).
    pub dedup_until_ns: u64,
    pub records: Vec<Record>,
}

impl NormalizedBatch {
    /// The canonical admitted byte size of this batch's records: the sum of `owner_key.len() + payload_len`
    /// (`16` for metric samples, `body.len()` for non-metric bodies).
    pub fn canonical_admitted_bytes(&self) -> u64 {
        records_admitted_bytes(&self.records)
    }

    /// The number of distinct metric series (`owner_key`s among `Signal::Metric` records) in this batch.
    pub fn distinct_metric_series(&self) -> u64 {
        records_distinct_metric_series(&self.records)
    }

    /// Stateless consumption check: `admitted_bytes` must equal the batch's canonical admitted bytes,
    /// and `new_series_count` cannot exceed the distinct metric series present in the batch.
    pub fn check_consumption(&self) -> Result<(), InvalidReason> {
        if self.consumption.admitted_bytes != self.canonical_admitted_bytes() {
            return Err(InvalidReason::Batch);
        }
        if self.consumption.new_series_count > self.distinct_metric_series() {
            return Err(InvalidReason::Batch);
        }
        Ok(())
    }

    /// The shape the store requires, checked at the seam and again at apply: one to 512 records, each of a kind that
    /// matches its payload, within the bounds, every record's owner key hashing to the batch's route slot (a batch
    /// with a wrong or mixed owner is refused with zero records applied: contract C03, row `C03-5`), and stateless
    /// consumption consistency (obligation `D6-18`).
    pub fn validate(&self) -> Result<(), Fault> {
        self.check().map_err(invalid)
    }

    /// [`NormalizedBatch::validate`], with the reason a caller classifies its own outcome by.
    pub fn check(&self) -> Result<(), InvalidReason> {
        if self.records.is_empty() || self.records.len() > MAX_RECORDS {
            return Err(InvalidReason::Batch);
        }
        let mut total_bytes: usize = 0;
        for record in &self.records {
            if record.owner_key.is_empty() || record.owner_key.len() > MAX_OWNER_KEY {
                return Err(InvalidReason::Batch);
            }
            let payload_len = match (&record.kind, &record.payload) {
                (Signal::Metric, Payload::Sample(Value::Float { .. } | Value::Count(_))) => 16,
                (Signal::Metric, Payload::Sample(Value::Histogram(h))) => {
                    let len = h.encoded_len();
                    if len > MAX_BODY {
                        return Err(InvalidReason::Batch);
                    }
                    len
                }
                (Signal::Metric, Payload::Body(_)) => return Err(InvalidReason::Batch),
                (_, Payload::Sample(_)) => return Err(InvalidReason::Batch),
                (_, Payload::Body(body)) if body.len() > MAX_BODY => {
                    return Err(InvalidReason::Batch);
                }
                (_, Payload::Body(body)) => body.len(),
            };
            total_bytes = total_bytes
                .saturating_add(record.owner_key.len())
                .saturating_add(payload_len);
            if total_bytes > MAX_BATCH_BYTES {
                return Err(InvalidReason::Batch);
            }
            let owner = RouteSlot::owner(&self.org, &self.project, record.kind, &record.owner_key);
            if owner != self.slot {
                return Err(InvalidReason::Route);
            }
        }
        self.check_consumption()?;
        Ok(())
    }
}

/// The public receipt of an applied batch (ingestion protocol, "Receipts": `version`, `batch_id`, `hash`, `cursor`,
/// the minimum `retain_until_ns`, the per-kind `signal_deadlines` and `dedup_until_ns`). It carries no reservation
/// token, policy hash or other internal field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub version: u8,
    pub batch_id: Id,
    pub hash: BatchHash,
    pub cursor: Cursor,
    /// The minimum of the per-kind deadlines, not a promise that every record disappears together (`0`: no record).
    pub retain_until_ns: u64,
    /// The deadline of each kind in the order of [`Signal::ALL`] (`0`: the batch held no record of that kind).
    pub signal_deadlines: [u64; SIGNALS],
    pub dedup_until_ns: u64,
}

/// The version of the receipt this build writes.
pub const RECEIPT_VERSION: u8 = 1;

impl Receipt {
    /// The deadline of `signal` (`0`: none).
    pub fn deadline(&self, signal: Signal) -> u64 {
        self.signal_deadlines[usize::from(signal.code())]
    }
}
