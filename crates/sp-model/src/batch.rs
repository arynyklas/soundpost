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

/// A metric sample value as the protocol carries it: the exact bits of a float (`FloatBits`, the 16-hex form: an
/// ordinary NaN payload stays distinct from the stale marker) or an unsigned counter. Neither passes through `f64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Value {
    Float { bits: u64 },
    Count(u64),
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
        Payload::Sample(_) => 16,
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
                (Signal::Metric, Payload::Sample(_)) => 16,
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
