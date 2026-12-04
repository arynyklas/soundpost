// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Isolated input adapters sharing Soundpost's native source credential, policy, normalization,
//! and durability contract (`D8-7`, `O19-1`, `O23-1`, `O62-1`):
//!
//! 1. **OpenMetrics / Prometheus scrape adapter** (`O19-1`, `O23-1`)
//! 2. **Prometheus remote-write v1/v2 & JSON adapter** (`D8-7`, `O23-1`, `O62-1`)
//! 3. **Loki push JSON / gzip-JSON adapter** (`D8-7`, `O23-1`, `O62-1`)
//! 4. **Closed condition webhook adapter** (`D8-7`)
//!
//! Pure sans-IO core: no sockets, files, threads, or ambient clocks. Every adapter checks signal
//! authorization BEFORE reading the input stream (`O62-1`), bounds decoded output and metadata
//! (`O62-1`), validates ALL records of ALL slot-partitioned children BEFORE admitting the first
//! child (`O62-1`), answers retryable when permanent and transient child failures mix (`O23-1`),
//! and answers retries across identity changes from original receipts (`O62-1`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::str::FromStr;

use sp_model::{
    Cause, Code, Condition, ConditionStatus, CounterResetHint, Fault, HistogramFlavor,
    HistogramSpan, Id, IntegerBuckets, InvalidReason, Label, Labels, LogRecord, MAX_BATCH_BYTES,
    MAX_BODY, MAX_HISTOGRAM_BUCKETS, MAX_RECORDS, MetricPoint, MetricSampleKind, NativeHistogram,
    Receipt, RouteSlot, STALE_NAN_BITS, Signal, Value, WIRE_BATCH_VERSION, WireBatch, WirePayload,
    WireRecord, WireResource, hash_canonical, parse_canonical_i64, parse_canonical_u64, sha256,
    validate,
};
use sp_sim::Clock;
use sp_storage::receipt::ReceiptRequest;

use crate::decompress::{decompress_gzip_bounded, read_bounded};
use crate::normalize::{
    NormalizeError, NormalizedBatchDraft, RejectionCounters, is_disallowed_privacy_key,
    normalize_wire_batch, record_owner_slot,
};
use crate::policy::SourceGrant;

/// Hard cap on structured-metadata fields declared in a Loki push mapping (`O62-1`).
pub const HARD_MAX_METADATA_FIELDS: usize = 64;

/// Hard cap on total labels per series or stream.
pub const HARD_MAX_LABELS: usize = 256;

/// Hard cap on compressed/decoded body accepted by migration adapters (16 MiB).
pub const HARD_MAX_ADAPTER_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Maximum amplification multiple between decoded input size and estimated canonical output bytes
/// (`O62-1`: prevents repeated-label expansion DoS).
pub const OUTPUT_BUDGET_FACTOR: usize = 16;

/// Estimated per-record canonical JSON overhead used in output-budget accounting.
const RECORD_OVERHEAD_BYTES: usize = 576;
const LABEL_OVERHEAD_BYTES: usize = 32;

/// Bounded resource limits enforced by every input adapter (`O62-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdapterLimits {
    pub max_compressed_bytes: usize,
    pub max_decoded_bytes: usize,
    pub max_series: usize,
    pub max_samples: usize,
    pub max_labels: usize,
    pub max_label_name_bytes: usize,
    pub max_label_value_bytes: usize,
    pub max_line_bytes: usize,
    pub max_streams: usize,
    pub max_metadata_fields: usize,
    pub max_buckets: usize,
    /// Hard cap on total estimated canonical output bytes produced by one adapter request (`O62-1`).
    pub max_output_bytes: usize,
}

impl Default for AdapterLimits {
    fn default() -> Self {
        let max_decoded_bytes = 4 * 1024 * 1024;
        AdapterLimits {
            max_compressed_bytes: 4 * 1024 * 1024,
            max_decoded_bytes,
            max_series: 10_000,
            max_samples: 50_000,
            max_labels: 64,
            max_label_name_bytes: 128,
            max_label_value_bytes: 1024,
            max_line_bytes: 4096,
            max_streams: 1024,
            max_metadata_fields: HARD_MAX_METADATA_FIELDS,
            max_buckets: MAX_HISTOGRAM_BUCKETS,
            max_output_bytes: max_decoded_bytes.saturating_mul(OUTPUT_BUDGET_FACTOR),
        }
    }
}

impl AdapterLimits {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.max_compressed_bytes == 0
            || self.max_compressed_bytes > HARD_MAX_ADAPTER_BODY_BYTES
            || self.max_decoded_bytes == 0
            || self.max_decoded_bytes > HARD_MAX_ADAPTER_BODY_BYTES
            || self.max_series == 0
            || self.max_samples == 0
            || self.max_labels == 0
            || self.max_labels > HARD_MAX_LABELS
            || self.max_label_name_bytes == 0
            || self.max_label_value_bytes == 0
            || self.max_line_bytes == 0
            || self.max_streams == 0
            || self.max_metadata_fields == 0
            || self.max_metadata_fields > HARD_MAX_METADATA_FIELDS
            || self.max_buckets == 0
            || self.max_buckets > MAX_HISTOGRAM_BUCKETS
            || self.max_output_bytes == 0
            || self.max_output_bytes > self.max_decoded_bytes.saturating_mul(OUTPUT_BUDGET_FACTOR)
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        Ok(())
    }
}

/// Bounded diagnostic counts emitted by adapter normalization (`O23-1`). Never holds content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdapterReport {
    /// Count of `# HELP` lines / metadata HELP strings discarded (`O23-1`).
    pub help_text_discarded: u64,
    /// Count of label lists reordered into canonical sorted order.
    pub labels_sorted: u64,
    /// Count of empty metric label values dropped.
    pub empty_label_value_dropped: u64,
    /// Count of exact equal-time/type/value metric duplicates collapsed.
    pub exact_duplicate_collapsed: u64,
    /// Count of out-of-order samples sorted within a series.
    pub out_of_order_sorted: u64,
    /// Count of metadata entries referencing no series in the request.
    pub metadata_without_series: u64,
}

/// Shared caller configuration binding an adapter invocation to a producer and registered resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterProfile {
    pub producer: Id,
    pub resource: WireResource,
    pub limits: AdapterLimits,
    /// Optional default timestamp (ns) for samples without an explicit timestamp (e.g. scrape time).
    pub default_timestamp_ns: Option<i64>,
    /// Optional inclusive lower timestamp bound (ns).
    pub min_timestamp_ns: Option<i64>,
    /// Optional inclusive upper timestamp bound (ns).
    pub max_timestamp_ns: Option<i64>,
}

/// One failed slot-partitioned child batch during multi-batch adapter admission (`O23-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildFailure {
    pub child_index: usize,
    pub slot: RouteSlot,
    pub batch_id: Id,
    pub fault: Fault,
}

/// Outcome when one or more slot-partitioned child batches fail during admission (`O23-1`).
///
/// `aggregate_fault` is guaranteed retryable whenever AT LEAST ONE child failed transiently, even
/// if another child failed permanently (`O23-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterPartialFailure {
    pub admitted: Vec<Receipt>,
    pub failures: Vec<ChildFailure>,
    pub aggregate_fault: Fault,
}

/// Typed error returned by input adapters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdapterError {
    Fault(Fault),
    Normalize(NormalizeError),
    /// Pinned scrape target observed a policy revision change (`O19-1`).
    PolicyStale {
        pinned: u64,
        current: u64,
    },
    /// Input carried an unrepresentable construct (e.g. exemplar -> `O23-1`).
    Unrepresentable(&'static str),
    /// One or more slot-partitioned child batches failed during admission (`O23-1`).
    PartialFailure(AdapterPartialFailure),
}

impl AdapterError {
    /// Returns the bounded [`Fault`] representing this error at the HTTP/protocol boundary.
    pub fn to_fault(&self) -> Fault {
        match self {
            AdapterError::Fault(f) => *f,
            AdapterError::Normalize(n) => n.to_fault(),
            AdapterError::PolicyStale { .. } => Fault::from(Cause::Invalid(InvalidReason::Batch)),
            AdapterError::Unrepresentable(_) => Fault::from(Cause::Unsupported),
            AdapterError::PartialFailure(p) => p.aggregate_fault,
        }
    }

    pub fn code(&self) -> Code {
        self.to_fault().code()
    }

    pub fn retryable(&self) -> bool {
        self.to_fault().retryable()
    }
}

impl From<Fault> for AdapterError {
    fn from(f: Fault) -> AdapterError {
        AdapterError::Fault(f)
    }
}

impl From<NormalizeError> for AdapterError {
    fn from(e: NormalizeError) -> AdapterError {
        AdapterError::Normalize(e)
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdapterError::Fault(fault) => write!(f, "{fault}"),
            AdapterError::Normalize(err) => write!(f, "{err}"),
            AdapterError::PolicyStale { pinned, current } => {
                write!(f, "policy_stale: pinned={pinned}, current={current}")
            }
            AdapterError::Unrepresentable(detail) => write!(f, "unrepresentable: {detail}"),
            AdapterError::PartialFailure(p) => write!(
                f,
                "partial failure: admitted={}, failed={}, aggregate={}",
                p.admitted.len(),
                p.failures.len(),
                p.aggregate_fault
            ),
        }
    }
}

impl std::error::Error for AdapterError {}

/// Narrow admission + historical receipt lookup seam consumed by all 4 input adapters (`D8-7`,
/// `O23-1`, `O62-1`).
pub trait BatchAdmitter {
    /// Admits one pre-validated normalized batch through the standard quota reservation + append
    /// durability path.
    fn admit(&mut self, grant: &SourceGrant, batch: NormalizedBatchDraft)
    -> Result<Receipt, Fault>;

    /// Looks up an existing durable receipt by `(org, project, source, producer, slot, batch, hash)`.
    fn lookup_receipt(&self, org: Id, req: &ReceiptRequest) -> Result<Option<Receipt>, Fault>;
}

/// Admits slot-partitioned child batches produced by any input adapter (`D8-7`, `O23-1`, `O62-1`).
///
/// Guarantees:
/// 1. **All-children pre-validation (`O62-1`):** EVERY record of EVERY child batch is normalized
///    and validated via [`normalize_wire_batch`] BEFORE `admitter.admit` is called on the first
///    child. Any deterministic refusal writes NOTHING (`0` calls to `admit`).
/// 2. **Retry across identity change (`O62-1`):** When `prior_identities` supplies a child's
///    previous receipt request (e.g. after producer/identity/policy change) OR when the child's
///    own deterministic identity already holds a committed receipt with matching `original_hash`,
///    the child is answered from its original durable receipt without re-writing.
/// 3. **Mixed permanent + transient failure (`O23-1`):** If one child fails permanently and
///    another fails transiently (`retryable() == true`), the returned `AdapterPartialFailure`
///    carries a **retryable** `aggregate_fault`.
pub fn admit_adapter_batches<A: BatchAdmitter>(
    grant: &SourceGrant,
    children: &[WireBatch],
    prior_identities: &[ReceiptRequest],
    clock: &dyn Clock,
    admitter: &mut A,
    counters: &mut RejectionCounters,
) -> Result<Vec<Receipt>, AdapterError> {
    // Phase 1: Validate and normalize ALL children BEFORE admitting the first child (`O62-1`).
    let mut drafts = Vec::with_capacity(children.len());
    for child in children {
        let canonical_bytes = child.encode_canonical_json()?;
        let received_hash = hash_canonical(&canonical_bytes)?;
        let draft = normalize_wire_batch(child, received_hash, grant, clock, counters)?;
        drafts.push(draft);
    }

    // Phase 2: Admit each validated child (or answer from original receipt on retry across
    // identity change, `O62-1`).
    let mut admitted = Vec::with_capacity(drafts.len());
    let mut failures = Vec::new();
    let mut used_prior = vec![false; prior_identities.len()];

    for (idx, draft) in drafts.into_iter().enumerate() {
        let slot = draft.slot;
        let batch_id = draft.batch;

        // Check prior identity receipt first if provided (retry across identity change, `O62-1`).
        // Match same-slot prior request (preferring matching index, falling back to first unused
        // matching slot) so a prior receipt can never be misapplied to a different slot.
        let matched_prior_idx = if prior_identities
            .get(idx)
            .is_some_and(|r| !used_prior[idx] && r.slot == slot)
        {
            Some(idx)
        } else {
            prior_identities
                .iter()
                .enumerate()
                .find(|(pi, r)| !used_prior[*pi] && r.slot == slot)
                .map(|(pi, _)| pi)
        };
        if let Some(pi) = matched_prior_idx {
            used_prior[pi] = true;
            let prior_req = &prior_identities[pi];
            match admitter.lookup_receipt(grant.org, prior_req) {
                Ok(Some(receipt)) => {
                    if receipt.hash != prior_req.original_hash {
                        failures.push(ChildFailure {
                            child_index: idx,
                            slot,
                            batch_id,
                            fault: Fault::from(Cause::Conflict),
                        });
                        continue;
                    }
                    admitted.push(receipt);
                    continue;
                }
                Ok(None) => {}
                Err(fault) => {
                    let stop = matches!(
                        fault.code(),
                        Code::Forbidden | Code::Unauthenticated | Code::Cancelled
                    );
                    failures.push(ChildFailure {
                        child_index: idx,
                        slot,
                        batch_id,
                        fault,
                    });
                    if stop {
                        break;
                    }
                    continue;
                }
            }
        }

        // Also check the child's own deterministic identity in case it was already committed.
        let self_req = ReceiptRequest {
            project: draft.project,
            source: draft.source,
            producer: draft.producer,
            slot: draft.slot,
            batch: draft.batch,
            original_hash: draft.hash,
        };
        match admitter.lookup_receipt(grant.org, &self_req) {
            Ok(Some(receipt)) => {
                if receipt.hash != self_req.original_hash {
                    failures.push(ChildFailure {
                        child_index: idx,
                        slot,
                        batch_id,
                        fault: Fault::from(Cause::Conflict),
                    });
                    continue;
                }
                admitted.push(receipt);
                continue;
            }
            Ok(None) => {}
            Err(fault) => {
                let stop = matches!(
                    fault.code(),
                    Code::Forbidden | Code::Unauthenticated | Code::Cancelled
                );
                failures.push(ChildFailure {
                    child_index: idx,
                    slot,
                    batch_id,
                    fault,
                });
                if stop {
                    break;
                }
                continue;
            }
        }

        match admitter.admit(grant, draft) {
            Ok(receipt) => admitted.push(receipt),
            Err(fault) => {
                let stop = matches!(
                    fault.code(),
                    Code::Forbidden | Code::Unauthenticated | Code::Cancelled
                );
                failures.push(ChildFailure {
                    child_index: idx,
                    slot,
                    batch_id,
                    fault,
                });
                if stop {
                    break;
                }
            }
        }
    }

    if failures.is_empty() {
        return Ok(admitted);
    }

    // Phase 3 (`O23-1`): When one child fails permanently and another transiently, answer with
    // the retryable fault so callers retry instead of dropping transient/ambiguous work.
    let aggregate_fault = failures
        .iter()
        .find(|f| f.fault.retryable())
        .map_or(failures[0].fault, |f| f.fault);

    Err(AdapterError::PartialFailure(AdapterPartialFailure {
        admitted,
        failures,
        aggregate_fault,
    }))
}

// ------------------------------------------------------------------------------------------------
// Deterministic Slot Partitioning & Output-Budget Assembler
// ------------------------------------------------------------------------------------------------

fn derive_id(domain: &[u8], parts: &[&[u8]]) -> Id {
    let mut buf = Vec::new();
    buf.extend_from_slice(domain);
    for p in parts {
        buf.extend_from_slice(&(p.len() as u32).to_be_bytes());
        buf.extend_from_slice(p);
    }
    let mut digest = sha256(&buf);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    if bytes == [0u8; 16] {
        digest = sha256(&digest);
        bytes.copy_from_slice(&digest[..16]);
        if bytes == [0u8; 16] {
            bytes[15] = 1;
        }
    }
    Id::from_bytes(bytes).expect("nonzero derived ID")
}

fn estimate_record_bytes(rec: &WireRecord) -> usize {
    let mut cost = RECORD_OVERHEAD_BYTES + rec.resource.instance_pseudonym.len();
    for l in rec.resource.labels.as_slice() {
        cost += LABEL_OVERHEAD_BYTES + l.name.len() + l.value.len();
    }
    match &rec.payload {
        WirePayload::Metric(m) => {
            cost += m.name.len() + m.unit.len() + m.metric_type.len();
            for l in m.labels.as_slice() {
                cost += LABEL_OVERHEAD_BYTES + l.name.len() + l.value.len();
            }
            if let Value::Histogram(h) = &m.value {
                cost += h.encoded_len();
            }
        }
        WirePayload::Log(l) => {
            cost += l.severity.len() + l.rendered_line.len();
            for lbl in l
                .fields
                .as_slice()
                .iter()
                .chain(l.stream_labels.as_slice())
                .chain(l.metadata.as_slice())
            {
                cost += LABEL_OVERHEAD_BYTES + lbl.name.len() + lbl.value.len();
            }
        }
        WirePayload::Condition(c) => {
            cost += c.severity.len();
            for lbl in c.labels.as_slice() {
                cost += LABEL_OVERHEAD_BYTES + lbl.name.len() + lbl.value.len();
            }
        }
        _ => {}
    }
    cost
}

struct SlotAssembler<'a> {
    format: &'static str,
    grant: &'a SourceGrant,
    profile: &'a AdapterProfile,
    request_digest: [u8; 32],
    by_slot: BTreeMap<RouteSlot, Vec<WireRecord>>,
    total_records: usize,
    total_output_bytes: usize,
}

impl<'a> SlotAssembler<'a> {
    fn new(
        format: &'static str,
        grant: &'a SourceGrant,
        profile: &'a AdapterProfile,
        extra_identity: &[u8],
        body_for_digest: &[u8],
    ) -> SlotAssembler<'a> {
        let mut digest_in = Vec::new();
        let push_part = |buf: &mut Vec<u8>, p: &[u8]| {
            buf.extend_from_slice(&(p.len() as u32).to_be_bytes());
            buf.extend_from_slice(p);
        };
        push_part(&mut digest_in, format.as_bytes());
        push_part(&mut digest_in, grant.org.as_bytes());
        push_part(&mut digest_in, grant.project.as_bytes());
        push_part(&mut digest_in, grant.source.as_bytes());
        push_part(&mut digest_in, &grant.policy_revision.to_be_bytes());
        // Include full resource identity (`docs/queries/inputs.md`: same bytes under another
        // resource or mapping are a distinct request).
        push_part(&mut digest_in, profile.resource.service_id.as_bytes());
        push_part(&mut digest_in, profile.resource.environment_id.as_bytes());
        push_part(&mut digest_in, profile.resource.build_id.as_bytes());
        push_part(
            &mut digest_in,
            profile.resource.instance_pseudonym.as_bytes(),
        );
        push_part(
            &mut digest_in,
            &(profile.resource.labels.as_slice().len() as u32).to_be_bytes(),
        );
        for lbl in profile.resource.labels.as_slice() {
            push_part(&mut digest_in, lbl.name.as_bytes());
            push_part(&mut digest_in, lbl.value.as_bytes());
        }
        if let Some(ts) = profile.default_timestamp_ns {
            push_part(&mut digest_in, &ts.to_be_bytes());
        }
        push_part(&mut digest_in, extra_identity);
        push_part(&mut digest_in, body_for_digest);
        SlotAssembler {
            format,
            grant,
            profile,
            request_digest: sha256(&digest_in),
            by_slot: BTreeMap::new(),
            total_records: 0,
            total_output_bytes: 0,
        }
    }

    fn next_record_id(&self, ordinal: usize) -> Id {
        derive_id(
            b"sp-ingest/adapter-rec/v1",
            &[
                self.format.as_bytes(),
                &self.request_digest,
                &(ordinal as u64).to_be_bytes(),
            ],
        )
    }

    fn push(&mut self, record: WireRecord) -> Result<(), AdapterError> {
        self.total_records = self.total_records.saturating_add(1);
        if self.total_records > self.profile.limits.max_samples {
            return Err(Fault::from(Cause::TooLarge).into());
        }
        let est = estimate_record_bytes(&record);
        if est > MAX_BODY {
            return Err(Fault::from(Cause::TooLarge).into());
        }
        self.total_output_bytes = self.total_output_bytes.saturating_add(est);
        if self.total_output_bytes > self.profile.limits.max_output_bytes {
            return Err(Fault::from(Cause::TooLarge).into());
        }
        let slot = record_owner_slot(
            &self.grant.org,
            &self.grant.project,
            self.grant.source,
            self.profile.producer,
            &record,
        )?;
        self.by_slot.entry(slot).or_default().push(record);
        Ok(())
    }

    /// Splits accumulated records per slot into deterministic, size- and record-bounded
    /// [`WireBatch`]es (each <= 512 records and <= 4 MiB, `P-ingest-7`).
    fn finish(mut self) -> Result<Vec<WireBatch>, AdapterError> {
        let mut batches = Vec::new();
        let by_slot = core::mem::take(&mut self.by_slot);
        for (slot, records) in by_slot {
            let mut chunk_idx = 0u64;
            let mut cur = Vec::new();
            let mut cur_bytes = 0usize;
            for rec in records {
                let rec_est = estimate_record_bytes(&rec);
                if !cur.is_empty()
                    && (cur.len() >= MAX_RECORDS
                        || cur_bytes.saturating_add(rec_est) > MAX_BATCH_BYTES - 4096)
                {
                    batches.push(self.make_batch(slot, chunk_idx, cur));
                    chunk_idx += 1;
                    cur = Vec::new();
                    cur_bytes = 0;
                }
                cur_bytes = cur_bytes.saturating_add(rec_est);
                cur.push(rec);
            }
            if !cur.is_empty() {
                batches.push(self.make_batch(slot, chunk_idx, cur));
            }
        }
        Ok(batches)
    }

    fn make_batch(&self, slot: RouteSlot, chunk_idx: u64, records: Vec<WireRecord>) -> WireBatch {
        let batch_id = derive_id(
            b"sp-ingest/adapter-batch/v1",
            &[
                self.format.as_bytes(),
                &self.request_digest,
                &slot.get().to_be_bytes(),
                &chunk_idx.to_be_bytes(),
            ],
        );
        WireBatch {
            version: WIRE_BATCH_VERSION,
            project: self.grant.project,
            source: self.grant.source,
            producer: self.profile.producer,
            id: batch_id,
            policy_revision: self.grant.policy_revision,
            route_slot: slot,
            records,
        }
    }
}

fn check_timestamp_range(ts_ns: i64, profile: &AdapterProfile) -> Result<(), AdapterError> {
    if let Some(min_ts) = profile.min_timestamp_ns
        && ts_ns < min_ts
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    if let Some(max_ts) = profile.max_timestamp_ns
        && ts_ns > max_ts
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    Ok(())
}

fn valid_metric_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 1024 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_' || bytes[0] == b':';
    first_ok
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b':')
}

fn valid_label_name(name: &str, max_len: usize) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    first_ok
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn normalize_metric_labels(
    raw: Vec<Label>,
    limits: &AdapterLimits,
    report: &mut AdapterReport,
    reject_empty_values: bool,
) -> Result<Labels, AdapterError> {
    if raw.len() > limits.max_labels {
        return Err(Fault::from(Cause::TooLarge).into());
    }
    let mut filtered = Vec::with_capacity(raw.len());
    let mut seen = BTreeSet::new();
    for l in raw {
        if !valid_label_name(&l.name, limits.max_label_name_bytes) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
        if l.value.len() > limits.max_label_value_bytes {
            return Err(Fault::from(Cause::TooLarge).into());
        }
        if !seen.insert(l.name.clone()) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
        if l.value.is_empty() {
            if reject_empty_values {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
            }
            report.empty_label_value_dropped += 1;
            continue;
        }
        filtered.push(l);
    }
    let was_sorted = filtered.windows(2).all(|w| w[0].name < w[1].name);
    if !was_sorted {
        filtered.sort_by(|a, b| a.name.cmp(&b.name));
        report.labels_sorted += 1;
    }
    Ok(Labels::new(filtered)?)
}

// ------------------------------------------------------------------------------------------------
// Adapter 1: OpenMetrics / Prometheus Scrape (`O19-1`, `O23-1`, `D8-7`)
// ------------------------------------------------------------------------------------------------

/// Revision binding mode for an OpenMetrics scrape target (`O19-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrapePolicyMode {
    /// Reads the live active policy revision on EVERY scrape attempt without a reload signal.
    FollowPolicyRevision,
    /// Pins a specific policy revision; fails closed with [`AdapterError::PolicyStale`] as soon as
    /// the live source policy revision changes.
    PinnedRevision(u64),
}

/// Declarative scrape revision config validating mutual exclusivity between `follow_policy_revision`
/// and `policy_revision` (`O19-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScrapeRevisionConfig {
    pub follow_policy_revision: bool,
    pub policy_revision: Option<u64>,
}

impl ScrapeRevisionConfig {
    /// Resolves and validates mutual exclusivity: EITHER `follow_policy_revision == true` (with no
    /// pinned revision) OR `policy_revision == Some(rev >= 1)` (with `follow == false`), never
    /// both and never neither (`O19-1`).
    pub fn resolve(self) -> Result<ScrapePolicyMode, Fault> {
        match (self.follow_policy_revision, self.policy_revision) {
            (true, None) => Ok(ScrapePolicyMode::FollowPolicyRevision),
            (false, Some(rev)) if rev >= 1 => Ok(ScrapePolicyMode::PinnedRevision(rev)),
            _ => Err(Fault::from(Cause::Invalid(InvalidReason::Batch))),
        }
    }
}

/// Live source-grant provider polled by a scrape target on every attempt (`O19-1`).
pub trait LiveSourcePolicyProvider {
    fn current_grant(&self, org: Id, project: Id, source: Id) -> Result<SourceGrant, Fault>;
}

/// Result of one OpenMetrics scrape decode or full scrape+admit cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenMetricsDecodeResult {
    pub batches: Vec<WireBatch>,
    pub report: AdapterReport,
}

/// Runs one OpenMetrics scrape attempt against a live [`LiveSourcePolicyProvider`] (`O19-1`,
/// `O23-1`, `D8-7`).
///
/// * `FollowPolicyRevision`: uses the current live grant & revision on every attempt with NO
///   reload signal required.
/// * `PinnedRevision(pinned)`: fails closed with `AdapterError::PolicyStale` immediately on
///   revision change BEFORE reading the scrape body.
/// * Ungranted `Signal::Metric`: fails with `Code::Forbidden` BEFORE reading the scrape body.
#[allow(clippy::too_many_arguments)]
pub fn run_openmetrics_scrape<R, P, A>(
    org: Id,
    project: Id,
    source: Id,
    mode: ScrapePolicyMode,
    provider: &P,
    input: R,
    profile: &AdapterProfile,
    clock: &dyn Clock,
    admitter: &mut A,
    counters: &mut RejectionCounters,
) -> Result<(Vec<Receipt>, AdapterReport, u64), AdapterError>
where
    R: Read,
    P: LiveSourcePolicyProvider,
    A: BatchAdmitter,
{
    let grant = provider.current_grant(org, project, source)?;
    match mode {
        ScrapePolicyMode::FollowPolicyRevision => {}
        ScrapePolicyMode::PinnedRevision(pinned) => {
            if grant.policy_revision != pinned {
                counters.policy_stale += 1;
                return Err(AdapterError::PolicyStale {
                    pinned,
                    current: grant.policy_revision,
                });
            }
        }
    }
    let decoded = decode_openmetrics(&grant, input, profile, clock)?;
    let receipts = admit_adapter_batches(&grant, &decoded.batches, &[], clock, admitter, counters)?;
    Ok((receipts, decoded.report, grant.policy_revision))
}

#[derive(Clone, Debug)]
struct OmFamily {
    name: String,
    metric_type: String,
    unit: String,
    declared: bool,
    sampled: bool,
}

/// Decodes an OpenMetrics text exposition into slot-partitioned [`WireBatch`]es (`O23-1`, `D8-7`).
///
/// * Checks `Signal::Metric` grant BEFORE reading any bytes from `input` (`O62-1`).
/// * Discards `# HELP` lines and counts them in `AdapterReport::help_text_discarded` (`O23-1`).
/// * Rejects exemplars (`# {trace_id=...}`) with `AdapterError::Unrepresentable` (`O23-1`).
pub fn decode_openmetrics<R: Read>(
    grant: &SourceGrant,
    input: R,
    profile: &AdapterProfile,
    clock: &dyn Clock,
) -> Result<OpenMetricsDecodeResult, AdapterError> {
    profile.limits.validate()?;
    grant.check_admission_allowed(clock)?;
    // Ungranted signal MUST be refused with 403 BEFORE reading body (`O62-1`).
    grant.check_signal_allowed(Signal::Metric)?;

    let body = read_bounded(input, profile.limits.max_decoded_bytes)?;
    let text = core::str::from_utf8(&body)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?;

    let mut report = AdapterReport::default();
    let mut families: BTreeMap<String, OmFamily> = BTreeMap::new();
    let mut created_seen: BTreeSet<String> = BTreeSet::new();
    let mut active_family: Option<String> = None;
    let mut series_seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut sample_dedup: BTreeMap<(Vec<u8>, i64), u64> = BTreeMap::new();
    let mut assembler = SlotAssembler::new("openmetrics", grant, profile, &[], &body);
    let mut eof_seen = false;
    let mut eof_trailing_consumed = false;
    let mut ordinal = 0usize;

    let default_ts = profile
        .default_timestamp_ns
        .unwrap_or_else(|| clock.now_wall().as_nanos() as i64);

    for raw_line in text.split('\n') {
        // After `# EOF\n`, split yields at most ONE final empty slice at end of string.
        if eof_seen {
            if raw_line.is_empty() && !eof_trailing_consumed {
                eof_trailing_consumed = true;
                continue;
            }
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        if raw_line.is_empty() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        if raw_line.contains('\r') || raw_line.contains('\0') {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        if raw_line == "# EOF" {
            eof_seen = true;
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("# ") {
            let mut parts = rest.splitn(3, ' ');
            let kind = parts
                .next()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let name = parts
                .next()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let detail = parts.next().unwrap_or("");
            if !valid_metric_name(name) {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            fn ensure_om_family<'a>(
                families: &'a mut BTreeMap<String, OmFamily>,
                name: &str,
                max_series: usize,
            ) -> Result<&'a mut OmFamily, AdapterError> {
                if !families.contains_key(name) {
                    if families.len() >= max_series {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    families.insert(
                        name.to_owned(),
                        OmFamily {
                            name: name.to_owned(),
                            metric_type: "unknown".to_owned(),
                            unit: String::new(),
                            declared: false,
                            sampled: false,
                        },
                    );
                }
                Ok(families.get_mut(name).expect("family inserted"))
            }
            match kind {
                "HELP" => {
                    // Discard HELP text and count it in the normalization report (`O23-1`).
                    report.help_text_discarded += 1;
                    let fam = ensure_om_family(&mut families, name, profile.limits.max_series)?;
                    if fam.sampled {
                        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                    }
                    active_family = Some(name.to_owned());
                }
                "TYPE" => {
                    match detail {
                        "counter" | "gauge" | "histogram" | "summary" | "unknown" => {}
                        "gaugehistogram" | "info" | "stateset" => {
                            return Err(AdapterError::Unrepresentable("unsupported_metric_type"));
                        }
                        _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into()),
                    }
                    let fam = ensure_om_family(&mut families, name, profile.limits.max_series)?;
                    if fam.declared || fam.sampled {
                        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                    }
                    fam.metric_type = detail.to_owned();
                    fam.declared = true;
                    active_family = Some(name.to_owned());
                }
                "UNIT" => {
                    if !detail.is_empty()
                        && !detail
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'/' | b'-'))
                    {
                        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                    }
                    let fam = ensure_om_family(&mut families, name, profile.limits.max_series)?;
                    if fam.sampled {
                        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                    }
                    fam.unit = detail.to_owned();
                    active_family = Some(name.to_owned());
                }
                _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into()),
            }
            continue;
        }
        if raw_line.starts_with('#') {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }

        // Parse sample line: `<name>[{k="v",...}] <value> [<ts>] [# {exemplar...}]`
        let (metric_name, raw_labels, after_labels) = parse_om_metric_and_labels(raw_line)?;
        if !valid_metric_name(metric_name) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }

        // Reject exemplars (`# {trace_id=...}` -> `O23-1`)!
        if after_labels.contains('#') {
            return Err(AdapterError::Unrepresentable("exemplar_rejected"));
        }

        let tokens: Vec<&str> = after_labels.split_whitespace().collect();
        if tokens.is_empty() || tokens.len() > 2 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }

        let labels = normalize_metric_labels(raw_labels, &profile.limits, &mut report, false)?;

        // Determine metric type and unit from declared family if matching.
        let (raw_family_type, unit, is_created) = if let Some(ref fname) = active_family
            && let Some(fam) = families.get_mut(fname)
            && om_family_owns_metric(fam, metric_name)
        {
            fam.sampled = true;
            let created = fam.metric_type != "unknown"
                && fam.metric_type != "gauge"
                && metric_name == format!("{}_created", fam.name);
            (fam.metric_type.clone(), fam.unit.clone(), created)
        } else if let Some(fam) = families.get_mut(metric_name) {
            fam.sampled = true;
            (fam.metric_type.clone(), fam.unit.clone(), false)
        } else {
            ("unknown".to_owned(), String::new(), false)
        };

        // `_created` lines carry family start timestamps, not standalone metric samples (`inputs.md`).
        if is_created {
            let _created_ns = parse_om_timestamp_ns(tokens[0])?;
            let key = format!("{metric_name}\0{labels:?}");
            if !created_seen.insert(key) {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            if created_seen.len() > profile.limits.max_series {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            continue;
        }

        let val_bits = parse_om_float_bits(tokens[0])?;
        if raw_family_type == "counter" && f64::from_bits(val_bits).is_nan() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        let ts_ns = if tokens.len() == 2 {
            parse_om_timestamp_ns(tokens[1])?
        } else {
            default_ts
        };
        check_timestamp_range(ts_ns, profile)?;

        // `docs/queries/inputs.md`: `summary` maps to `"unknown"`.
        let metric_type = if raw_family_type == "summary" {
            "unknown".to_owned()
        } else {
            raw_family_type
        };

        let sample_kind = if val_bits == STALE_NAN_BITS {
            MetricSampleKind::Stale
        } else {
            MetricSampleKind::Float
        };
        let point = MetricPoint {
            name: metric_name.to_owned(),
            labels,
            sample_kind,
            value: Value::Float { bits: val_bits },
            unit,
            metric_type,
            exemplar_trace_id: None,
            exemplar_span_id: None,
        };
        let series_key = point.series_owner_key();
        series_seen.insert(series_key.clone());
        if series_seen.len() > profile.limits.max_series {
            return Err(Fault::from(Cause::TooLarge).into());
        }

        if let Some(&prev_bits) = sample_dedup.get(&(series_key.clone(), ts_ns)) {
            if prev_bits == val_bits {
                report.exact_duplicate_collapsed += 1;
                continue;
            }
            return Err(Fault::from(Cause::Conflict).into());
        }
        sample_dedup.insert((series_key, ts_ns), val_bits);

        let rec = WireRecord {
            id: assembler.next_record_id(ordinal),
            kind: Signal::Metric,
            observed_at_ns: ts_ns,
            resource: profile.resource.clone(),
            payload: WirePayload::Metric(point),
        };
        ordinal += 1;
        assembler.push(rec)?;
    }

    if !eof_seen {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }

    let batches = assembler.finish()?;
    Ok(OpenMetricsDecodeResult { batches, report })
}

fn om_family_owns_metric(fam: &OmFamily, metric: &str) -> bool {
    match fam.metric_type.as_str() {
        "counter" => {
            metric == format!("{}_total", fam.name) || metric == format!("{}_created", fam.name)
        }
        "histogram" => {
            metric == format!("{}_bucket", fam.name)
                || metric == format!("{}_count", fam.name)
                || metric == format!("{}_sum", fam.name)
                || metric == format!("{}_created", fam.name)
        }
        "summary" => {
            metric == fam.name
                || metric == format!("{}_count", fam.name)
                || metric == format!("{}_sum", fam.name)
                || metric == format!("{}_created", fam.name)
        }
        _ => metric == fam.name,
    }
}

fn parse_om_metric_and_labels(line: &str) -> Result<(&str, Vec<Label>, &str), AdapterError> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !matches!(bytes[i], b'{' | b' ' | b'\t') {
        i += 1;
    }
    let name = &line[..i];
    if name.is_empty() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    if i >= bytes.len() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    if bytes[i] != b'{' {
        return Ok((name, Vec::new(), &line[i..]));
    }
    // Parse `{k="v",...}`
    i += 1;
    let mut labels = Vec::new();
    loop {
        if i >= bytes.len() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
        if bytes[i] == b'}' {
            i += 1;
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() || i == key_start {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
        let key = line[key_start..i].to_owned();
        i += 1; // skip '='
        if i >= bytes.len() || bytes[i] != b'"' {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
        i += 1; // skip opening '"'
        let mut val = String::new();
        let mut closed = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                i += 1;
                closed = true;
                break;
            }
            if b == b'\\' {
                i += 1;
                if i >= bytes.len() {
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
                }
                match bytes[i] {
                    b'\\' => val.push('\\'),
                    b'"' => val.push('"'),
                    b'n' => val.push('\n'),
                    _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into()),
                }
                i += 1;
            } else {
                // Advance one UTF-8 char.
                let ch = line[i..]
                    .chars()
                    .next()
                    .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?;
                val.push(ch);
                i += ch.len_utf8();
            }
        }
        if !closed {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
        labels.push(Label {
            name: key,
            value: val,
        });
        if i >= bytes.len() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
        if bytes[i] == b',' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'}' {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
            }
        } else if bytes[i] != b'}' {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
    }
    if i >= bytes.len() || !matches!(bytes[i], b' ' | b'\t') {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    Ok((name, labels, &line[i..]))
}

fn parse_om_float_bits(s: &str) -> Result<u64, AdapterError> {
    match s {
        "NaN" | "+NaN" | "-NaN" => return Ok(f64::NAN.to_bits()),
        "Inf" | "+Inf" => return Ok(f64::INFINITY.to_bits()),
        "-Inf" => return Ok(f64::NEG_INFINITY.to_bits()),
        _ => {}
    }
    // Reject exact integers above 2^53 (including integers exceeding `i128::MAX`) that would
    // silently lose precision in `f64` (`docs/queries/inputs.md`).
    let unsigned_part = s.strip_prefix(['+', '-']).unwrap_or(s);
    if !unsigned_part.is_empty() && unsigned_part.bytes().all(|b| b.is_ascii_digit()) {
        match unsigned_part.parse::<u128>() {
            Ok(uv) if uv <= (1u128 << 53) => {}
            _ => return Err(AdapterError::Unrepresentable("integer_precision_loss")),
        }
    }
    let v: f64 = s
        .parse()
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    Ok(v.to_bits())
}

fn parse_om_timestamp_ns(s: &str) -> Result<i64, AdapterError> {
    if let Some((secs_s, frac_s)) = s.split_once('.') {
        if secs_s.is_empty()
            || frac_s.is_empty()
            || !secs_s.bytes().all(|b| b.is_ascii_digit())
            || !frac_s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        if frac_s.len() > 9 {
            return Err(AdapterError::Unrepresentable("sub_nanosecond_timestamp"));
        }
        let secs: i64 = secs_s
            .parse()
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let mut frac: i64 = frac_s
            .parse()
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        for _ in frac_s.len()..9 {
            frac = frac
                .checked_mul(10)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        }
        secs.checked_mul(1_000_000_000)
            .and_then(|ns| ns.checked_add(frac))
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)).into())
    } else {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        let secs: i64 = s
            .parse()
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        secs.checked_mul(1_000_000_000)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)).into())
    }
}

// ------------------------------------------------------------------------------------------------
// Adapter 2: Prometheus Remote-Write (Protobuf v1/v2 + Snappy + JSON DTO) (`D8-7`, `O23-1`, `O62-1`)
// ------------------------------------------------------------------------------------------------

/// Supported Prometheus remote-write wire encodings (`D8-7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteWriteEncoding {
    /// Snappy-block-compressed `prometheus.WriteRequest` (remote-write v1).
    ProtobufSnappyV1,
    /// Uncompressed `prometheus.WriteRequest` (remote-write v1).
    ProtobufRawV1,
    /// Snappy-block-compressed `io.prometheus.write.v2.Request` (remote-write v2).
    ProtobufSnappyV2,
    /// Uncompressed `io.prometheus.write.v2.Request` (remote-write v2).
    ProtobufRawV2,
    /// Closed typed JSON remote-write DTO.
    Json,
}

/// Decodes a bounded Prometheus remote-write request into slot-partitioned [`WireBatch`]es
/// (`D8-7`, `O23-1`, `O62-1`).
///
/// * Enforces `Signal::Metric` grant BEFORE reading a single byte from `input` (`O62-1`).
/// * Discards HELP metadata (counted in `AdapterReport::help_text_discarded`, `O23-1`).
/// * Rejects exemplars (`AdapterError::Unrepresentable("exemplar_rejected")`, `O23-1`).
/// * Bounds decoded output, metadata entries, series, samples, labels, and buckets (`O62-1`).
pub fn decode_remote_write<R: Read>(
    grant: &SourceGrant,
    encoding: RemoteWriteEncoding,
    input: R,
    profile: &AdapterProfile,
    clock: &dyn Clock,
) -> Result<OpenMetricsDecodeResult, AdapterError> {
    profile.limits.validate()?;
    grant.check_admission_allowed(clock)?;
    // Ungranted signal MUST be refused with 403 BEFORE reading body (`O62-1`).
    grant.check_signal_allowed(Signal::Metric)?;

    let wire = read_bounded(input, profile.limits.max_compressed_bytes)?;
    let plain = match encoding {
        RemoteWriteEncoding::ProtobufSnappyV1 | RemoteWriteEncoding::ProtobufSnappyV2 => {
            snappy_decode_bounded(&wire, profile.limits.max_decoded_bytes)?
        }
        RemoteWriteEncoding::ProtobufRawV1
        | RemoteWriteEncoding::ProtobufRawV2
        | RemoteWriteEncoding::Json => {
            if wire.len() > profile.limits.max_decoded_bytes {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            wire
        }
    };

    let format = match encoding {
        RemoteWriteEncoding::ProtobufSnappyV1 | RemoteWriteEncoding::ProtobufRawV1 => {
            "remote_write_v1"
        }
        RemoteWriteEncoding::ProtobufSnappyV2 | RemoteWriteEncoding::ProtobufRawV2 => {
            "remote_write_v2"
        }
        RemoteWriteEncoding::Json => "remote_write_json",
    };

    let mut report = AdapterReport::default();
    let mut assembler = SlotAssembler::new(format, grant, profile, &[], &plain);
    let mut ordinal = 0usize;
    let mut series_seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut sample_dedup: BTreeMap<(Vec<u8>, i64), Value> = BTreeMap::new();

    match encoding {
        RemoteWriteEncoding::ProtobufSnappyV1 | RemoteWriteEncoding::ProtobufRawV1 => {
            parse_rw_v1_proto(
                &plain,
                profile,
                &mut assembler,
                &mut report,
                &mut series_seen,
                &mut sample_dedup,
                &mut ordinal,
            )?;
        }
        RemoteWriteEncoding::ProtobufSnappyV2 | RemoteWriteEncoding::ProtobufRawV2 => {
            parse_rw_v2_proto(
                &plain,
                profile,
                &mut assembler,
                &mut report,
                &mut series_seen,
                &mut sample_dedup,
                &mut ordinal,
            )?;
        }
        RemoteWriteEncoding::Json => {
            parse_rw_json(
                &plain,
                profile,
                &mut assembler,
                &mut report,
                &mut series_seen,
                &mut sample_dedup,
                &mut ordinal,
            )?;
        }
    }

    let batches = assembler.finish()?;
    Ok(OpenMetricsDecodeResult { batches, report })
}

/// Full Prometheus remote-write decode + all-children pre-validation + admission (`D8-7`,
/// `O23-1`, `O62-1`).
#[allow(clippy::too_many_arguments)]
pub fn ingest_remote_write<R: Read, A: BatchAdmitter>(
    grant: &SourceGrant,
    encoding: RemoteWriteEncoding,
    input: R,
    profile: &AdapterProfile,
    prior_identities: &[ReceiptRequest],
    clock: &dyn Clock,
    admitter: &mut A,
    counters: &mut RejectionCounters,
) -> Result<(Vec<Receipt>, AdapterReport), AdapterError> {
    let decoded = decode_remote_write(grant, encoding, input, profile, clock)?;
    let receipts = admit_adapter_batches(
        grant,
        &decoded.batches,
        prior_identities,
        clock,
        admitter,
        counters,
    )?;
    Ok((receipts, decoded.report))
}

#[allow(clippy::too_many_arguments)]
fn emit_rw_sample(
    metric_name: &str,
    labels: Labels,
    value: Value,
    ts_ms: i64,
    unit: &str,
    metric_type: &str,
    profile: &AdapterProfile,
    assembler: &mut SlotAssembler<'_>,
    report: &mut AdapterReport,
    series_seen: &mut BTreeSet<Vec<u8>>,
    sample_dedup: &mut BTreeMap<(Vec<u8>, i64), Value>,
    ordinal: &mut usize,
) -> Result<(), AdapterError> {
    let ts_ns = ts_ms
        .checked_mul(1_000_000)
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    check_timestamp_range(ts_ns, profile)?;

    let sample_kind = match &value {
        Value::Float { bits } if *bits == STALE_NAN_BITS => MetricSampleKind::Stale,
        Value::Float { .. } => MetricSampleKind::Float,
        Value::Count(_) => MetricSampleKind::Count,
        Value::Histogram(h) => {
            h.validate()?;
            if h.is_float() {
                MetricSampleKind::FloatHistogram
            } else {
                MetricSampleKind::IntegerHistogram
            }
        }
    };
    let point = MetricPoint {
        name: metric_name.to_owned(),
        labels,
        sample_kind,
        value: value.clone(),
        unit: unit.to_owned(),
        metric_type: metric_type.to_owned(),
        exemplar_trace_id: None,
        exemplar_span_id: None,
    };
    let series_key = point.series_owner_key();
    series_seen.insert(series_key.clone());
    if series_seen.len() > profile.limits.max_series {
        return Err(Fault::from(Cause::TooLarge).into());
    }
    if let Some(prev) = sample_dedup.get(&(series_key.clone(), ts_ns)) {
        if prev == &value {
            report.exact_duplicate_collapsed += 1;
            return Ok(());
        }
        return Err(Fault::from(Cause::Conflict).into());
    }
    sample_dedup.insert((series_key, ts_ns), value);

    let rec = WireRecord {
        id: assembler.next_record_id(*ordinal),
        kind: Signal::Metric,
        observed_at_ns: ts_ns,
        resource: profile.resource.clone(),
        payload: WirePayload::Metric(point),
    };
    *ordinal += 1;
    assembler.push(rec)
}

fn split_metric_name_and_labels(
    raw_labels: Vec<Label>,
    limits: &AdapterLimits,
    report: &mut AdapterReport,
    reject_empty_values: bool,
) -> Result<(String, Labels), AdapterError> {
    let mut name: Option<String> = None;
    let mut rest = Vec::with_capacity(raw_labels.len());
    for l in raw_labels {
        if l.name == "__name__" {
            if name.is_some() || !valid_metric_name(&l.value) {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
            }
            name = Some(l.value);
        } else {
            rest.push(l);
        }
    }
    let metric_name = name.ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?;
    let clean = normalize_metric_labels(rest, limits, report, reject_empty_values)?;
    Ok((metric_name, clean))
}

// ---- Bounded Snappy block codec (pure safe Rust, zero external deps) ----

/// Decodes a Snappy block-compressed slice with strict anti-bomb limits (`O62-1`).
pub fn snappy_decode_bounded(
    src: &[u8],
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, AdapterError> {
    let bad = || AdapterError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    let (dlen_u64, n) = decode_varint(src).ok_or_else(bad)?;
    let dlen = usize::try_from(dlen_u64).map_err(|_| Fault::from(Cause::TooLarge))?;
    if dlen > max_decoded_bytes {
        return Err(Fault::from(Cause::TooLarge).into());
    }
    // Anti-bomb check: a copy element expands at most 64 bytes from 3 bytes (<= 22x).
    if dlen > src.len().saturating_mul(22) {
        return Err(bad());
    }
    let mut pos = n;
    let mut dst = Vec::with_capacity(dlen);
    while pos < src.len() {
        let tag = src[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                // Literal
                let mut len = usize::from(tag >> 2);
                if len >= 60 {
                    let extra = len - 59;
                    if pos + extra > src.len() {
                        return Err(bad());
                    }
                    len = 0;
                    for i in 0..extra {
                        len |= usize::from(src[pos + i]) << (8 * i);
                    }
                    pos += extra;
                }
                len = len.checked_add(1).ok_or_else(bad)?;
                if pos.checked_add(len).is_none_or(|end| end > src.len())
                    || dst.len().checked_add(len).is_none_or(|end| end > dlen)
                {
                    return Err(bad());
                }
                dst.extend_from_slice(&src[pos..pos + len]);
                pos += len;
            }
            tag_type => {
                let (len, offset) = match tag_type {
                    1 => {
                        if pos + 1 > src.len() {
                            return Err(bad());
                        }
                        let len = 4 + usize::from((tag >> 2) & 0x07);
                        let offset = (usize::from(tag >> 5) << 8) | usize::from(src[pos]);
                        pos += 1;
                        (len, offset)
                    }
                    2 => {
                        if pos + 2 > src.len() {
                            return Err(bad());
                        }
                        let len = 1 + usize::from(tag >> 2);
                        let offset = usize::from(u16::from_le_bytes([src[pos], src[pos + 1]]));
                        pos += 2;
                        (len, offset)
                    }
                    _ => {
                        if pos + 4 > src.len() {
                            return Err(bad());
                        }
                        let len = 1 + usize::from(tag >> 2);
                        let offset = u32::from_le_bytes([
                            src[pos],
                            src[pos + 1],
                            src[pos + 2],
                            src[pos + 3],
                        ]) as usize;
                        pos += 4;
                        (len, offset)
                    }
                };
                if offset == 0
                    || offset > dst.len()
                    || dst.len().checked_add(len).is_none_or(|end| end > dlen)
                {
                    return Err(bad());
                }
                for _ in 0..len {
                    let b = dst[dst.len() - offset];
                    dst.push(b);
                }
            }
        }
    }
    if dst.len() != dlen {
        return Err(bad());
    }
    Ok(dst)
}

/// Encodes `input` as a valid Snappy block (literal-only, useful for building test fixtures).
pub fn snappy_encode_literal(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 16);
    encode_varint(&mut out, input.len() as u64);
    let mut pos = 0usize;
    while pos < input.len() {
        let chunk_len = (input.len() - pos).min(65_536);
        let l = chunk_len - 1;
        if l < 60 {
            out.push((l as u8) << 2);
        } else if l <= 0xff {
            out.push(60 << 2);
            out.push(l as u8);
        } else {
            out.push(61 << 2);
            out.extend_from_slice(&(l as u16).to_le_bytes());
        }
        out.extend_from_slice(&input[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    out
}

fn decode_varint(src: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for (i, &b) in src.iter().enumerate() {
        if i >= 10 {
            return None;
        }
        // On the 10th byte (shift == 63), only bit 0 fits in u64; bits 1..=7 would overflow.
        if i == 9 && b > 1 {
            return None;
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
    }
    None
}

fn encode_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

// ---- Minimal strict Protobuf wire reader (rejects unknown fields & truncation) ----

struct PbField<'a> {
    num: u32,
    wire_type: u8,
    val: u64,
    bytes: &'a [u8],
}

fn pb_walk<'a>(
    mut buf: &'a [u8],
    mut f: impl FnMut(PbField<'a>) -> Result<(), AdapterError>,
) -> Result<(), AdapterError> {
    let bad = || AdapterError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    while !buf.is_empty() {
        let (tag, n) = decode_varint(buf).ok_or_else(bad)?;
        buf = &buf[n..];
        let num = u32::try_from(tag >> 3).map_err(|_| bad())?;
        let wire_type = (tag & 0x07) as u8;
        if num == 0 {
            return Err(bad());
        }
        let field = match wire_type {
            0 => {
                let (val, n) = decode_varint(buf).ok_or_else(bad)?;
                buf = &buf[n..];
                PbField {
                    num,
                    wire_type,
                    val,
                    bytes: &[],
                }
            }
            1 => {
                if buf.len() < 8 {
                    return Err(bad());
                }
                let val = u64::from_le_bytes(buf[..8].try_into().unwrap());
                buf = &buf[8..];
                PbField {
                    num,
                    wire_type,
                    val,
                    bytes: &[],
                }
            }
            2 => {
                let (len_u64, n) = decode_varint(buf).ok_or_else(bad)?;
                buf = &buf[n..];
                let len = usize::try_from(len_u64).map_err(|_| bad())?;
                if buf.len() < len {
                    return Err(bad());
                }
                let bytes = &buf[..len];
                buf = &buf[len..];
                PbField {
                    num,
                    wire_type,
                    val: 0,
                    bytes,
                }
            }
            5 => {
                if buf.len() < 4 {
                    return Err(bad());
                }
                let val = u64::from(u32::from_le_bytes(buf[..4].try_into().unwrap()));
                buf = &buf[4..];
                PbField {
                    num,
                    wire_type,
                    val,
                    bytes: &[],
                }
            }
            _ => return Err(bad()),
        };
        f(field)?;
    }
    Ok(())
}

fn lookup_v1_family_metadata(
    meta: &mut BTreeMap<String, (u64, String, String, bool)>,
    metric_name: &str,
) -> Option<(u64, String, String)> {
    if let Some(entry) = meta.get_mut(metric_name) {
        entry.3 = true;
        return Some((entry.0, entry.1.clone(), entry.2.clone()));
    }
    for suffix in ["_bucket", "_count", "_sum", "_total", "_created"] {
        if let Some(stem) = metric_name.strip_suffix(suffix)
            && !stem.is_empty()
            && let Some(entry) = meta.get_mut(stem)
        {
            entry.3 = true;
            return Some((entry.0, entry.1.clone(), entry.2.clone()));
        }
    }
    None
}

fn map_rw_metric_type(
    mtype_enum: u64,
    has_meta: bool,
    is_histogram: bool,
) -> Result<&'static str, AdapterError> {
    if !has_meta {
        return Ok(if is_histogram { "histogram" } else { "unknown" });
    }
    match mtype_enum {
        0 => Ok(if is_histogram { "histogram" } else { "unknown" }),
        1 => Ok("counter"),
        2 => Ok("gauge"),
        3 => Ok("histogram"),
        4 => {
            if is_histogram {
                Ok("histogram")
            } else {
                Err(AdapterError::Unrepresentable(
                    "gauge_histogram_float_series",
                ))
            }
        }
        5 => Ok("unknown"),
        _ => Err(AdapterError::Unrepresentable("metric_type")),
    }
}

fn parse_rw_v1_proto(
    plain: &[u8],
    profile: &AdapterProfile,
    assembler: &mut SlotAssembler<'_>,
    report: &mut AdapterReport,
    series_seen: &mut BTreeSet<Vec<u8>>,
    sample_dedup: &mut BTreeMap<(Vec<u8>, i64), Value>,
    ordinal: &mut usize,
) -> Result<(), AdapterError> {
    let bad = || AdapterError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    let mut metadata_count = 0usize;
    let mut series_count = 0usize;
    let mut sample_count = 0usize;
    // family -> (type_enum, help, unit, used)
    let mut metadata_by_family: BTreeMap<String, (u64, String, String, bool)> = BTreeMap::new();
    type RwSeriesEntry = (String, Labels, bool, Vec<(i64, Value)>);
    let mut raw_series: Vec<RwSeriesEntry> = Vec::new();

    pb_walk(plain, |field| match (field.num, field.wire_type) {
        (1, 2) => {
            // prometheus.TimeSeries
            series_count += 1;
            if series_count > profile.limits.max_series {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            let mut labels = Vec::new();
            let mut float_samples: Vec<(i64, Value)> = Vec::new();
            let mut hist_samples: Vec<(i64, Value)> = Vec::new();
            pb_walk(field.bytes, |tsf| match (tsf.num, tsf.wire_type) {
                (1, 2) => {
                    // Label { name=1, value=2 }
                    if labels.len() > profile.limits.max_labels {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    let mut name = String::new();
                    let mut value = String::new();
                    let mut seen_name = false;
                    let mut seen_val = false;
                    pb_walk(tsf.bytes, |lf| match (lf.num, lf.wire_type) {
                        (1, 2) if !seen_name => {
                            seen_name = true;
                            name = core::str::from_utf8(lf.bytes)
                                .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?
                                .to_owned();
                            Ok(())
                        }
                        (2, 2) if !seen_val => {
                            seen_val = true;
                            value = core::str::from_utf8(lf.bytes)
                                .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?
                                .to_owned();
                            Ok(())
                        }
                        _ => Err(bad()),
                    })?;
                    labels.push(Label { name, value });
                    Ok(())
                }
                (2, 2) => {
                    // Sample { value=1 (fixed64), timestamp=2 (int64 ms) }
                    sample_count += 1;
                    if sample_count > profile.limits.max_samples {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    let mut bits = 0u64;
                    let mut ts_ms = 0i64;
                    let mut seen_v = false;
                    let mut seen_t = false;
                    pb_walk(tsf.bytes, |sf| match (sf.num, sf.wire_type) {
                        (1, 1) if !seen_v => {
                            seen_v = true;
                            bits = sf.val;
                            Ok(())
                        }
                        (2, 0) if !seen_t => {
                            seen_t = true;
                            ts_ms = sf.val as i64;
                            Ok(())
                        }
                        _ => Err(bad()),
                    })?;
                    float_samples.push((ts_ms, Value::Float { bits }));
                    Ok(())
                }
                (3, 2) => {
                    // Exemplar -> REJECTED (`O23-1`)!
                    Err(AdapterError::Unrepresentable("exemplar_rejected"))
                }
                (4, 2) => {
                    // Native Histogram (prometheus.Histogram, v1 forbids custom_values field 16)
                    sample_count += 1;
                    if sample_count > profile.limits.max_samples {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    let (ts_ms, val) = parse_rw_proto_histogram(tsf.bytes, &profile.limits, false)?;
                    hist_samples.push((ts_ms, val));
                    Ok(())
                }
                _ => Err(bad()),
            })?;
            if !float_samples.is_empty() && !hist_samples.is_empty() {
                return Err(bad());
            }
            if float_samples.is_empty() && hist_samples.is_empty() {
                return Err(bad());
            }
            let is_hist = !hist_samples.is_empty();
            let samples = if is_hist { hist_samples } else { float_samples };
            let (metric_name, clean_labels) =
                split_metric_name_and_labels(labels, &profile.limits, report, true)?;
            raw_series.push((metric_name, clean_labels, is_hist, samples));
            Ok(())
        }
        (3, 2) => {
            // prometheus.MetricMetadata { type=1, metric_family_name=2, help=4, unit=5 }
            metadata_count += 1;
            if metadata_count > profile.limits.max_metadata_fields {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            let mut family = String::new();
            let mut mtype_enum = 0u64;
            let mut help = String::new();
            let mut unit = String::new();
            let mut seen_type = false;
            let mut seen_fam = false;
            pb_walk(field.bytes, |mf| match (mf.num, mf.wire_type) {
                (1, 0) if !seen_type => {
                    seen_type = true;
                    mtype_enum = mf.val;
                    Ok(())
                }
                (2, 2) if !seen_fam => {
                    seen_fam = true;
                    family = core::str::from_utf8(mf.bytes)
                        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?
                        .to_owned();
                    Ok(())
                }
                (4, 2) => {
                    help = core::str::from_utf8(mf.bytes)
                        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?
                        .to_owned();
                    Ok(())
                }
                (5, 2) => {
                    unit = core::str::from_utf8(mf.bytes)
                        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?
                        .to_owned();
                    Ok(())
                }
                _ => Err(bad()),
            })?;
            if family.is_empty() {
                return Err(bad());
            }
            if let Some(prev) = metadata_by_family.get(&family)
                && (prev.0 != mtype_enum || prev.1 != help || prev.2 != unit)
            {
                return Err(Fault::from(Cause::Conflict).into());
            }
            metadata_by_family.insert(family, (mtype_enum, help, unit, false));
            Ok(())
        }
        _ => Err(bad()),
    })?;

    for (metric_name, clean_labels, is_hist, samples) in raw_series {
        let (mtype, unit) = if let Some((mtype_enum, help, unit)) =
            lookup_v1_family_metadata(&mut metadata_by_family, &metric_name)
        {
            if !help.is_empty() {
                report.help_text_discarded += 1;
            }
            let mtype = map_rw_metric_type(mtype_enum, true, is_hist)?.to_owned();
            (mtype, unit)
        } else {
            (
                map_rw_metric_type(0, false, is_hist)?.to_owned(),
                String::new(),
            )
        };
        for (ts_ms, val) in samples {
            emit_rw_sample(
                &metric_name,
                clean_labels.clone(),
                val,
                ts_ms,
                &unit,
                &mtype,
                profile,
                assembler,
                report,
                series_seen,
                sample_dedup,
                ordinal,
            )?;
        }
    }
    for (_, (_, help, _, used)) in metadata_by_family {
        if !used {
            report.metadata_without_series += 1;
            if !help.is_empty() {
                report.help_text_discarded += 1;
            }
        }
    }
    Ok(())
}

fn parse_rw_v2_proto(
    plain: &[u8],
    profile: &AdapterProfile,
    assembler: &mut SlotAssembler<'_>,
    report: &mut AdapterReport,
    series_seen: &mut BTreeSet<Vec<u8>>,
    sample_dedup: &mut BTreeMap<(Vec<u8>, i64), Value>,
    ordinal: &mut usize,
) -> Result<(), AdapterError> {
    let bad = || AdapterError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    let max_symbols = profile
        .limits
        .max_series
        .saturating_mul(
            profile
                .limits
                .max_labels
                .saturating_mul(2)
                .saturating_add(2),
        )
        .saturating_add(1)
        .min(65_536);
    let mut symbols: Vec<String> = Vec::new();
    let mut ts_blobs: Vec<&[u8]> = Vec::new();
    let mut sample_count = 0usize;

    // `io.prometheus.write.v2.Request`:
    //   field 4: repeated string symbols
    //   field 5: repeated TimeSeries timeseries
    pb_walk(plain, |field| match (field.num, field.wire_type) {
        (4, 2) => {
            if symbols.len() >= max_symbols {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            let s = core::str::from_utf8(field.bytes)
                .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?
                .to_owned();
            symbols.push(s);
            Ok(())
        }
        (5, 2) => {
            if ts_blobs.len() >= profile.limits.max_series {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            ts_blobs.push(field.bytes);
            Ok(())
        }
        _ => Err(bad()),
    })?;

    // Per Remote-Write 2.0 specification, `symbols[0]` MUST be `""` when series are present.
    if !ts_blobs.is_empty() && symbols.first().is_none_or(|s| !s.is_empty()) {
        return Err(bad());
    }

    let max_label_refs = profile
        .limits
        .max_labels
        .saturating_mul(2)
        .saturating_add(2);

    for blob in ts_blobs {
        let mut label_refs: Vec<usize> = Vec::new();
        let mut float_samples: Vec<(i64, Value)> = Vec::new();
        let mut hist_samples: Vec<(i64, Value)> = Vec::new();
        let mut has_meta = false;
        let mut mtype_enum = 0u64;
        let mut help = String::new();
        let mut unit = String::new();

        // `io.prometheus.write.v2.TimeSeries`:
        //   field 1: repeated uint32 labels_refs (packed or unpacked)
        //   field 2: repeated Sample samples
        //   field 3: repeated Histogram histograms
        //   field 4: repeated Exemplar exemplars (rejected per `O23-1`)
        //   field 5: Metadata metadata { type=1, help_ref=3, unit_ref=4 }
        pb_walk(blob, |tsf| match (tsf.num, tsf.wire_type) {
            (1, 2) => {
                // Packed varint labels_refs (pairs of name_ref, val_ref)
                let mut rem = tsf.bytes;
                while !rem.is_empty() {
                    if label_refs.len() >= max_label_refs {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    let (v, n) = decode_varint(rem).ok_or_else(bad)?;
                    rem = &rem[n..];
                    label_refs.push(usize::try_from(v).map_err(|_| bad())?);
                }
                Ok(())
            }
            (1, 0) => {
                if label_refs.len() >= max_label_refs {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                label_refs.push(usize::try_from(tsf.val).map_err(|_| bad())?);
                Ok(())
            }
            (2, 2) => {
                // Sample { value=1 (fixed64), timestamp=2 (varint ms), start_timestamp=3 (varint ms) }
                sample_count += 1;
                if sample_count > profile.limits.max_samples {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                let mut bits = 0u64;
                let mut ts_ms = 0i64;
                let mut seen_v = false;
                let mut seen_t = false;
                let mut seen_s = false;
                pb_walk(tsf.bytes, |sf| match (sf.num, sf.wire_type) {
                    (1, 1) if !seen_v => {
                        seen_v = true;
                        bits = sf.val;
                        Ok(())
                    }
                    (2, 0) if !seen_t => {
                        seen_t = true;
                        ts_ms = sf.val as i64;
                        Ok(())
                    }
                    (3, 0) if !seen_s => {
                        seen_s = true;
                        let start_ms = sf.val as i64;
                        if start_ms != 0 {
                            let start_ns = start_ms.checked_mul(1_000_000).ok_or_else(bad)?;
                            check_timestamp_range(start_ns, profile)?;
                        }
                        Ok(())
                    }
                    _ => Err(bad()),
                })?;
                float_samples.push((ts_ms, Value::Float { bits }));
                Ok(())
            }
            (3, 2) => {
                // Native Histogram (v2 supports custom_values field 16 and start_timestamp field 17)
                sample_count += 1;
                if sample_count > profile.limits.max_samples {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                let (ts_ms, val) = parse_rw_proto_histogram(tsf.bytes, &profile.limits, true)?;
                hist_samples.push((ts_ms, val));
                Ok(())
            }
            (4, 2) => {
                // Exemplars -> REJECTED (`O23-1`)!
                Err(AdapterError::Unrepresentable("exemplar_rejected"))
            }
            (5, 2) => {
                // Metadata { type=1, help_ref=3, unit_ref=4 }
                if has_meta {
                    return Err(bad());
                }
                has_meta = true;
                pb_walk(tsf.bytes, |mf| match (mf.num, mf.wire_type) {
                    (1, 0) => {
                        mtype_enum = mf.val;
                        Ok(())
                    }
                    (3, 0) => {
                        let idx = usize::try_from(mf.val).map_err(|_| bad())?;
                        help = symbols.get(idx).ok_or_else(bad)?.clone();
                        Ok(())
                    }
                    (4, 0) => {
                        let idx = usize::try_from(mf.val).map_err(|_| bad())?;
                        unit = symbols.get(idx).ok_or_else(bad)?.clone();
                        Ok(())
                    }
                    _ => Err(bad()),
                })
            }
            _ => Err(bad()),
        })?;

        if !float_samples.is_empty() && !hist_samples.is_empty() {
            return Err(bad());
        }
        if float_samples.is_empty() && hist_samples.is_empty() {
            return Err(bad());
        }
        if !label_refs.len().is_multiple_of(2) {
            return Err(bad());
        }
        let mut raw_labels = Vec::with_capacity(label_refs.len() / 2);
        for pair in label_refs.as_chunks::<2>().0 {
            let name = symbols.get(pair[0]).ok_or_else(bad)?.clone();
            let value = symbols.get(pair[1]).ok_or_else(bad)?.clone();
            raw_labels.push(Label { name, value });
        }
        let (metric_name, clean_labels) =
            split_metric_name_and_labels(raw_labels, &profile.limits, report, true)?;
        if !help.is_empty() {
            report.help_text_discarded += 1;
        }
        let is_hist = !hist_samples.is_empty();
        let mtype = map_rw_metric_type(mtype_enum, has_meta, is_hist)?.to_owned();
        let samples = if is_hist { hist_samples } else { float_samples };
        for (ts_ms, val) in samples {
            emit_rw_sample(
                &metric_name,
                clean_labels.clone(),
                val,
                ts_ms,
                &unit,
                &mtype,
                profile,
                assembler,
                report,
                series_seen,
                sample_dedup,
                ordinal,
            )?;
        }
    }
    Ok(())
}

fn parse_rw_proto_histogram(
    bytes: &[u8],
    limits: &AdapterLimits,
    is_v2: bool,
) -> Result<(i64, Value), AdapterError> {
    let bad = || AdapterError::Fault(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    let mut has_count_int = false;
    let mut has_count_float = false;
    let mut has_zero_int = false;
    let mut has_zero_float = false;
    let mut count_int = 0u64;
    let mut count_float_bits = 0u64;
    let mut sum_bits = 0u64;
    let mut schema = 0i32;
    let mut zero_threshold_bits = 0u64;
    let mut zero_count_int = 0u64;
    let mut zero_count_float_bits = 0u64;
    let mut pos_spans = Vec::new();
    let mut neg_spans = Vec::new();
    let mut pos_deltas = Vec::new();
    let mut neg_deltas = Vec::new();
    let mut pos_counts = Vec::new();
    let mut neg_counts = Vec::new();
    let mut custom_bounds = Vec::new();
    let mut reset_hint = CounterResetHint::Unknown;
    let mut ts_ms = 0i64;
    let mut seen_single = [false; 18];

    let decode_zigzag_i64 = |v: u64| -> i64 { ((v >> 1) as i64) ^ (-((v & 1) as i64)) };
    let decode_zigzag_i32 = |v: u64| -> Result<i32, AdapterError> {
        let z = decode_zigzag_i64(v);
        i32::try_from(z).map_err(|_| bad())
    };

    pb_walk(bytes, |hf| {
        let num = hf.num as usize;
        let is_repeated = matches!(hf.num, 8 | 9 | 10 | 11 | 12 | 13 | 16);
        if num < seen_single.len() {
            if !is_repeated && seen_single[num] {
                return Err(bad());
            }
            seen_single[num] = true;
        }
        match (hf.num, hf.wire_type) {
            (1, 0) => {
                has_count_int = true;
                count_int = hf.val;
                Ok(())
            }
            (2, 1) => {
                has_count_float = true;
                count_float_bits = hf.val;
                Ok(())
            }
            (3, 1) => {
                sum_bits = hf.val;
                Ok(())
            }
            (4, 0) => {
                schema = decode_zigzag_i32(hf.val)?;
                Ok(())
            }
            (5, 1) => {
                zero_threshold_bits = hf.val;
                Ok(())
            }
            (6, 0) => {
                has_zero_int = true;
                zero_count_int = hf.val;
                Ok(())
            }
            (7, 1) => {
                has_zero_float = true;
                zero_count_float_bits = hf.val;
                Ok(())
            }
            (8, 2) | (11, 2) => {
                // negative_spans=8, positive_spans=11
                let target = if hf.num == 8 {
                    &mut neg_spans
                } else {
                    &mut pos_spans
                };
                if target.len() >= limits.max_buckets {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                let mut offset = 0i32;
                let mut length = 0u32;
                pb_walk(hf.bytes, |sf| match (sf.num, sf.wire_type) {
                    (1, 0) => {
                        offset = decode_zigzag_i32(sf.val)?;
                        Ok(())
                    }
                    (2, 0) => {
                        length = u32::try_from(sf.val).map_err(|_| bad())?;
                        Ok(())
                    }
                    _ => Err(bad()),
                })?;
                target.push(HistogramSpan { offset, length });
                Ok(())
            }
            (9, 0) | (12, 0) => {
                // Unpacked sint64 negative_deltas=9, positive_deltas=12
                let target = if hf.num == 9 {
                    &mut neg_deltas
                } else {
                    &mut pos_deltas
                };
                if target.len() >= limits.max_buckets {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                target.push(decode_zigzag_i64(hf.val));
                Ok(())
            }
            (9, 2) | (12, 2) => {
                // Packed sint64 negative_deltas=9, positive_deltas=12
                let target = if hf.num == 9 {
                    &mut neg_deltas
                } else {
                    &mut pos_deltas
                };
                let mut rem = hf.bytes;
                while !rem.is_empty() {
                    let (v, n) = decode_varint(rem).ok_or_else(bad)?;
                    rem = &rem[n..];
                    if target.len() >= limits.max_buckets {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    target.push(decode_zigzag_i64(v));
                }
                Ok(())
            }
            (10, 1) | (13, 1) => {
                // Unpacked double negative_counts=10, positive_counts=13
                let target = if hf.num == 10 {
                    &mut neg_counts
                } else {
                    &mut pos_counts
                };
                if target.len() >= limits.max_buckets {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                target.push(hf.val);
                Ok(())
            }
            (10, 2) | (13, 2) => {
                // Packed double negative_counts=10, positive_counts=13
                let target = if hf.num == 10 {
                    &mut neg_counts
                } else {
                    &mut pos_counts
                };
                if !hf.bytes.len().is_multiple_of(8) {
                    return Err(bad());
                }
                for chunk in hf.bytes.as_chunks::<8>().0 {
                    if target.len() >= limits.max_buckets {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    target.push(u64::from_le_bytes(*chunk));
                }
                Ok(())
            }
            (14, 0) => {
                reset_hint = match hf.val {
                    0 => CounterResetHint::Unknown,
                    1 => CounterResetHint::Reset,
                    2 => CounterResetHint::NotReset,
                    3 => CounterResetHint::Gauge,
                    _ => return Err(bad()),
                };
                Ok(())
            }
            (15, 0) => {
                ts_ms = hf.val as i64;
                Ok(())
            }
            (16, 1) => {
                // Unpacked custom_values (v2 only; rejected in v1 per `docs/queries/inputs.md`)
                if !is_v2 {
                    return Err(AdapterError::Unrepresentable("custom_buckets_in_v1"));
                }
                if custom_bounds.len() >= limits.max_buckets {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                custom_bounds.push(hf.val);
                Ok(())
            }
            (16, 2) => {
                // Packed custom_values (v2 only; rejected in v1 per `docs/queries/inputs.md`)
                if !is_v2 {
                    return Err(AdapterError::Unrepresentable("custom_buckets_in_v1"));
                }
                if !hf.bytes.len().is_multiple_of(8) {
                    return Err(bad());
                }
                for chunk in hf.bytes.as_chunks::<8>().0 {
                    if custom_bounds.len() >= limits.max_buckets {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    custom_bounds.push(u64::from_le_bytes(*chunk));
                }
                Ok(())
            }
            (17, 0) if is_v2 => {
                // v2 Histogram.start_timestamp (varint ms)
                Ok(())
            }
            _ => Err(bad()),
        }
    })?;

    // Reject missing or mixed integer/float count representation (`docs/queries/inputs.md`).
    if has_count_int == has_count_float {
        return Err(bad());
    }
    if has_count_int && (has_zero_float || !pos_counts.is_empty() || !neg_counts.is_empty()) {
        return Err(bad());
    }
    if has_count_float && (has_zero_int || !pos_deltas.is_empty() || !neg_deltas.is_empty()) {
        return Err(bad());
    }
    if !is_v2 && schema == sp_model::CUSTOM_BUCKETS_SCHEMA {
        return Err(AdapterError::Unrepresentable("custom_buckets_in_v1"));
    }

    // Stale native histogram marker becomes a stale float sample (`docs/queries/inputs.md`).
    let empty_buckets = pos_spans.is_empty()
        && neg_spans.is_empty()
        && pos_deltas.is_empty()
        && neg_deltas.is_empty()
        && pos_counts.is_empty()
        && neg_counts.is_empty();
    let raw_count = if has_count_float {
        count_float_bits
    } else {
        count_int
    };
    if sum_bits == STALE_NAN_BITS
        && empty_buckets
        && zero_threshold_bits == 0
        && schema == 0
        && raw_count == 0
    {
        return Ok((ts_ms, Value::stale_float()));
    }

    let flavor = if has_count_float {
        HistogramFlavor::Float {
            count_bits: count_float_bits,
            zero_count_bits: zero_count_float_bits,
            positive_buckets: pos_counts,
            negative_buckets: neg_counts,
        }
    } else {
        HistogramFlavor::Integer {
            count: count_int,
            zero_count: zero_count_int,
            positive_buckets: IntegerBuckets::Delta(pos_deltas),
            negative_buckets: IntegerBuckets::Delta(neg_deltas),
        }
    };
    let hist = NativeHistogram {
        schema,
        zero_threshold_bits,
        sum_bits,
        reset_hint,
        positive_spans: pos_spans,
        negative_spans: neg_spans,
        custom_bounds_bits: custom_bounds,
        stale: sum_bits == STALE_NAN_BITS,
        flavor,
    };
    hist.validate()?;
    Ok((ts_ms, Value::Histogram(Box::new(hist))))
}

fn parse_rw_json(
    plain: &[u8],
    profile: &AdapterProfile,
    assembler: &mut SlotAssembler<'_>,
    report: &mut AdapterReport,
    series_seen: &mut BTreeSet<Vec<u8>>,
    sample_dedup: &mut BTreeMap<(Vec<u8>, i64), Value>,
    ordinal: &mut usize,
) -> Result<(), AdapterError> {
    validate(plain)?;
    let val: serde_json::Value = serde_json::from_slice(plain)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    let obj = val
        .as_object()
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    for k in obj.keys() {
        if k != "timeseries" && k != "metadata" {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
    }
    let mut meta_map: BTreeMap<String, (String, String)> = BTreeMap::new();
    if let Some(meta_arr) = obj.get("metadata") {
        let arr = meta_arr
            .as_array()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        if arr.len() > profile.limits.max_metadata_fields {
            return Err(Fault::from(Cause::TooLarge).into());
        }
        for item in arr {
            let m = item
                .as_object()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            for k in m.keys() {
                if !matches!(k.as_str(), "metric_family_name" | "type" | "help" | "unit") {
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                }
            }
            let fam = m
                .get("metric_family_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            let mtype = m
                .get("type")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let unit = m
                .get("unit")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned();
            if let Some(help) = m.get("help").and_then(serde_json::Value::as_str)
                && !help.is_empty()
            {
                report.help_text_discarded += 1;
            }
            if !fam.is_empty() {
                meta_map.insert(fam, (mtype, unit));
            }
        }
    }
    if let Some(ts_arr) = obj.get("timeseries") {
        let arr = ts_arr
            .as_array()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        for item in arr {
            let ts_obj = item
                .as_object()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            for k in ts_obj.keys() {
                if !matches!(k.as_str(), "labels" | "samples" | "exemplars") {
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                }
            }
            if let Some(ex) = ts_obj.get("exemplars")
                && ex.as_array().is_some_and(|a| !a.is_empty())
            {
                return Err(AdapterError::Unrepresentable("exemplar_rejected"));
            }
            let lbl_arr = ts_obj
                .get("labels")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?;
            let mut raw_labels = Vec::with_capacity(lbl_arr.len());
            for l in lbl_arr {
                let lm = l
                    .as_object()
                    .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?;
                let name = lm
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?
                    .to_owned();
                let value = lm
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?
                    .to_owned();
                raw_labels.push(Label { name, value });
            }
            let (metric_name, clean_labels) =
                split_metric_name_and_labels(raw_labels, &profile.limits, report, true)?;
            let (mtype, unit) = meta_map
                .get(&metric_name)
                .cloned()
                .unwrap_or_else(|| ("unknown".to_owned(), String::new()));

            let samples_arr = ts_obj
                .get("samples")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            for s in samples_arr {
                let sm = s
                    .as_object()
                    .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let v = sm
                    .get("value")
                    .and_then(serde_json::Value::as_f64)
                    .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
                let ts_ms = sm
                    .get("timestamp_ms")
                    .and_then(serde_json::Value::as_i64)
                    .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
                emit_rw_sample(
                    &metric_name,
                    clean_labels.clone(),
                    Value::from_f64(v),
                    ts_ms,
                    &unit,
                    &mtype,
                    profile,
                    assembler,
                    report,
                    series_seen,
                    sample_dedup,
                    ordinal,
                )?;
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Adapter 3: Loki Push Adapter (JSON / Gzip JSON) (`D8-7`, `O23-1`, `O62-1`)
// ------------------------------------------------------------------------------------------------

/// Supported Loki push wire encodings (`D8-7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LokiEncoding {
    Json,
    JsonGzip,
}

/// Template & structured-metadata mapping for Loki push entries (`D8-7`, `O62-1`).
///
/// The adapter never bypasses the source's `structured` template or `restricted_raw` policy:
/// every emitted `LogRecord` is validated by [`normalize_wire_batch`] before admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LokiMapping {
    pub template_id: Id,
    pub template_revision: u64,
    pub line_field: String,
    pub severity: String,
    pub allowed_metadata_fields: BTreeSet<String>,
}

/// Decodes a bounded Loki push request into slot-partitioned `LogRecord` [`WireBatch`]es
/// (`D8-7`, `O62-1`).
///
/// * Enforces `Signal::Log` grant BEFORE reading body (`O62-1`).
/// * Enforces `allowed_metadata_fields.len() <= limits.max_metadata_fields` (hard cap 64, `O62-1`).
/// * Rejects duplicate keys, unknown fields, empty streams/values, undeclared metadata, and
///   oversized decoded/expanded output (`O62-1`).
pub fn decode_loki_push<R: Read>(
    grant: &SourceGrant,
    encoding: LokiEncoding,
    mapping: &LokiMapping,
    input: R,
    profile: &AdapterProfile,
    clock: &dyn Clock,
) -> Result<OpenMetricsDecodeResult, AdapterError> {
    profile.limits.validate()?;
    if mapping.template_revision == 0
        || mapping.line_field.is_empty()
        || mapping.severity.is_empty()
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    if mapping.allowed_metadata_fields.len() > profile.limits.max_metadata_fields {
        return Err(Fault::from(Cause::TooLarge).into());
    }
    grant.check_admission_allowed(clock)?;
    // Ungranted signal MUST be refused with 403 BEFORE reading body (`O62-1`).
    grant.check_signal_allowed(Signal::Log)?;

    let wire = read_bounded(input, profile.limits.max_compressed_bytes)?;
    let plain = match encoding {
        LokiEncoding::Json => {
            if wire.len() > profile.limits.max_decoded_bytes {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            wire
        }
        LokiEncoding::JsonGzip => decompress_gzip_bounded(
            &wire,
            profile.limits.max_compressed_bytes,
            profile.limits.max_decoded_bytes,
        )?,
    };

    validate(&plain)?;
    let val: serde_json::Value = serde_json::from_slice(&plain)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    let root = val
        .as_object()
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    if root.len() != 1 || !root.contains_key("streams") {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    let streams = root["streams"]
        .as_array()
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    if streams.is_empty() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    if streams.len() > profile.limits.max_streams {
        return Err(Fault::from(Cause::TooLarge).into());
    }

    let mut mapping_id = Vec::new();
    mapping_id.extend_from_slice(mapping.template_id.as_bytes());
    mapping_id.extend_from_slice(&mapping.template_revision.to_be_bytes());
    mapping_id.extend_from_slice(&(mapping.line_field.len() as u32).to_be_bytes());
    mapping_id.extend_from_slice(mapping.line_field.as_bytes());
    mapping_id.extend_from_slice(&(mapping.severity.len() as u32).to_be_bytes());
    mapping_id.extend_from_slice(mapping.severity.as_bytes());

    let mut report = AdapterReport::default();
    let mut assembler = SlotAssembler::new("loki_push", grant, profile, &mapping_id, &plain);
    let mut ordinal = 0usize;

    for stream_val in streams {
        let s_obj = stream_val
            .as_object()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        for k in s_obj.keys() {
            if k != "stream" && k != "values" {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
        }
        let lbl_map = s_obj
            .get("stream")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?;
        if lbl_map.is_empty() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
        }
        if lbl_map.len() > profile.limits.max_labels {
            return Err(Fault::from(Cause::TooLarge).into());
        }
        let mut raw_stream_labels = Vec::with_capacity(lbl_map.len());
        for (k, v) in lbl_map {
            let vs = v
                .as_str()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?;
            if vs.is_empty() || !valid_label_name(k, profile.limits.max_label_name_bytes) {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)).into());
            }
            if vs.len() > profile.limits.max_label_value_bytes {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            raw_stream_labels.push(Label {
                name: k.clone(),
                value: vs.to_owned(),
            });
        }
        let stream_labels = Labels::from_unsorted(raw_stream_labels)?;

        let values = s_obj
            .get("values")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        for entry in values {
            let tuple = entry
                .as_array()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            if tuple.len() < 2 || tuple.len() > 3 {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            let ts_str = tuple[0]
                .as_str()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            let line = tuple[1]
                .as_str()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            if line.len() > profile.limits.max_line_bytes {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            let ts_ns = parse_canonical_i64(ts_str)?;
            if ts_ns <= 0 {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            check_timestamp_range(ts_ns, profile)?;

            let mut md_labels = Vec::new();
            if tuple.len() == 3 {
                let md_map = tuple[2]
                    .as_object()
                    .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
                if md_map.len() > profile.limits.max_metadata_fields {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                for (mk, mv) in md_map {
                    if !mapping.allowed_metadata_fields.contains(mk) {
                        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                    }
                    let mvs = mv
                        .as_str()
                        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
                    if mvs.len() > profile.limits.max_label_value_bytes {
                        return Err(Fault::from(Cause::TooLarge).into());
                    }
                    md_labels.push(Label {
                        name: mk.clone(),
                        value: mvs.to_owned(),
                    });
                }
            }
            let metadata = Labels::from_unsorted(md_labels)?;
            let fields = Labels::new(vec![Label {
                name: mapping.line_field.clone(),
                value: line.to_owned(),
            }])?;
            let log_rec = LogRecord {
                timestamp_ns: ts_ns,
                severity: mapping.severity.clone(),
                template_id: mapping.template_id,
                template_revision: mapping.template_revision,
                fields,
                rendered_line: String::new(), // Rendered once at normalization (`P-ingest-6`)!
                stream_labels: stream_labels.clone(),
                metadata,
                source_class: grant.class,
                trace_id: None,
                span_id: None,
                run_id: None,
            };
            let rec = WireRecord {
                id: assembler.next_record_id(ordinal),
                kind: Signal::Log,
                observed_at_ns: ts_ns,
                resource: profile.resource.clone(),
                payload: WirePayload::Log(log_rec),
            };
            ordinal += 1;
            assembler.push(rec)?;
        }
    }

    let batches = assembler.finish()?;
    // Keep `report` mutable for future adapter diagnostics.
    let _ = &mut report;
    Ok(OpenMetricsDecodeResult { batches, report })
}

/// Full Loki push decode + all-children pre-validation + admission (`D8-7`, `O23-1`, `O62-1`).
#[allow(clippy::too_many_arguments)]
pub fn ingest_loki_push<R: Read, A: BatchAdmitter>(
    grant: &SourceGrant,
    encoding: LokiEncoding,
    mapping: &LokiMapping,
    input: R,
    profile: &AdapterProfile,
    prior_identities: &[ReceiptRequest],
    clock: &dyn Clock,
    admitter: &mut A,
    counters: &mut RejectionCounters,
) -> Result<(Vec<Receipt>, AdapterReport), AdapterError> {
    let decoded = decode_loki_push(grant, encoding, mapping, input, profile, clock)?;
    let receipts = admit_adapter_batches(
        grant,
        &decoded.batches,
        prior_identities,
        clock,
        admitter,
        counters,
    )?;
    Ok((receipts, decoded.report))
}

// ------------------------------------------------------------------------------------------------
// Adapter 4: Closed Condition Webhook Adapter (`D8-7`)
// ------------------------------------------------------------------------------------------------

/// Supported condition webhook schema version (`D8-7`).
pub const CONDITION_WEBHOOK_VERSION: u64 = 1;

const MAX_CONDITION_NAME_BYTES: usize = 128;

fn valid_condition_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CONDITION_NAME_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

fn derive_condition_epoch(org: Id, project: Id, source: Id, epoch_name: &str) -> u64 {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"sp-ingest/condition-epoch/v1");
    buf.extend_from_slice(org.as_bytes());
    buf.extend_from_slice(project.as_bytes());
    buf.extend_from_slice(source.as_bytes());
    buf.extend_from_slice(epoch_name.as_bytes());
    let digest = sha256(&buf);
    let val = u64::from_be_bytes(digest[..8].try_into().unwrap());
    if val == 0 { 1 } else { val }
}

/// Decodes a closed version-1 condition webhook JSON payload into slot-partitioned `Condition`
/// [`WireBatch`]es bound to the authenticated source credential (`D8-7`, `O62-1`).
///
/// * Enforces `Signal::Condition` grant BEFORE reading body (`O62-1`).
/// * Closed schema: `{"version":1,"events":[{"condition","epoch","sequence"?,"event_time_ns","status","severity","labels","links"?}]}`.
/// * Rejects unknown fields, duplicate keys, privacy-excluded labels, unsupported versions, and
///   free-text annotations.
pub fn decode_condition_webhook<R: Read>(
    grant: &SourceGrant,
    input: R,
    profile: &AdapterProfile,
    clock: &dyn Clock,
) -> Result<OpenMetricsDecodeResult, AdapterError> {
    profile.limits.validate()?;
    grant.check_admission_allowed(clock)?;
    // Ungranted signal MUST be refused with 403 BEFORE reading body (`O62-1`).
    grant.check_signal_allowed(Signal::Condition)?;

    let body = read_bounded(input, profile.limits.max_compressed_bytes)?;
    if body.len() > profile.limits.max_decoded_bytes {
        return Err(Fault::from(Cause::TooLarge).into());
    }
    validate(&body)?;
    let val: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    let root = val
        .as_object()
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    for k in root.keys() {
        if k != "version" && k != "events" {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
    }
    let version = match root.get("version") {
        Some(serde_json::Value::Number(n)) if n.is_u64() => n
            .as_u64()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?,
        _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into()),
    };
    if version != CONDITION_WEBHOOK_VERSION {
        return Err(AdapterError::Unrepresentable("schema_version"));
    }
    let events = root
        .get("events")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    if events.is_empty() {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }
    if events.len() > profile.limits.max_samples {
        return Err(Fault::from(Cause::TooLarge).into());
    }

    let mut report = AdapterReport::default();
    let mut assembler = SlotAssembler::new("condition_webhook", grant, profile, &[], &body);
    let mut seen_events: BTreeMap<(Id, u64, u64), Condition> = BTreeMap::new();

    const EVENT_KEYS: &[&str] = &[
        "condition",
        "epoch",
        "sequence",
        "event_time_ns",
        "status",
        "severity",
        "labels",
        "links",
    ];

    for (ordinal, ev_val) in events.iter().enumerate() {
        let ev = ev_val
            .as_object()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        for k in ev.keys() {
            if !EVENT_KEYS.contains(&k.as_str()) {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
        }
        let cond_name = ev
            .get("condition")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let epoch_name = ev
            .get("epoch")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        if !valid_condition_name(cond_name) || !valid_condition_name(epoch_name) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        let sequence = match ev.get("sequence") {
            None | Some(serde_json::Value::Null) => 0u64,
            Some(serde_json::Value::String(s)) => {
                let v = parse_canonical_u64(s)?;
                if v == 0 {
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                }
                v
            }
            Some(_) => return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into()),
        };
        let event_time_ns = parse_canonical_i64(
            ev.get("event_time_ns")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?,
        )?;
        check_timestamp_range(event_time_ns, profile)?;

        let status = ConditionStatus::parse(
            ev.get("status")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?,
        )?;
        let severity = ev
            .get("severity")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        if !matches!(severity, "info" | "warning" | "error" | "critical") {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }

        let lbl_map = ev
            .get("labels")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?;
        let mut raw_labels = Vec::with_capacity(lbl_map.len());
        for (k, v) in lbl_map {
            if is_disallowed_privacy_key(k) {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            let vs = v
                .as_str()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Labels)))?;
            raw_labels.push(Label {
                name: k.clone(),
                value: vs.to_owned(),
            });
        }
        let labels = normalize_metric_labels(raw_labels, &profile.limits, &mut report, true)?;

        // Optional C04 links: bounded list of distinct canonical 32-hex IDs.
        let mut trace_id = None;
        let mut error_id = None;
        let mut run_id = None;
        if let Some(links_val) = ev.get("links")
            && !links_val.is_null()
        {
            let arr = links_val
                .as_array()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            if arr.len() > 3 {
                return Err(Fault::from(Cause::TooLarge).into());
            }
            let mut seen_links = BTreeSet::new();
            for (li, lv) in arr.iter().enumerate() {
                let id = Id::from_str(
                    lv.as_str()
                        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Id)))?,
                )?;
                if !seen_links.insert(id) {
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                }
                match li {
                    0 => trace_id = Some(id),
                    1 => error_id = Some(id),
                    2 => run_id = Some(id),
                    _ => {}
                }
            }
        }

        // Bind derived condition ID and epoch to the authenticated `(org, project, source)`.
        let condition_id = derive_id(
            b"sp-ingest/condition-id/v1",
            &[
                grant.org.as_bytes(),
                grant.project.as_bytes(),
                grant.source.as_bytes(),
                cond_name.as_bytes(),
            ],
        );
        let epoch = derive_condition_epoch(grant.org, grant.project, grant.source, epoch_name);

        let cond = Condition {
            condition_id,
            epoch,
            sequence,
            event_time_ns,
            status,
            severity: severity.to_owned(),
            labels,
            trace_id,
            error_id,
            run_id,
        };

        // One `(condition, epoch, sequence)` is one event: identical repeat collapses, differing
        // content is a conflict rejecting the whole request before admission (`docs/queries/inputs.md`).
        if sequence > 0 {
            let key = (condition_id, epoch, sequence);
            if let Some(prev) = seen_events.get(&key) {
                if prev == &cond {
                    report.exact_duplicate_collapsed += 1;
                    continue;
                }
                return Err(Fault::from(Cause::Conflict).into());
            }
            seen_events.insert(key, cond.clone());
        }

        let rec = WireRecord {
            id: assembler.next_record_id(ordinal),
            kind: Signal::Condition,
            observed_at_ns: event_time_ns,
            resource: profile.resource.clone(),
            payload: WirePayload::Condition(cond),
        };
        assembler.push(rec)?;
    }

    let batches = assembler.finish()?;
    Ok(OpenMetricsDecodeResult { batches, report })
}

/// Full condition webhook decode + all-children pre-validation + admission (`D8-7`, `O62-1`).
#[allow(clippy::too_many_arguments)]
pub fn ingest_condition_webhook<R: Read, A: BatchAdmitter>(
    grant: &SourceGrant,
    input: R,
    profile: &AdapterProfile,
    prior_identities: &[ReceiptRequest],
    clock: &dyn Clock,
    admitter: &mut A,
    counters: &mut RejectionCounters,
) -> Result<(Vec<Receipt>, AdapterReport), AdapterError> {
    let decoded = decode_condition_webhook(grant, input, profile, clock)?;
    let receipts = admit_adapter_batches(
        grant,
        &decoded.batches,
        prior_identities,
        clock,
        admitter,
        counters,
    )?;
    Ok((receipts, decoded.report))
}
