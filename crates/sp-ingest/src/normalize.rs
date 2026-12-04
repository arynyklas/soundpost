// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Ingestion normalization, pre-normalization canonical hashing, privacy exclusions, closed
//! resource registry checks, template validation & once-only safe rendering, 64-slot owner
//! verification, and historical receipt lookup validation (`C03-1`, `C03-2`, `D5-1`, `D5-2`,
//! `D5-3`, `P-ingest-4`, `P-ingest-6`, `P-ingest-7`, `P-ingest-10`, `R15-1`, `R16-1`).
//!
//! Pure sans-IO core: wall time is injected via `&dyn sp_sim::Clock`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use sp_control::registry::SourceKind;
use sp_model::{
    BatchHash, Cause, Fault, Id, InvalidReason, Label, Labels, LogRecord, MAX_BATCH_BYTES,
    MAX_BODY, MAX_RECORDS, NormalizedBatch, Payload, QuotaConsumption, Receipt, Record, RouteSlot,
    Signal, SourceClass, WireBatch, WirePayload, WireReceipt, WireRecord, canonicalize,
    hash_canonical, parse_canonical_i64, parse_canonical_u64, parse_hash_hex, validate,
};
use sp_sim::Clock;
use sp_storage::receipt::ReceiptRequest;

use crate::policy::{RegisteredLogTemplate, SourceGrant, TemplateFieldType};

/// Nanoseconds in one 24-hour day.
pub const NANOS_PER_DAY: u64 = 86_400 * 1_000_000_000;

/// Fixed 7-day dedup receipt lifetime (ruling R-7, `ingestion-v1.md`).
pub const DEDUP_WINDOW_NS: u64 = 7 * NANOS_PER_DAY;

/// Bounded diagnostic rejection counters (`D5-1`, `C03-2`, `D5-4`).
///
/// Counters never store or echo rejected raw bytes, payloads, or credentials.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RejectionCounters {
    pub unknown_template: u64,
    pub unapproved_field_value: u64,
    pub privacy_exclusion: u64,
    pub mixed_payload: u64,
    pub unregistered_resource: u64,
    pub restricted_raw_denied: u64,
    pub mixed_slot: u64,
    pub ungranted_signal: u64,
    pub policy_stale: u64,
    pub unknown_external_stream: u64,
}

/// Safe route hint for a single record whose owner slot differs from the batch's `route_slot`
/// (`P-ingest-7`, `D6-10`). Contains ZERO raw telemetry, labels, or owner keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteSlotHint {
    pub record_index: usize,
    pub expected_slot: RouteSlot,
}

/// Terminal HTTP `422` error returned when a batch contains any record whose owner slot does not
/// match `declared_slot` (`P-ingest-7`, `D6-10`). Admits zero records and carries only safe route
/// hints (distinct slot numbers + record indices, zero raw telemetry).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MixedSlotError {
    pub declared_slot: RouteSlot,
    pub distinct_slots: Vec<RouteSlot>,
    pub hints: Vec<RouteSlotHint>,
}

impl MixedSlotError {
    /// Returns the canonical terminal non-retryable `Fault` (`Code::Invalid`, `route`, HTTP 422).
    pub fn to_fault(&self) -> Fault {
        Fault::from(Cause::Invalid(InvalidReason::Route))
    }
}

impl fmt::Display for MixedSlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "mixed route slots: declared={}, mismatched_records={}, distinct_slots={}",
            self.declared_slot.get(),
            self.hints.len(),
            self.distinct_slots.len()
        )
    }
}

impl std::error::Error for MixedSlotError {}

/// Error returned by ingestion normalization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NormalizeError {
    /// Standard typed protocol fault (bounded reason code, zero content).
    Fault(Fault),
    /// Mixed-slot batch rejected terminally before reservation (`P-ingest-7`, `D6-10`).
    MixedSlot(MixedSlotError),
    /// Request's `policy_revision` does not match the active fenced source policy (`O19-1`).
    PolicyStale { expected: u64, got: u64 },
}

impl NormalizeError {
    /// Converts any normalization failure into a bounded protocol [`Fault`].
    pub fn to_fault(&self) -> Fault {
        match self {
            NormalizeError::Fault(f) => *f,
            NormalizeError::MixedSlot(m) => m.to_fault(),
            NormalizeError::PolicyStale { .. } => Fault::from(Cause::Invalid(InvalidReason::Batch)),
        }
    }
}

impl From<Fault> for NormalizeError {
    fn from(f: Fault) -> NormalizeError {
        NormalizeError::Fault(f)
    }
}

impl fmt::Display for NormalizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NormalizeError::Fault(fault) => write!(f, "{fault}"),
            NormalizeError::MixedSlot(mixed) => write!(f, "{mixed}"),
            NormalizeError::PolicyStale { expected, got } => {
                write!(f, "policy_stale: expected revision {expected}, got {got}")
            }
        }
    }
}

impl std::error::Error for NormalizeError {}

/// A fully validated, normalized batch ready for `sp-control` quota reservation and then
/// `sp-storage`/`sp-replica` append (`C03-2`, `P-ingest-6`, `P-ingest-10`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedBatchDraft {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub producer: Id,
    pub slot: RouteSlot,
    pub batch: Id,
    /// Pre-normalization canonical SHA-256 hash of the received JSON document (`P-ingest-10`, R-12).
    pub hash: BatchHash,
    pub policy_epoch: u64,
    pub policy_hash: [u8; 32],
    pub source_class: u8,
    pub admitted_ns: u64,
    pub dedup_until_ns: u64,
    pub records: Vec<Record>,
    /// Number of unknown optional extension fields dropped during normalization (`C03-2`, R-45).
    pub dropped_extension_fields: usize,
}

impl NormalizedBatchDraft {
    /// Canonical admitted payload bytes to reserve in `sp-control`.
    pub fn canonical_admitted_bytes(&self) -> u64 {
        QuotaConsumption::for_records(self.batch, &self.records).admitted_bytes
    }

    /// Distinct canonical metric series present in this batch.
    pub fn distinct_metric_series(&self) -> u64 {
        QuotaConsumption::for_records(self.batch, &self.records).new_series_count
    }

    /// Attaches the durable `reservation_id` granted by `sp-control` and produces a validated
    /// [`sp_model::NormalizedBatch`] ready for `sp-storage`/`sp-replica` append.
    pub fn into_normalized_batch(self, reservation_id: Id) -> Result<NormalizedBatch, Fault> {
        let consumption = QuotaConsumption::for_records(reservation_id, &self.records);
        let batch = NormalizedBatch {
            org: self.org,
            project: self.project,
            source: self.source,
            producer: self.producer,
            slot: self.slot,
            batch: self.batch,
            hash: self.hash,
            policy_epoch: self.policy_epoch,
            policy_hash: self.policy_hash,
            source_class: self.source_class,
            consumption,
            admitted_ns: self.admitted_ns,
            dedup_until_ns: self.dedup_until_ns,
            records: self.records,
        };
        batch.validate()?;
        Ok(batch)
    }
}

// ------------------------------------------------------------------------------------------------
// Default Privacy Exclusions (`D5-3`, `R16-1`) & Cross-Signal Vocabulary Checking (`P-ingest-6`)
// ------------------------------------------------------------------------------------------------

/// Closed denylist of default privacy-excluded field/label names (`D5-3`, `R16-1`).
const DISALLOWED_PRIVACY_KEYS: &[&str] = &[
    // Bodies
    "body",
    "request_body",
    "response_body",
    "raw_body",
    "http_body",
    "payload_body",
    "req_body",
    "res_body",
    // Headers & cookies
    "headers",
    "request_headers",
    "response_headers",
    "cookie",
    "cookies",
    "set_cookie",
    "authorization",
    // URL query / fragment / raw URL
    "query",
    "query_string",
    "url_query",
    "fragment",
    "url_fragment",
    "raw_url",
    "full_url",
    // Credentials / secrets
    "password",
    "passwd",
    "secret",
    "secrets",
    "token",
    "api_key",
    "access_token",
    "refresh_token",
    "private_key",
    "credential",
    "credentials",
    "auth_header",
    // AI prompts / responses
    "prompt",
    "prompts",
    "ai_prompt",
    "ai_response",
    "llm_prompt",
    "llm_response",
    "completion",
    "model_response",
    "response",
    // SQL text & parameters
    "sql",
    "sql_text",
    "sql_query",
    "sql_params",
    "sql_parameters",
    "db_statement",
    "query_params",
    "bind_params",
    // Exception values, locals, heap, object values, console args, source context
    "exception_message",
    "exception_value",
    "error_message",
    "raw_message",
    "message",
    "locals",
    "local_vars",
    "globals",
    "heap",
    "heap_dump",
    "object_values",
    "objects",
    "console_args",
    "console_arguments",
    "source_context",
    "source_lines",
    "source_code",
    "stack_memory",
    "registers",
    "raw_dom",
    "dom_html",
    "inner_html",
    "outer_html",
    // Arbitrary attribute bags
    "attributes",
    "attrs",
    "extra",
    "extras",
    "arbitrary_attrs",
    "custom_attributes",
    "bag",
];

/// Returns `true` if `key` is a default privacy-excluded field/label name (`D5-3`, `R16-1`).
pub fn is_disallowed_privacy_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .map(|c| {
            if c == '-' || c == '.' || c == ' ' {
                '_'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    DISALLOWED_PRIVACY_KEYS.contains(&normalized.as_str())
}

const TOP_LEVEL_KEYS: &[&str] = &[
    "version",
    "project",
    "source",
    "producer",
    "id",
    "policy_revision",
    "route_slot",
    "records",
];

const RECORD_KEYS: &[&str] = &["id", "kind", "observed_at_ns", "resource", "payload"];

const RESOURCE_KEYS: &[&str] = &[
    "service_id",
    "environment_id",
    "build_id",
    "instance_pseudonym",
    "labels",
];

fn allowed_payload_keys(kind: Signal) -> &'static [&'static str] {
    match kind {
        Signal::Metric => &[
            "name",
            "labels",
            "sample_kind",
            "value",
            "unit",
            "type",
            "exemplar_trace_id",
            "exemplar_span_id",
        ],
        Signal::Log => &[
            "timestamp_ns",
            "severity",
            "template_id",
            "template_revision",
            "fields",
            "rendered_line",
            "stream_labels",
            "metadata",
            "source_class",
            "trace_id",
            "span_id",
            "run_id",
        ],
        Signal::Span => &[
            "trace_id",
            "span_id",
            "parent_span_id",
            "kind",
            "operation",
            "start",
            "end",
            "status",
            "dependency_alias",
            "links",
            "sample_probability",
            "sampled",
            "job_run_id",
            "replay_id",
            "profile_id",
        ],
        Signal::Error => &[
            "occurrence_id",
            "exception_class",
            "mechanism",
            "frames",
            "exception_graph",
            "template_id",
            "code",
            "build_id",
            "release_id",
            "handled",
            "fatal",
            "trace_id",
            "span_id",
            "replay_id",
            "profile_id",
            "run_id",
        ],
        Signal::JobAttempt => &[
            "job_id",
            "run_id",
            "attempt_id",
            "schedule_key",
            "ordinal",
            "producer_epoch",
            "producer_sequence",
            "state",
            "observed_at_ns",
            "terminal_at_ns",
            "cause_trace_id",
            "cause_error_id",
        ],
        Signal::ReplayChunk => &[
            "replay_id",
            "session_id",
            "recorder_version",
            "sequence",
            "previous_hash",
            "checkpoint_sequence",
            "checkpoint_hash",
            "clock",
            "nodes",
            "events",
            "loss",
            "gap",
            "capture_policy_revision",
        ],
        Signal::ProfileChunk => &[
            "profile_id",
            "process_id",
            "capability_id",
            "method",
            "units",
            "requested_interval_ns",
            "start_ns",
            "end_ns",
            "clock",
            "frames",
            "stacks",
            "samples",
            "intervals",
            "loss",
            "truncated",
            "native_domain",
            "policy_revision",
            "sequence",
            "complete",
            "native_capabilities",
            "native_loss",
        ],
        Signal::Capability => &[
            "runtime",
            "version",
            "build_id",
            "os",
            "arch",
            "signal",
            "method",
            "status",
            "reason_code",
            "frame_coverage",
            "thread_coverage",
            "clock_domain",
            "expires_ns",
            "acquisition_scope",
        ],
        Signal::Loss => &[
            "source",
            "producer",
            "producer_epoch",
            "start_ns",
            "end_ns",
            "signal",
            "reason",
            "count",
            "last_acked_cursor",
            "queue_limit_bytes",
            "queue_limit_records",
        ],
        Signal::Condition => &[
            "condition_id",
            "epoch",
            "sequence",
            "event_time_ns",
            "status",
            "severity",
            "labels",
            "trace_id",
            "error_id",
            "run_id",
        ],
    }
}

fn is_key_of_other_signal(kind: Signal, key: &str) -> bool {
    for other in Signal::ALL {
        if other != kind && allowed_payload_keys(other).contains(&key) {
            return true;
        }
    }
    false
}

/// Lossless strict JSON DOM preserving exact number tokens (`Number(String)`) so unknown optional
/// extensions carrying arbitrary-magnitude numbers (`> f64::MAX`, `1e400`, etc.) can be parsed and
/// dropped cleanly after `sp_model::hash_canonical` without ever passing through `f64`, while
/// declared number fields keep their exact wire token (`-0`, `1.0`, `1e0`) for `WireBatch::decode_json`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum StrictJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<StrictJson>),
    Object(BTreeMap<String, StrictJson>),
}

const STRICT_JSON_MAX_DEPTH: usize = 64;

impl StrictJson {
    fn parse(raw: &[u8]) -> Result<StrictJson, Fault> {
        let text = core::str::from_utf8(raw)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?;
        let mut p = StrictParser {
            text,
            bytes: raw,
            at: 0,
        };
        p.skip_space();
        let v = p.value(0)?;
        p.skip_space();
        if p.at != raw.len() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Json)));
        }
        Ok(v)
    }

    fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, StrictJson>> {
        match self {
            StrictJson::Object(m) => Some(m),
            _ => None,
        }
    }

    fn as_array_mut(&mut self) -> Option<&mut Vec<StrictJson>> {
        match self {
            StrictJson::Array(a) => Some(a),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            StrictJson::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_bytes(&mut out);
        out
    }

    fn write_bytes(&self, out: &mut Vec<u8>) {
        match self {
            StrictJson::Null => out.extend_from_slice(b"null"),
            StrictJson::Bool(true) => out.extend_from_slice(b"true"),
            StrictJson::Bool(false) => out.extend_from_slice(b"false"),
            StrictJson::Number(n) => out.extend_from_slice(n.as_bytes()),
            StrictJson::String(s) => write_json_string(out, s),
            StrictJson::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    item.write_bytes(out);
                }
                out.push(b']');
            }
            StrictJson::Object(map) => {
                out.push(b'{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_json_string(out, k);
                    out.push(b':');
                    v.write_bytes(out);
                }
                out.push(b'}');
            }
        }
    }
}

fn write_json_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if u32::from(c) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let n = u32::from(c);
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(n >> 4) as usize]);
                out.push(HEX[(n & 0xf) as usize]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

struct StrictParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
}

impl StrictParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<StrictJson, Fault> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => Ok(StrictJson::String(self.string()?)),
            Some(b't') => {
                self.literal(b"true")?;
                Ok(StrictJson::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(StrictJson::Bool(false))
            }
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(StrictJson::Null)
            }
            Some(b'-' | b'0'..=b'9') => Ok(StrictJson::Number(self.number()?)),
            _ => Err(Fault::from(Cause::Invalid(InvalidReason::Json))),
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), Fault> {
        if !self.bytes[self.at..].starts_with(word) {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Json)));
        }
        self.at += word.len();
        Ok(())
    }

    fn array(&mut self, depth: usize) -> Result<StrictJson, Fault> {
        if depth > STRICT_JSON_MAX_DEPTH {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Depth)));
        }
        self.at += 1;
        self.skip_space();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(StrictJson::Array(items));
        }
        loop {
            self.skip_space();
            items.push(self.value(depth)?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(StrictJson::Array(items));
                }
                _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Json))),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<StrictJson, Fault> {
        if depth > STRICT_JSON_MAX_DEPTH {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Depth)));
        }
        self.at += 1;
        self.skip_space();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(StrictJson::Object(map));
        }
        loop {
            self.skip_space();
            if self.peek() != Some(b'"') {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Json)));
            }
            let key = self.string()?;
            if map.contains_key(&key) {
                return Err(Fault::from(Cause::Invalid(InvalidReason::DuplicateKey)));
            }
            self.skip_space();
            if self.peek() != Some(b':') {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Json)));
            }
            self.at += 1;
            self.skip_space();
            let val = self.value(depth)?;
            map.insert(key, val);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(StrictJson::Object(map));
                }
                _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Json))),
            }
        }
    }

    fn string(&mut self) -> Result<String, Fault> {
        self.at += 1;
        let mut s = String::new();
        loop {
            let start = self.at;
            while let Some(c) = self.peek() {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.at += 1;
            }
            s.push_str(&self.text[start..self.at]);
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(s);
                }
                Some(b'\\') => {
                    self.at += 1;
                    s.push(self.escape()?);
                }
                _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Json))),
            }
        }
    }

    fn escape(&mut self) -> Result<char, Fault> {
        let c = self
            .peek()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        self.at += 1;
        Ok(match c {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex4()?;
                match first {
                    0xd800..=0xdbff => {
                        if self.bytes[self.at..].starts_with(b"\\u") {
                            self.at += 2;
                            let second = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&second) {
                                return Err(Fault::from(Cause::Invalid(InvalidReason::Surrogate)));
                            }
                            let code = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                            char::from_u32(code).ok_or_else(|| {
                                Fault::from(Cause::Invalid(InvalidReason::Surrogate))
                            })?
                        } else {
                            return Err(Fault::from(Cause::Invalid(InvalidReason::Surrogate)));
                        }
                    }
                    0xdc00..=0xdfff => {
                        return Err(Fault::from(Cause::Invalid(InvalidReason::Surrogate)));
                    }
                    _ => char::from_u32(first)
                        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?,
                }
            }
            _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Json))),
        })
    }

    fn hex4(&mut self) -> Result<u32, Fault> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        let mut n = 0u32;
        for &d in digits {
            let v = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                b'A'..=b'F' => d - b'A' + 10,
                _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Json))),
            };
            n = (n << 4) | u32::from(v);
        }
        self.at += 4;
        Ok(n)
    }

    fn number(&mut self) -> Result<String, Fault> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Json))),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.digits()?;
        }
        Ok(self.text[start..self.at].to_owned())
    }

    fn digits(&mut self) -> Result<(), Fault> {
        let from = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at == from {
            Err(Fault::from(Cause::Invalid(InvalidReason::Json)))
        } else {
            Ok(())
        }
    }
}

/// Checks for privacy-excluded keys anywhere inside a nested `StrictJson` value (`D5-3`, `R16-1`).
fn scan_strict_for_privacy_keys(val: &StrictJson) -> bool {
    match val {
        StrictJson::Object(map) => {
            for (k, v) in map {
                if is_disallowed_privacy_key(k) || scan_strict_for_privacy_keys(v) {
                    return true;
                }
            }
            false
        }
        StrictJson::Array(arr) => arr.iter().any(scan_strict_for_privacy_keys),
        _ => false,
    }
}

/// Strips unknown optional keys from `obj` against `allowed`, rejecting any privacy-excluded key
/// (in the stripped key or its nested value).
fn strip_unknown_keys(
    obj: &mut BTreeMap<String, StrictJson>,
    allowed: &[&str],
    counters: &mut RejectionCounters,
    dropped: &mut usize,
) -> Result<(), NormalizeError> {
    let unknown: Vec<String> = obj
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .cloned()
        .collect();
    for k in unknown {
        if is_disallowed_privacy_key(&k) {
            counters.privacy_exclusion += 1;
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        if let Some(v) = obj.remove(&k) {
            if scan_strict_for_privacy_keys(&v) {
                counters.privacy_exclusion += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            *dropped += 1;
        }
    }
    Ok(())
}

fn strip_nested_clock_stamp(
    val: &mut StrictJson,
    counters: &mut RejectionCounters,
    dropped: &mut usize,
) -> Result<(), NormalizeError> {
    if let Some(obj) = val.as_object_mut() {
        strip_unknown_keys(
            obj,
            &["wall_ns", "mono_ns", "domain", "uncertainty_ns"],
            counters,
            dropped,
        )?;
        if let Some(dom) = obj.get_mut("domain").and_then(StrictJson::as_object_mut) {
            strip_unknown_keys(dom, &["kind", "host", "boot", "runtime"], counters, dropped)?;
        }
    }
    Ok(())
}

fn strip_nested_object_array(
    val: &mut StrictJson,
    allowed: &[&str],
    counters: &mut RejectionCounters,
    dropped: &mut usize,
) -> Result<(), NormalizeError> {
    if let Some(arr) = val.as_array_mut() {
        for item in arr {
            if let Some(obj) = item.as_object_mut() {
                strip_unknown_keys(obj, allowed, counters, dropped)?;
            }
        }
    }
    Ok(())
}

fn strip_nested_payload_extensions(
    kind: Signal,
    payload_obj: &mut BTreeMap<String, StrictJson>,
    counters: &mut RejectionCounters,
    dropped: &mut usize,
) -> Result<(), NormalizeError> {
    match kind {
        Signal::Metric => {
            if let Some(v) = payload_obj.get_mut("labels") {
                strip_nested_object_array(v, &["name", "value"], counters, dropped)?;
            }
            if let Some(hv) = payload_obj
                .get_mut("value")
                .and_then(StrictJson::as_object_mut)
            {
                strip_unknown_keys(
                    hv,
                    &[
                        "flavor",
                        "schema",
                        "zero_threshold",
                        "sum",
                        "reset_hint",
                        "positive_spans",
                        "negative_spans",
                        "custom_bounds",
                        "stale",
                        "count",
                        "zero_count",
                        "positive_deltas",
                        "negative_deltas",
                        "positive_counts",
                        "negative_counts",
                        "positive_buckets",
                        "negative_buckets",
                    ],
                    counters,
                    dropped,
                )?;
                if let Some(s) = hv.get_mut("positive_spans") {
                    strip_nested_object_array(s, &["offset", "length"], counters, dropped)?;
                }
                if let Some(s) = hv.get_mut("negative_spans") {
                    strip_nested_object_array(s, &["offset", "length"], counters, dropped)?;
                }
            }
        }
        Signal::Log => {
            for k in ["fields", "stream_labels", "metadata"] {
                if let Some(v) = payload_obj.get_mut(k) {
                    strip_nested_object_array(v, &["name", "value"], counters, dropped)?;
                }
            }
        }
        Signal::Span => {
            if let Some(v) = payload_obj.get_mut("start") {
                strip_nested_clock_stamp(v, counters, dropped)?;
            }
            if let Some(v) = payload_obj.get_mut("end") {
                strip_nested_clock_stamp(v, counters, dropped)?;
            }
            if let Some(v) = payload_obj.get_mut("links") {
                strip_nested_object_array(v, &["trace_id", "span_id"], counters, dropped)?;
            }
        }
        Signal::Error => {
            if let Some(v) = payload_obj.get_mut("frames") {
                strip_nested_object_array(
                    v,
                    &[
                        "module_id",
                        "function",
                        "artifact_id",
                        "line",
                        "column",
                        "in_app",
                        "async",
                    ],
                    counters,
                    dropped,
                )?;
            }
            if let Some(eg) = payload_obj
                .get_mut("exception_graph")
                .and_then(StrictJson::as_object_mut)
            {
                strip_unknown_keys(eg, &["nodes", "edges", "reasons"], counters, dropped)?;
                if let Some(nodes) = eg.get_mut("nodes").and_then(StrictJson::as_array_mut) {
                    for n in nodes {
                        if let Some(no) = n.as_object_mut() {
                            strip_unknown_keys(
                                no,
                                &["id", "exception_class", "frames", "context_suppressed"],
                                counters,
                                dropped,
                            )?;
                            if let Some(f) = no.get_mut("frames") {
                                strip_nested_object_array(
                                    f,
                                    &[
                                        "module_id",
                                        "function",
                                        "artifact_id",
                                        "line",
                                        "column",
                                        "in_app",
                                        "async",
                                    ],
                                    counters,
                                    dropped,
                                )?;
                            }
                        }
                    }
                }
                if let Some(edges) = eg.get_mut("edges") {
                    strip_nested_object_array(
                        edges,
                        &["from", "to", "kind", "ordinal"],
                        counters,
                        dropped,
                    )?;
                }
            }
        }
        Signal::ReplayChunk => {
            if let Some(v) = payload_obj.get_mut("clock") {
                strip_nested_clock_stamp(v, counters, dropped)?;
            }
            if let Some(v) = payload_obj.get_mut("nodes") {
                strip_nested_object_array(
                    v,
                    &["id", "parent", "tag", "class", "text"],
                    counters,
                    dropped,
                )?;
            }
            if let Some(v) = payload_obj.get_mut("events") {
                strip_nested_object_array(
                    v,
                    &["at_ns", "kind", "target_node_id", "x", "y"],
                    counters,
                    dropped,
                )?;
            }
        }
        Signal::ProfileChunk => {
            if let Some(v) = payload_obj.get_mut("clock") {
                strip_nested_clock_stamp(v, counters, dropped)?;
            }
            if let Some(v) = payload_obj.get_mut("frames") {
                strip_nested_object_array(
                    v,
                    &["module_id", "function", "artifact_id", "offset", "reason"],
                    counters,
                    dropped,
                )?;
            }
            if let Some(v) = payload_obj.get_mut("stacks") {
                strip_nested_object_array(v, &["frames"], counters, dropped)?;
            }
            if let Some(samples) = payload_obj
                .get_mut("samples")
                .and_then(StrictJson::as_array_mut)
            {
                for s in samples {
                    if let Some(so) = s.as_object_mut() {
                        strip_unknown_keys(
                            so,
                            &["at_ns", "stack", "count", "thread", "native"],
                            counters,
                            dropped,
                        )?;
                        if let Some(nat) = so.get_mut("native").and_then(StrictJson::as_object_mut)
                        {
                            strip_unknown_keys(
                                nat,
                                &[
                                    "coverage",
                                    "method",
                                    "period",
                                    "requested_hz",
                                    "task",
                                    "throttle_event_id",
                                    "throttle_reason",
                                    "throttle_stream_id",
                                    "truncation",
                                    "unit",
                                ],
                                counters,
                                dropped,
                            )?;
                            if let Some(task) =
                                nat.get_mut("task").and_then(StrictJson::as_object_mut)
                            {
                                strip_unknown_keys(
                                    task,
                                    &[
                                        "boot_id",
                                        "generation",
                                        "pid_namespace",
                                        "process_start_ns",
                                        "tgid",
                                        "tid",
                                    ],
                                    counters,
                                    dropped,
                                )?;
                            }
                        }
                    }
                }
            }
            if let Some(v) = payload_obj.get_mut("intervals") {
                strip_nested_object_array(
                    v,
                    &["start_ns", "end_ns", "stack", "kind", "correction"],
                    counters,
                    dropped,
                )?;
            }
            if let Some(nd) = payload_obj
                .get_mut("native_domain")
                .and_then(StrictJson::as_object_mut)
            {
                strip_unknown_keys(nd, &["host_id", "boot_id"], counters, dropped)?;
            }
            if let Some(v) = payload_obj.get_mut("native_capabilities") {
                strip_nested_object_array(
                    v,
                    &[
                        "runtime",
                        "version",
                        "build_id",
                        "os",
                        "arch",
                        "signal",
                        "method",
                        "status",
                        "reason_code",
                        "frame_coverage",
                        "thread_coverage",
                        "clock_domain",
                        "expires_ns",
                        "acquisition_scope",
                    ],
                    counters,
                    dropped,
                )?;
            }
            if let Some(v) = payload_obj.get_mut("native_loss") {
                strip_nested_object_array(
                    v,
                    &[
                        "at_ns",
                        "count",
                        "cpu",
                        "reason",
                        "throttle_event_id",
                        "throttle_stream_id",
                    ],
                    counters,
                    dropped,
                )?;
            }
        }
        Signal::Capability => {
            if let Some(dom) = payload_obj
                .get_mut("clock_domain")
                .and_then(StrictJson::as_object_mut)
            {
                strip_unknown_keys(dom, &["kind", "host", "boot", "runtime"], counters, dropped)?;
            }
        }
        Signal::Loss => {
            if let Some(cur) = payload_obj
                .get_mut("last_acked_cursor")
                .and_then(StrictJson::as_object_mut)
            {
                strip_unknown_keys(cur, &["group", "index"], counters, dropped)?;
            }
        }
        Signal::Condition => {
            if let Some(v) = payload_obj.get_mut("labels") {
                strip_nested_object_array(v, &["name", "value"], counters, dropped)?;
            }
        }
        Signal::JobAttempt => {}
    }
    Ok(())
}

/// Strips unknown optional extension fields from a strictly-validated wire batch JSON tree while
/// rejecting disallowed privacy keys (`D5-3`, `R16-1`), cross-signal mixed payload tags
/// (`P-ingest-6`), unknown kinds (`C03-1`), and per-record > 256 KiB payloads (`P-ingest-6`).
fn sanitize_wire_json(
    raw_json: &[u8],
    counters: &mut RejectionCounters,
) -> Result<(Vec<u8>, usize), NormalizeError> {
    let mut root = StrictJson::parse(raw_json)?;
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;

    let mut dropped = 0usize;

    // 1. Check top-level keys: reject privacy keys, drop unknown optional extensions.
    strip_unknown_keys(root_obj, TOP_LEVEL_KEYS, counters, &mut dropped)?;

    // 2. Inspect records array: enforce record count and per-record 256 KiB cap BEFORE decoding.
    let records = root_obj
        .get_mut("records")
        .and_then(StrictJson::as_array_mut)
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    if records.is_empty() || records.len() > MAX_RECORDS {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
    }

    for rec in records.iter_mut() {
        // Measure canonical byte size of the received record against 256 KiB limit (`P-ingest-6`).
        let rec_bytes = rec.to_bytes();
        if rec_bytes.len() > MAX_BODY {
            return Err(Fault::from(Cause::TooLarge).into());
        }

        let rec_obj = rec
            .as_object_mut()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;

        // Strip unknown optional extensions on record envelope; reject privacy keys.
        strip_unknown_keys(rec_obj, RECORD_KEYS, counters, &mut dropped)?;

        // Validate closed kind enum (`C03-1`).
        let kind_str = rec_obj
            .get("kind")
            .and_then(StrictJson::as_str)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let kind = Signal::parse(kind_str)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;

        // Strip unknown optional extensions on resource; reject privacy keys.
        if let Some(res_obj) = rec_obj
            .get_mut("resource")
            .and_then(StrictJson::as_object_mut)
        {
            strip_unknown_keys(res_obj, RESOURCE_KEYS, counters, &mut dropped)?;
            if let Some(lbls) = res_obj.get_mut("labels") {
                strip_nested_object_array(lbls, &["name", "value"], counters, &mut dropped)?;
            }
        }

        // Inspect payload object: reject privacy keys & cross-signal mixed tags, drop unknown
        // optional extensions (`P-ingest-6`, `C03-1`, `C03-2`).
        let payload_obj = rec_obj
            .get_mut("payload")
            .and_then(StrictJson::as_object_mut)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;

        let allowed = allowed_payload_keys(kind);
        let payload_unknown: Vec<String> = payload_obj
            .keys()
            .filter(|k| !allowed.contains(&k.as_str()))
            .cloned()
            .collect();
        for k in payload_unknown {
            if is_disallowed_privacy_key(&k) {
                counters.privacy_exclusion += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            if is_key_of_other_signal(kind, &k) {
                counters.mixed_payload += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            if let Some(v) = payload_obj.remove(&k) {
                if scan_strict_for_privacy_keys(&v) {
                    counters.privacy_exclusion += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
                }
                dropped += 1;
            }
        }

        // Strip nested optional extensions inside known payload sub-structures while rejecting
        // privacy keys anywhere in the payload tree.
        strip_nested_payload_extensions(kind, payload_obj, counters, &mut dropped)?;

        for v in payload_obj.values() {
            if scan_strict_for_privacy_keys(v) {
                counters.privacy_exclusion += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
        }
    }

    Ok((root.to_bytes(), dropped))
}

// ------------------------------------------------------------------------------------------------
// Canonical Owner Keys (`P-ingest-7`, `ingestion-v1.md` §Fixed routing)
// ------------------------------------------------------------------------------------------------

/// Computes the canonical owner key bytes for `record` (`P-ingest-7`, `ingestion-v1.md`).
///
/// * `Metric`: canonical JSON of `name` + sorted `labels` (producer-independent).
/// * `Log`: canonical JSON of `stream_labels`.
/// * `Span` / `Error` / `JobAttempt` / `ReplayChunk` / `ProfileChunk` / `Condition`: 32-hex ID
///   bytes of `trace_id` / `occurrence_id` / `run_id` / `replay_id` / `profile_id` / `condition_id`.
/// * `Capability` / `Loss`: concatenated canonical `source` hex + `producer` hex + kind string.
pub fn record_owner_key(source: Id, producer: Id, record: &WireRecord) -> Result<Vec<u8>, Fault> {
    match &record.payload {
        WirePayload::Metric(m) => Ok(m.series_owner_key()),
        WirePayload::Log(l) => encode_canonical_labels(&l.stream_labels),
        WirePayload::Span(s) => Ok(s.trace_id.to_string().into_bytes()),
        WirePayload::Error(e) => Ok(e.occurrence_id.to_string().into_bytes()),
        WirePayload::JobAttempt(j) => Ok(j.run_id.to_string().into_bytes()),
        WirePayload::ReplayChunk(r) => Ok(r.replay_id.to_string().into_bytes()),
        WirePayload::ProfileChunk(p) => Ok(p.profile_id.to_string().into_bytes()),
        WirePayload::Capability(_) => Ok(format!("{source}{producer}capability").into_bytes()),
        WirePayload::Loss(_) => Ok(format!("{source}{producer}loss").into_bytes()),
        WirePayload::Condition(c) => Ok(c.condition_id.to_string().into_bytes()),
    }
}

/// Computes the 64-slot owner for `record` (`P-ingest-7`).
pub fn record_owner_slot(
    org: &Id,
    project: &Id,
    source: Id,
    producer: Id,
    record: &WireRecord,
) -> Result<RouteSlot, Fault> {
    let key = record_owner_key(source, producer, record)?;
    Ok(RouteSlot::owner(org, project, record.kind, &key))
}

fn encode_canonical_labels(labels: &Labels) -> Result<Vec<u8>, Fault> {
    let items: Vec<serde_json::Value> = labels
        .as_slice()
        .iter()
        .map(|l| {
            let mut m = serde_json::Map::new();
            m.insert("name".to_owned(), serde_json::Value::String(l.name.clone()));
            m.insert(
                "value".to_owned(),
                serde_json::Value::String(l.value.clone()),
            );
            serde_json::Value::Object(m)
        })
        .collect();
    let raw = serde_json::to_vec(&serde_json::Value::Array(items))
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Labels)))?;
    canonicalize(&raw)
}

// ------------------------------------------------------------------------------------------------
// Single-Pass Non-Recursive Safe Log Rendering (`D5-1`, `P-ingest-6`, `R15-1`)
// ------------------------------------------------------------------------------------------------

/// Maximum rendered log line size in bytes (16 KiB for structured, bounded by `max_bytes` for raw).
pub const MAX_RENDERED_LINE_BYTES: usize = 16 * 1024;

/// Validates `fields` against `template` and renders the safe log line ONCE in a single pass
/// without recursive placeholder interpolation (`P-ingest-6`, `D5-1`, `D5-2`, `R15-1`).
///
/// * Unknown fields not declared by `template` are dropped (privacy-excluded keys are rejected!).
/// * Replacement values are copied verbatim and NEVER re-scanned for `{...}` placeholders.
pub fn validate_and_render_log(
    grant: &SourceGrant,
    template: &RegisteredLogTemplate,
    incoming_fields: &Labels,
    counters: &mut RejectionCounters,
) -> Result<(Labels, String), Fault> {
    let mut validated: BTreeMap<String, String> = BTreeMap::new();
    let max_raw_bytes = grant
        .restricted_raw
        .as_ref()
        .map_or(0usize, |r| r.max_bytes as usize);

    for label in incoming_fields.as_slice() {
        if is_disallowed_privacy_key(&label.name) {
            counters.privacy_exclusion += 1;
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let Some(spec) = template.fields.get(&label.name) else {
            // Unknown optional field not in template: drop without storing (`C03-2`, `D5-1`).
            continue;
        };

        // Enforce field class vs source class (`D5-2`, `R15-1`).
        if spec.restricted_raw || spec.field_type == TemplateFieldType::RestrictedRaw {
            if grant.class != SourceClass::RestrictedRaw {
                counters.restricted_raw_denied += 1;
                return Err(Fault::from(Cause::Forbidden));
            }
            if label.value.len() > max_raw_bytes || label.value.len() > spec.max_bytes {
                counters.unapproved_field_value += 1;
                return Err(Fault::from(Cause::TooLarge));
            }
            validated.insert(label.name.clone(), label.value.clone());
            continue;
        }

        // Structured field bounds and typed validation (`D5-1`, `D5-3`).
        if label.value.len() > spec.max_bytes {
            counters.unapproved_field_value += 1;
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        match spec.field_type {
            TemplateFieldType::Enum => {
                if !spec.allowed_values.contains(&label.value) {
                    counters.unapproved_field_value += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            TemplateFieldType::String => {
                if !spec.allowed_values.is_empty() && !spec.allowed_values.contains(&label.value) {
                    counters.unapproved_field_value += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
                if contains_disallowed_url_components(&label.value) {
                    counters.privacy_exclusion += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            TemplateFieldType::Int => {
                if parse_canonical_i64(&label.value).is_err() {
                    counters.unapproved_field_value += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            TemplateFieldType::Uint => {
                if parse_canonical_u64(&label.value).is_err() {
                    counters.unapproved_field_value += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            TemplateFieldType::Bool => {
                if label.value != "true" && label.value != "false" {
                    counters.unapproved_field_value += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            TemplateFieldType::OriginAlias => {
                if !grant.approved_origin_aliases.contains(&label.value)
                    || contains_disallowed_url_components(&label.value)
                {
                    counters.privacy_exclusion += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            TemplateFieldType::PathTemplate => {
                if !grant.approved_path_templates.contains(&label.value)
                    || label.value.contains('?')
                    || label.value.contains('#')
                {
                    counters.privacy_exclusion += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            TemplateFieldType::RestrictedRaw => unreachable!(),
        }
        validated.insert(label.name.clone(), label.value.clone());
    }

    // Verify all required template fields are present.
    for (name, spec) in &template.fields {
        if spec.required && !validated.contains_key(name) {
            counters.unapproved_field_value += 1;
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }

    // Single-pass left-to-right rendering of `template.pattern` (NEVER recursively interpolates!).
    let rendered = render_pattern_once(&template.pattern, &validated, grant.class, max_raw_bytes)?;

    let clean_fields = Labels::new(
        validated
            .into_iter()
            .map(|(name, value)| Label { name, value })
            .collect(),
    )?;
    Ok((clean_fields, rendered))
}

fn render_pattern_once(
    pattern: &str,
    fields: &BTreeMap<String, String>,
    class: SourceClass,
    max_raw_bytes: usize,
) -> Result<String, Fault> {
    let max_line = if class == SourceClass::RestrictedRaw {
        MAX_RENDERED_LINE_BYTES.max(max_raw_bytes.saturating_add(4096))
    } else {
        MAX_RENDERED_LINE_BYTES
    };
    let mut out = String::with_capacity(pattern.len());
    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let Some(rel_end) = pattern[i + 1..].find('}') else {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
            };
            let placeholder = &pattern[i + 1..i + 1 + rel_end];
            if placeholder.is_empty() || placeholder.contains('{') {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            let val = fields
                .get(placeholder)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
            if out.len().saturating_add(val.len()) > max_line {
                return Err(Fault::from(Cause::TooLarge));
            }
            // Verbatim copy: replacement text is NEVER re-scanned.
            out.push_str(val);
            i += rel_end + 2;
        } else if bytes[i] == b'}' {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        } else {
            let next_brace = pattern[i..]
                .find(['{', '}'])
                .map_or(bytes.len(), |off| i + off);
            let chunk = &pattern[i..next_brace];
            if out.len().saturating_add(chunk.len()) > max_line {
                return Err(Fault::from(Cause::TooLarge));
            }
            out.push_str(chunk);
            i = next_brace;
        }
    }
    Ok(out)
}

fn contains_disallowed_url_components(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("ws://")
        || lower.contains("wss://")
        || lower.contains("ftp://")
}

/// Validates a label list against default privacy exclusions (`D5-3`, `R16-1`), registered origin
/// aliases & path templates, and optional `grant.approved_labels`.
fn validate_labels(
    grant: &SourceGrant,
    labels: &Labels,
    counters: &mut RejectionCounters,
) -> Result<(), Fault> {
    for label in labels.as_slice() {
        if is_disallowed_privacy_key(&label.name) {
            counters.privacy_exclusion += 1;
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        match label.name.as_str() {
            "origin" | "origin_alias" | "request_origin" => {
                if contains_disallowed_url_components(&label.value)
                    || (!grant.approved_origin_aliases.is_empty()
                        && !grant.approved_origin_aliases.contains(&label.value))
                {
                    counters.privacy_exclusion += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            "path" | "route" | "path_template" | "http_route" | "http_target" => {
                if label.value.contains('?')
                    || label.value.contains('#')
                    || contains_disallowed_url_components(&label.value)
                    || (!grant.approved_path_templates.is_empty()
                        && !grant.approved_path_templates.contains(&label.value))
                {
                    counters.privacy_exclusion += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            "url" => {
                // Raw `url` labels with query/fragment or full http(s) URLs are excluded (`D5-3`).
                if label.value.contains('?')
                    || label.value.contains('#')
                    || contains_disallowed_url_components(&label.value)
                {
                    counters.privacy_exclusion += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
            _ => {
                if contains_disallowed_url_components(&label.value) {
                    counters.privacy_exclusion += 1;
                    return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
                }
            }
        }
        if !grant.approved_labels.is_empty() {
            let Some(allowed_vals) = grant.approved_labels.get(&label.name) else {
                counters.unapproved_field_value += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)));
            };
            if !allowed_vals.is_empty() && !allowed_vals.contains(&label.value) {
                counters.unapproved_field_value += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Labels)));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Main Normalization Entrypoints (`C03-1`, `C03-2`, `P-ingest-4`, `P-ingest-6`, `P-ingest-7`, `P-ingest-10`)
// ------------------------------------------------------------------------------------------------

/// Normalizes a raw wire JSON batch (`POST /ingest/v1/batches`) into a [`NormalizedBatchDraft`].
///
/// Ordering guarantees:
/// 1. Enforces the 4 MiB expanded body cap before parsing (`P-ingest-6`).
/// 2. Computes the canonical pre-normalization [`BatchHash`] via [`sp_model::hash_canonical`] on
///    the received JSON bytes BEFORE dropping unknown optional extensions or normalizing defaults
///    such as `profile_chunk.complete: false` (`P-ingest-10`, R-12, R-45).
/// 3. Rejects privacy-excluded keys (`D5-3`, `R16-1`), cross-signal mixed payload tags (`P-ingest-6`),
///    and >256 KiB records, while stripping unknown optional extensions (`C03-2`).
/// 4. Decodes the closed 10-kind [`WireBatch`] strictly (`C03-1`, `P-ingest-4`).
/// 5. Runs [`normalize_wire_batch`] to verify credential-bound project/source, resource registry,
///    policy/template rules, single-pass safe log rendering, and 64-slot ownership BEFORE any
///    reservation (`P-ingest-7`, `D6-10`).
pub fn normalize_raw_batch(
    raw_json: &[u8],
    grant: &SourceGrant,
    clock: &dyn Clock,
    counters: &mut RejectionCounters,
) -> Result<NormalizedBatchDraft, NormalizeError> {
    if raw_json.len() > MAX_BATCH_BYTES {
        return Err(Fault::from(Cause::TooLarge).into());
    }
    // Pre-normalization canonical hash computed strictly on received JSON (`P-ingest-10`, R-12).
    let received_hash = hash_canonical(raw_json)?;

    // Sanitize unknown optional extensions while rejecting privacy-excluded and mixed-signal keys.
    let (cleaned_json, dropped_extensions) = sanitize_wire_json(raw_json, counters)?;

    // Strict closed-DTO decode (`C03-1`, `P-ingest-4`).
    let wire_batch = WireBatch::decode_json(&cleaned_json)?;

    let mut draft = normalize_wire_batch(&wire_batch, received_hash, grant, clock, counters)?;
    draft.dropped_extension_fields = dropped_extensions;
    Ok(draft)
}

/// Normalizes an already-decoded [`WireBatch`] with its pre-normalization [`BatchHash`] without
/// mutating caller-owned state (`C03-2`).
pub fn normalize_wire_batch(
    batch: &WireBatch,
    received_hash: BatchHash,
    grant: &SourceGrant,
    clock: &dyn Clock,
    counters: &mut RejectionCounters,
) -> Result<NormalizedBatchDraft, NormalizeError> {
    // 1. Re-validate source grant & active policy server-side (`D5-4`, `C03-2`).
    grant.check_admission_allowed(clock)?;

    // 2. Project & source come strictly from validated credential; body MUST match (`C03-1`).
    if batch.project != grant.project || batch.source != grant.source {
        return Err(Fault::from(Cause::Forbidden).into());
    }

    // 3. Policy revision must match active fenced source policy (`O19-1`).
    if batch.policy_revision != grant.policy_revision {
        counters.policy_stale += 1;
        return Err(NormalizeError::PolicyStale {
            expected: grant.policy_revision,
            got: batch.policy_revision,
        });
    }

    batch.validate()?;

    let admitted_ns = clock.now_wall().as_nanos();
    let dedup_until_ns = admitted_ns.saturating_add(DEDUP_WINDOW_NS);

    // 4. First pass: verify EVERY record's signal grant, resource registry, schema/template,
    //    and 64-slot ownership BEFORE reserving or admitting anything (`P-ingest-7`, `D6-10`).
    let mut normalized_records = Vec::with_capacity(batch.records.len());
    let mut distinct_slots = BTreeSet::new();
    let mut slot_hints = Vec::new();
    let mut total_bytes: usize = 0;

    for (idx, rec) in batch.records.iter().enumerate() {
        // Server re-validates signal permission (including replay enablement) regardless of client flag (`D5-4`).
        if let Err(f) = grant.check_signal_allowed(rec.kind) {
            counters.ungranted_signal += 1;
            return Err(f.into());
        }

        // Closed resource registry check (`P-ingest-5`).
        if !grant.resource_registry.contains_resource(
            rec.resource.service_id,
            rec.resource.environment_id,
            rec.resource.build_id,
            &rec.resource.instance_pseudonym,
        ) {
            counters.unregistered_resource += 1;
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
        }
        validate_labels(grant, &rec.resource.labels, counters)?;

        // Normalize payload by closed kind.
        let (owner_key, storage_payload) =
            normalize_record_payload(grant, batch.producer, rec, counters)?;

        // Check owner slot (`P-ingest-7`, `D6-10`).
        let expected_slot = RouteSlot::owner(&grant.org, &grant.project, rec.kind, &owner_key);
        distinct_slots.insert(expected_slot);
        if expected_slot != batch.route_slot {
            slot_hints.push(RouteSlotHint {
                record_index: idx,
                expected_slot,
            });
            continue;
        }

        // Compute per-record retention deadline from resolved org/project retention (`O21-1`).
        let retain_days = if grant.class == SourceClass::RestrictedRaw && rec.kind == Signal::Log {
            if grant.restricted_raw_retention_days == 0 || grant.restricted_raw_retention_days > 7 {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            grant.restricted_raw_retention_days
        } else {
            let days = grant.signal_retention_days[usize::from(rec.kind.code())];
            if days == 0 {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            days
        };
        let retain_until_ns =
            admitted_ns.saturating_add(u64::from(retain_days).saturating_mul(NANOS_PER_DAY));

        // Enforce canonical 256 KiB per-record and 4 MiB aggregate batch limits (`P-ingest-6`).
        let payload_len = match &storage_payload {
            Payload::Sample(sp_model::Value::Float { .. } | sp_model::Value::Count(_)) => 16,
            Payload::Sample(sp_model::Value::Histogram(h)) => {
                let len = h.encoded_len();
                if len > MAX_BODY {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                len
            }
            Payload::Body(body) => {
                if body.len() > MAX_BODY {
                    return Err(Fault::from(Cause::TooLarge).into());
                }
                body.len()
            }
        };
        total_bytes = total_bytes
            .saturating_add(owner_key.len())
            .saturating_add(payload_len);
        if total_bytes > MAX_BATCH_BYTES {
            return Err(Fault::from(Cause::TooLarge).into());
        }

        normalized_records.push(Record {
            kind: rec.kind,
            owner_key,
            time_ns: rec.observed_at_ns,
            admitted_ns,
            retain_until_ns,
            payload: storage_payload,
        });
    }

    // If ANY record belonged to a different slot, refuse the entire batch terminally (HTTP 422)
    // with safe route hints and ZERO records admitted (`P-ingest-7`, `D6-10`).
    if !slot_hints.is_empty() {
        counters.mixed_slot += 1;
        return Err(NormalizeError::MixedSlot(MixedSlotError {
            declared_slot: batch.route_slot,
            distinct_slots: distinct_slots.into_iter().collect(),
            hints: slot_hints,
        }));
    }

    Ok(NormalizedBatchDraft {
        org: grant.org,
        project: grant.project,
        source: grant.source,
        producer: batch.producer,
        slot: batch.route_slot,
        batch: batch.id,
        hash: received_hash,
        policy_epoch: grant.policy_epoch,
        policy_hash: grant.policy_hash,
        source_class: grant.class.code(),
        admitted_ns,
        dedup_until_ns,
        records: normalized_records,
        dropped_extension_fields: 0,
    })
}

fn normalize_record_payload(
    grant: &SourceGrant,
    producer: Id,
    rec: &WireRecord,
    counters: &mut RejectionCounters,
) -> Result<(Vec<u8>, Payload), NormalizeError> {
    let owner_key = record_owner_key(grant.source, producer, rec)?;
    match &rec.payload {
        WirePayload::Metric(m) => {
            m.validate()?;
            validate_labels(grant, &m.labels, counters)?;
            Ok((owner_key, Payload::Sample(m.value.clone())))
        }
        WirePayload::Log(log) => {
            log.validate()?;
            if log.source_class != grant.class {
                counters.restricted_raw_denied += 1;
                return Err(Fault::from(Cause::Forbidden).into());
            }
            if grant.class == SourceClass::RestrictedRaw && grant.kind == SourceKind::Browser {
                counters.restricted_raw_denied += 1;
                return Err(Fault::from(Cause::Forbidden).into());
            }
            validate_labels(grant, &log.stream_labels, counters)?;
            validate_labels(grant, &log.metadata, counters)?;

            // Look up immutable registered template revision (`D5-1`, `P-ingest-6`, `C03-2`).
            let Some(template) = grant
                .templates
                .get(&(log.template_id, log.template_revision))
            else {
                counters.unknown_template += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            };

            // Render safe log line ONCE at admission; caller-provided `rendered_line` is ignored!
            let (clean_fields, rendered_line) =
                validate_and_render_log(grant, template, &log.fields, counters)?;

            let normalized_log = LogRecord {
                timestamp_ns: log.timestamp_ns,
                severity: log.severity.clone(),
                template_id: log.template_id,
                template_revision: log.template_revision,
                fields: clean_fields,
                rendered_line,
                stream_labels: log.stream_labels.clone(),
                metadata: log.metadata.clone(),
                source_class: grant.class,
                trace_id: log.trace_id,
                span_id: log.span_id,
                run_id: log.run_id,
            };
            let body = encode_normalized_record_body(
                rec,
                WirePayload::Log(normalized_log),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
        WirePayload::Span(span) => {
            span.validate()?;
            if !grant.approved_operations.is_empty()
                && !grant.approved_operations.contains(&span.operation)
            {
                counters.unapproved_field_value += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            if let Some(ref dep) = span.dependency_alias
                && !grant.approved_dependencies.is_empty()
                && !grant.approved_dependencies.contains(dep)
            {
                counters.unapproved_field_value += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            let body = encode_normalized_record_body(
                rec,
                WirePayload::Span(span.clone()),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
        WirePayload::Error(err) => {
            err.validate()?;
            if let Some(ref code) = err.code
                && !grant.approved_error_codes.is_empty()
                && !grant.approved_error_codes.contains(code)
            {
                counters.unapproved_field_value += 1;
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)).into());
            }
            let body = encode_normalized_record_body(
                rec,
                WirePayload::Error(err.clone()),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
        WirePayload::JobAttempt(job) => {
            job.validate()?;
            let body = encode_normalized_record_body(
                rec,
                WirePayload::JobAttempt(job.clone()),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
        WirePayload::ReplayChunk(chunk) => {
            chunk.validate()?;
            let body = encode_normalized_record_body(
                rec,
                WirePayload::ReplayChunk(chunk.clone()),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
        WirePayload::ProfileChunk(chunk) => {
            chunk.validate()?;
            // `ingestion-v1.md` / `P-ingest-10` / R-12: TypeScript runtime profiles carrying
            // `complete: false` are hashed with it BEFORE normalization, and normalization clears
            // `complete: false` before persistence.
            let mut normalized = chunk.clone();
            if normalized.complete == Some(false) {
                normalized.complete = None;
            }
            let body = encode_normalized_record_body(
                rec,
                WirePayload::ProfileChunk(normalized),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
        WirePayload::Capability(cap) => {
            cap.validate()?;
            let body = encode_normalized_record_body(
                rec,
                WirePayload::Capability(cap.clone()),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
        WirePayload::Loss(loss) => {
            loss.validate()?;
            if loss.source != grant.source || loss.producer != producer {
                return Err(Fault::from(Cause::Forbidden).into());
            }
            let body = encode_normalized_record_body(
                rec,
                WirePayload::Loss(loss.clone()),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
        WirePayload::Condition(cond) => {
            cond.validate()?;
            validate_labels(grant, &cond.labels, counters)?;
            let body = encode_normalized_record_body(
                rec,
                WirePayload::Condition(cond.clone()),
                grant.project,
                grant.source,
                producer,
            )?;
            Ok((owner_key, Payload::Body(body)))
        }
    }
}

/// Encodes one normalized non-metric record as canonical deterministic JSON bytes using
/// `sp_model::WireBatch::encode_canonical_json` so every stored payload matches the exact C04 wire
/// schema without unknown optional extensions or caller-provided log lines.
fn encode_normalized_record_body(
    orig: &WireRecord,
    normalized_payload: WirePayload,
    project: Id,
    source: Id,
    producer: Id,
) -> Result<Vec<u8>, Fault> {
    let single = WireBatch {
        version: sp_model::WIRE_BATCH_VERSION,
        project,
        source,
        producer,
        id: orig.id,
        policy_revision: 1,
        route_slot: RouteSlot::new(0)?,
        records: vec![WireRecord {
            id: orig.id,
            kind: orig.kind,
            observed_at_ns: orig.observed_at_ns,
            resource: orig.resource.clone(),
            payload: normalized_payload,
        }],
    };
    let encoded_batch = single.encode_canonical_json()?;
    // Extract just the canonical `"records":[<rec>]` element so the stored body is the canonical
    // record itself (bounded <= 256 KiB).
    let val: serde_json::Value = serde_json::from_slice(&encoded_batch)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    let rec_val = val
        .get("records")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    let raw = serde_json::to_vec(rec_val)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    canonicalize(&raw)
}

// ------------------------------------------------------------------------------------------------
// Structured Pre-Buffer Filter & External Log Stream Policy Guard (`D5-1`, `D5-2`, `R15-1`, `R16-1`)
// ------------------------------------------------------------------------------------------------

/// Pre-buffer structured filter (`D5-1`, `R15-1`, `R16-1`): drops unknown non-privacy keys before
/// SDK buffering, rejects privacy-excluded keys and unknown templates, and counts rejections
/// without storing rejected raw bytes.
pub fn filter_structured_log_before_buffer(
    grant: &SourceGrant,
    template_id: Id,
    template_revision: u64,
    candidate_fields: &BTreeMap<String, String>,
    counters: &mut RejectionCounters,
) -> Result<(Labels, String), Fault> {
    let Some(template) = grant.templates.get(&(template_id, template_revision)) else {
        counters.unknown_template += 1;
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    };
    let mut kept = Vec::new();
    for (k, v) in candidate_fields {
        if is_disallowed_privacy_key(k) {
            counters.privacy_exclusion += 1;
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if template.fields.contains_key(k) {
            kept.push(Label {
                name: k.clone(),
                value: v.clone(),
            });
        }
        // Unknown non-privacy keys are dropped before buffering (`D5-1`).
    }
    let labels = Labels::from_unsorted(kept)?;
    validate_and_render_log(grant, template, &labels, counters)
}

/// Kind of external host log acquisition stream (`D5-2`, `R15-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalLogStreamKind {
    Syslog,
    Journal,
    File,
}

/// Validates whether an external host log stream (syslog, journal, or file) may be accepted
/// (`D5-2`, `R15-1`).
///
/// Unknown streams (those not present in `approved_stream_names` or lacking an active
/// `restricted_raw` policy when requesting raw text) are NEVER silently accepted as safe text.
pub fn validate_external_log_stream(
    grant: &SourceGrant,
    _kind: ExternalLogStreamKind,
    stream_name: &str,
    approved_stream_names: &BTreeSet<String>,
    requests_raw_text: bool,
    clock: &dyn Clock,
    counters: &mut RejectionCounters,
) -> Result<(), Fault> {
    if stream_name.is_empty() || !approved_stream_names.contains(stream_name) {
        counters.unknown_external_stream += 1;
        return Err(Fault::from(Cause::Forbidden));
    }
    if requests_raw_text {
        if grant.class != SourceClass::RestrictedRaw || grant.kind == SourceKind::Browser {
            counters.restricted_raw_denied += 1;
            return Err(Fault::from(Cause::Forbidden));
        }
        let Some(ref raw_policy) = grant.restricted_raw else {
            counters.restricted_raw_denied += 1;
            return Err(Fault::from(Cause::Forbidden));
        };
        raw_policy.validate_active(clock).inspect_err(|_| {
            counters.restricted_raw_denied += 1;
        })?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// Historical Receipt Lookup Validation (`POST /ingest/v1/receipts`, `C03`, `P-ingest-10`)
// ------------------------------------------------------------------------------------------------

/// Maximum wire size for `POST /ingest/v1/receipts` JSON body (4 KiB).
pub const MAX_RECEIPT_LOOKUP_BYTES: usize = 4096;

/// Validated source credential ownership for `POST /ingest/v1/receipts` (`C03`, `ingestion-v1.md`).
///
/// Checked independently of new-admission capture policy (a still-authorized source may look up
/// its historical receipt even after a restrictive policy, data expiry, or historical deletion).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptLookupAuth {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub credential_active: bool,
    pub scope_retired: bool,
}

/// Decoded wire request for `POST /ingest/v1/receipts` (`C03`, `ingestion-v1.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiptLookupRequest {
    pub source: Id,
    pub producer: Id,
    pub route_slot: RouteSlot,
    pub batch_id: Id,
    pub original_hash: BatchHash,
}

impl ReceiptLookupRequest {
    /// Strictly decodes `POST /ingest/v1/receipts` JSON bytes without running normalization,
    /// reservation, or append.
    pub fn decode_json(raw: &[u8]) -> Result<ReceiptLookupRequest, Fault> {
        if raw.len() > MAX_RECEIPT_LOOKUP_BYTES {
            return Err(Fault::from(Cause::TooLarge));
        }
        validate(raw)?;
        let val: serde_json::Value = serde_json::from_slice(raw)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        let obj = val
            .as_object()
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        const ALLOWED: [&str; 5] = [
            "source",
            "producer",
            "route_slot",
            "batch_id",
            "original_hash",
        ];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
            }
        }
        if obj.len() != ALLOWED.len() {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        let req_id = |k: &str| -> Result<Id, Fault> {
            let s = obj
                .get(k)
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
            Id::from_str(s)
        };
        let slot_u64 = match obj.get("route_slot") {
            Some(serde_json::Value::Number(n)) if n.is_u64() => n
                .as_u64()
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Route)))?,
            _ => return Err(Fault::from(Cause::Invalid(InvalidReason::Route))),
        };
        let slot_u16 = u16::try_from(slot_u64)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Route)))?;
        let route_slot = RouteSlot::new(slot_u16)?;
        let hash_str = obj
            .get("original_hash")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        let hash_bytes = parse_hash_hex(hash_str)?;

        Ok(ReceiptLookupRequest {
            source: req_id("source")?,
            producer: req_id("producer")?,
            route_slot,
            batch_id: req_id("batch_id")?,
            original_hash: BatchHash::from_stored(hash_bytes),
        })
    }

    /// Authorizes `self` against `auth` and converts it into a storage [`ReceiptRequest`] without
    /// normalizing, reserving, or appending.
    ///
    /// Invalid/revoked credentials, retired scopes, or foreign source IDs return content-free
    /// `Code::Forbidden` (HTTP 403).
    pub fn authorize(&self, auth: &ReceiptLookupAuth) -> Result<ReceiptRequest, Fault> {
        if !auth.credential_active || auth.scope_retired || self.source != auth.source {
            return Err(Fault::from(Cause::Forbidden));
        }
        Ok(ReceiptRequest {
            project: auth.project,
            source: auth.source,
            producer: self.producer,
            slot: self.route_slot,
            batch: self.batch_id,
            original_hash: self.original_hash,
        })
    }
}

/// Narrow historical receipt lookup seam consumed by [`lookup_historical_receipt`].
pub trait HistoricalReceiptStore {
    fn get_receipt(&self, org: Id, req: &ReceiptRequest) -> Result<Option<Receipt>, Fault>;
}

/// Executes `POST /ingest/v1/receipts`: validates request, authorizes current credential ownership
/// independently of capture policy, checks hash match (`Conflict` on mismatch), and returns the
/// original unchanged receipt marked `historical: true` (`C03`, `P-ingest-10`).
pub fn lookup_historical_receipt<S: HistoricalReceiptStore>(
    raw_json: &[u8],
    auth: &ReceiptLookupAuth,
    store: &S,
) -> Result<WireReceipt, Fault> {
    let req = ReceiptLookupRequest::decode_json(raw_json)?;
    let storage_req = req.authorize(auth)?;
    let Some(receipt) = store.get_receipt(auth.org, &storage_req)? else {
        return Err(Fault::from(Cause::NotFound));
    };
    if receipt.hash != storage_req.original_hash {
        return Err(Fault::from(Cause::Conflict));
    }
    let mut wire = WireReceipt::from_receipt(&receipt);
    wire.historical = true;
    Ok(wire)
}
