// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Soundpost ingestion normalization, capture policy, template registry, bounded decompression,
//! and isolated input adapters (Phase 3, Task 3.5).
//!
//! Pure sans-IO core: no ambient clocks, randomness, filesystem, sockets, threads, or processes.
//!
//! * [`decompress`]: Bounded gzip decompression (`D6-9`, `P-ingest-6`).
//! * [`policy`]: Ed25519-signed capture policy envelopes, fail-closed verification, source
//!   descriptors, and joint control/data-group source grants (`C09-2`, `D5-4`, `P-ingest-3`).
//! * [`normalize`]: Pre-normalization canonical batch hashing, closed 10-kind decoding, default
//!   privacy exclusions, closed resource registry checks, structured template & `restricted_raw`
//!   validation, once-only safe log rendering, 64-slot owner verification (`MixedSlotError`), and
//!   historical receipt lookup validation (`C03-1`, `C03-2`, `D5-1`, `D5-2`, `D5-3`, `P-ingest-4`,
//!   `P-ingest-6`, `P-ingest-7`, `P-ingest-10`, `R15-1`, `R16-1`).
//! * [`adapters`]: Isolated OpenMetrics scrape, Prometheus remote-write, Loki push, and condition
//!   webhook adapters (`D8-7`, `O19-1`, `O23-1`, `O62-1`).

pub mod adapters;
pub mod decompress;
pub mod normalize;
pub mod policy;

pub use adapters::{
    AdapterError, AdapterLimits, AdapterPartialFailure, AdapterProfile, AdapterReport,
    BatchAdmitter, CONDITION_WEBHOOK_VERSION, ChildFailure, HARD_MAX_ADAPTER_BODY_BYTES,
    HARD_MAX_LABELS, HARD_MAX_METADATA_FIELDS, LiveSourcePolicyProvider, LokiEncoding, LokiMapping,
    OUTPUT_BUDGET_FACTOR, OpenMetricsDecodeResult, RemoteWriteEncoding, ScrapePolicyMode,
    ScrapeRevisionConfig, admit_adapter_batches, decode_condition_webhook, decode_loki_push,
    decode_openmetrics, decode_remote_write, ingest_condition_webhook, ingest_loki_push,
    ingest_remote_write, run_openmetrics_scrape, snappy_decode_bounded, snappy_encode_literal,
};
pub use decompress::{
    MAX_COMPRESSED_BYTES, MAX_EXPANDED_BYTES, decode_body, decompress_gzip,
    decompress_gzip_bounded, decompress_gzip_reader, read_bounded,
};
pub use normalize::{
    DEDUP_WINDOW_NS, ExternalLogStreamKind, HistoricalReceiptStore, MAX_RECEIPT_LOOKUP_BYTES,
    MAX_RENDERED_LINE_BYTES, MixedSlotError, NANOS_PER_DAY, NormalizeError, NormalizedBatchDraft,
    ReceiptLookupAuth, ReceiptLookupRequest, RejectionCounters, RouteSlotHint,
    filter_structured_log_before_buffer, is_disallowed_privacy_key, lookup_historical_receipt,
    normalize_raw_batch, normalize_wire_batch, record_owner_key, record_owner_slot,
    validate_and_render_log, validate_external_log_stream,
};
pub use policy::{
    ActiveRestrictedRawPolicy, CAPTURE_POLICY_ALGORITHM, CAPTURE_POLICY_VERSION,
    CapturePolicyEnvelope, CapturePolicyPayload, CapturePolicySigner, EffectiveCapturePolicy,
    LocalCaptureBaseline, MAX_POLICY_ENVELOPE_BYTES, PolicyBinding, PolicyError, ROUTING_VERSION,
    RegisteredLogTemplate, RegisteredTemplateField, ResourceRegistry, SourceDescriptor,
    SourceFenceState, SourceGrant, TemplateFieldType, TrustedPolicyKeys, evaluate_capture_policy,
    key_id_for_public_key, resolve_source_grant,
};
