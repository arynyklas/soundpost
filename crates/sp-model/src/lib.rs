//! Soundpost domain model: identifiers, the fault and outcome model, the operation context, strict JSON with the
//! canonical bytes of the batch hash, and label lists.
//!
//! This crate is a core: it never reads the clock, draws ambient randomness, touches files or sockets
//! (`cargo xtask lint-seams`). Time comes in through [`sp_sim::Clock`] and randomness through [`sp_sim::Rng`].
//!
//! * [`Id`], [`SpanId`] and [`Cursor`]: opaque nonzero identifiers, lowercase hex on the wire (contract C01).
//! * [`Code`], [`Cause`], [`Stage`], [`Fault`], [`FaultEnvelope`] and [`Outcome`]: failures are built from a typed
//!   cause and the stage reached, and retryability is derived from both; an invalid code and retry combination cannot
//!   be written.
//! * [`Ctx`] and [`CancelToken`]: deadline and cancellation of one operation.
//! * [`canonicalize`], [`validate`] and [`hash_canonical`]: the rule of `docs/protocol/ingestion-v1.md`, "Canonical
//!   bytes and the batch hash".
//! * [`Label`], [`Labels`] and [`LabelSet`]: sorted unique-name label lists, and the storage-level distinction between
//!   missing and empty.
//! * [`NormalizedBatch`], [`Record`], [`Receipt`], [`RouteSlot`] and [`Signal`]: the batch the storage seam appends
//!   (contract C03), the receipt it answers with, the 64 fixed route slots and the kinds of signal.

mod batch;
mod ctx;
mod cursor;
mod fault;
mod id;
mod json;
mod labels;
mod outcome;
mod sha256;
mod signal;
pub mod timezone;
mod timezone_data;
pub mod wire;

pub use batch::{
    CUSTOM_BUCKETS_SCHEMA, CounterResetHint, HistogramFlavor, HistogramSpan, IntegerBuckets,
    MAX_BATCH_BYTES, MAX_BODY, MAX_HISTOGRAM_BUCKETS, MAX_OWNER_KEY, MAX_RECORDS,
    MAX_STANDARD_SCHEMA, MIN_STANDARD_SCHEMA, NativeHistogram, NormalizedBatch, Payload,
    QuotaConsumption, RECEIPT_VERSION, ROUTE_SLOTS, Receipt, Record, RouteSlot, STALE_NAN_BITS,
    SourceClass, Value,
};
pub use ctx::{CancelToken, Ctx};
pub use cursor::Cursor;
pub use fault::{Cause, Code, Fault, FaultEnvelope, InvalidReason, Refusal, Stage};
pub use id::{Id, SpanId};
pub use json::{BatchHash, canonicalize, hash_canonical, validate};
pub use labels::{Label, LabelSet, Labels};
pub use outcome::{Outcome, Rejected, Uncommitted, Unresolved};
pub use sha256::sha256;
pub use signal::{SIGNALS, Signal};
pub use timezone::{LocalResolution, TimezoneError, Zone, ZoneDb};
pub use wire::{
    AcquisitionScope, Capability, CapabilityStatus, ClockDomain, ClockStamp, Condition,
    ConditionEvent, ConditionStatus, ErrorOccurrence, ExceptionEdge, ExceptionEdgeKind,
    ExceptionGraph, ExceptionNode, JobAttemptEvent, JobAttemptState, LogRecord, LossReason,
    LossReport, MAX_REPLAY_COORD, MAX_REPLAY_EVENTS, MAX_REPLAY_NODE_ID, MAX_REPLAY_NODES,
    MAX_REPLAY_SEQUENCE, MaskedEvent, MaskedNode, MetricPoint, MetricSampleKind, ProfileChunk,
    ProfileFrame, ProfileInterval, ProfileNativeDomain, ProfileNativeLoss, ProfileNativeSample,
    ProfileNativeTask, ProfileSample, ProfileStack, REPLAY_RECORDER_VERSION, ReplayChunk,
    SanitizedFrame, Span, SpanLink, SpanStatus, WIRE_BATCH_VERSION, WireBatch, WireCursor,
    WirePayload, WireReceipt, WireRecord, WireResource, WireSignalDeadline,
    decode_native_histogram_json, duration_between, encode_native_histogram_json,
    format_canonical_i64, format_canonical_u64, format_float_bits_hex, format_hash_hex,
    parse_canonical_i64, parse_canonical_u64, parse_float_bits_hex, parse_hash_hex,
};
