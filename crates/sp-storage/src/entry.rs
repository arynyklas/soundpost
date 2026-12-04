//! Replicated WAL entry payloads, exact size limits, quota consumption fields, and the pinned
//! erasure probe (design §6, §7.1; decision D110, D112; obligation `D6-18`; `docs/replication/peer-v1.md`).
//!
//! Three entry kinds live in a replicated data-group log (all integers little-endian):
//!
//! 1. **Batch (`SPBE`, version 1)** — one normalized batch with quota consumption fields and a
//!    pinned erasure probe in its 232-byte fixed header:
//!
//! ```text
//!   0   4  magic "SPBE"
//!   4   2  version, 1
//!   6   2  route slot (below 64)
//!   8  16  org   24 16 project   40 16 source   56 16 producer   72 16 batch
//!  88  32  canonical hash of the received input
//! 120   8  policy epoch (admission policy epoch)
//! 128  32  policy hash
//! 160   1  source class
//! 161   1  reserved (must be 0)
//! 162   2  signals bitmask (u16; bit i = Signal with code i; bits 10..16 must be 0)
//! 164   8  min_time_ns (i64; minimum record observation time; 0 when record count is 0)
//! 172   8  max_time_ns (i64; maximum record observation time; 0 when record count is 0)
//! 180  16  consumption.reservation_id (nonzero 128-bit ID)
//! 196   8  consumption.admitted_bytes (u64)
//! 204   8  consumption.new_series_count (u64)
//! 212   8  admitted_ns (u64)
//! 220   8  dedup_until_ns (u64)
//! 228   4  number of records (u32, at most MAX_RECORDS = 512)
//! 232  ..  records, each: kind (1), owner key length (4) and the key, time (8, signed),
//!          admission time (8), retention deadline (8), payload tag (1: float bits, 2: counter,
//!          3: body) and the payload (8 bytes, 8 bytes, or a 4-byte length and the bytes)
//! ```
//!
//! 2. **Fence (`SPDN`, version 1)** — deny fence and barrier ([`crate::deny`]), 64-byte header
//!    followed by 1..=64 predicates.
//!
//! 3. **CancelFence (`SPCF`, version 1)** — 24-byte reservation cancellation fence:
//!
//! ```text
//!   0   4  magic "SPCF"
//!   4   2  version, 1
//!   6   2  reserved (must be 0)
//!   8  16  reservation ID (nonzero 128-bit ID)
//! ```
//!
//! [`decode_probe`] reads the pinned erasure probe (`org`, `project`, `source`, `signals`,
//! `min_time_ns`, `max_time_ns`, `policy_epoch`) strictly from the fixed header without decoding
//! records or predicates. [`decode_batch`] cross-checks the pinned header probe against every
//! decoded record so a tampered header can never hide matching records from erasure (`D6-18`).

use sp_model::{
    BatchHash, Cause, CounterResetHint, Fault, HistogramFlavor, HistogramSpan, Id, IntegerBuckets,
    InvalidReason, MAX_BATCH_BYTES, MAX_BODY, MAX_RECORDS, NativeHistogram, NormalizedBatch,
    Payload, QuotaConsumption, Record, RouteSlot, SIGNALS, Signal, Value,
};

use crate::deny::{self, FENCE_HEADER_LEN, Fence};
use crate::wal::MAX_PAYLOAD;

const BATCH_MAGIC: [u8; 4] = *b"SPBE";
const BATCH_VERSION: u16 = 1;

const CANCEL_MAGIC: [u8; 4] = *b"SPCF";
const CANCEL_VERSION: u16 = 1;

/// Fixed header size of an `SPBE` v1 batch entry (includes pinned erasure probe and
/// 32-byte [`QuotaConsumption`] fields).
pub const BATCH_HEADER_LEN: usize = 232;

/// Fixed size of a `CancelFence` (`SPCF` v1) entry.
pub const CANCEL_FENCE_LEN: usize = 24;

/// Maximum per-record binary framing overhead in `SPBE` v1 beyond `owner_key.len() + payload_len`:
/// `kind` (1) + `owner_key_len` (4) + `time_ns` (8) + `admitted_ns` (8) + `retain_until_ns` (8)
/// + `payload_tag` (1) + `body_len` (4) = 34 bytes (body record; sample records add 22 bytes).
pub const RECORD_FRAME_OVERHEAD: usize = 34;

/// Exact maximum encoded size of any legal [`NormalizedBatch`] under design §6:
/// `BATCH_HEADER_LEN + MAX_BATCH_BYTES + MAX_RECORDS * RECORD_FRAME_OVERHEAD`
/// = 232 + 4_194_304 + 512 * 34 = 4_211_944 bytes.
pub const MAX_BATCH_ENTRY_LEN: usize =
    BATCH_HEADER_LEN + MAX_BATCH_BYTES + MAX_RECORDS * RECORD_FRAME_OVERHEAD;

const ENTRY_ALIGN: usize = 4096;

/// Proven upper bound on any replicated entry payload (`Batch`, `Fence`, `CancelFence`),
/// derived by rounding [`MAX_BATCH_ENTRY_LEN`] up to a 4 KiB page boundary so that the largest
/// legal normalized batch encodes strictly below `MAX_ENTRY` while staying well below WAL
/// [`MAX_PAYLOAD`] (16 MiB): `4_214_784` bytes (`4 MiB + 20 KiB`).
pub const MAX_ENTRY: usize = MAX_BATCH_ENTRY_LEN.div_ceil(ENTRY_ALIGN) * ENTRY_ALIGN;

/// Derived Raft `Config::max_size_per_msg`: equals [`MAX_ENTRY`] so a maximal entry travels in one
/// `MsgAppend` and smaller entries pack up to `MAX_ENTRY` bytes (`docs/replication/peer-v1.md`).
pub const RAFT_MAX_SIZE_PER_MSG: u64 = MAX_ENTRY as u64;

/// Derived Raft `Config::max_uncommitted_size`: four maximal entries (`>= MAX_ENTRY`), allowing
/// pipelining without refusing any single maximal proposal.
pub const RAFT_MAX_UNCOMMITTED_SIZE: u64 = 4 * (MAX_ENTRY as u64);

/// Derived Raft `Config::max_committed_size_per_ready`: four maximal entries (`>= MAX_ENTRY`).
pub const RAFT_MAX_COMMITTED_SIZE_PER_READY: u64 = 4 * (MAX_ENTRY as u64);

/// Fixed peer transport v1 frame header size (`version u16 + kind u8 + flags u8 + group Id +
/// length u32 + crc32c u32 + reserved u32` = 32 bytes; `docs/replication/peer-v1.md`).
pub const PEER_FRAME_HEADER_LEN: usize = 32;

/// Proven protobuf / call envelope headroom above [`MAX_ENTRY`] for one peer message:
/// every `eraftpb::Entry` carries at least `term` and `index` (`>= 4` bytes), so the repeated
/// `Message.entries` tag+length framing adds at most `2 / 4 = 50%` of [`RAFT_MAX_SIZE_PER_MSG`],
/// plus 4 KiB for `eraftpb::Message` scalar fields, a single maximal entry's own header, or
/// `LeaderCall` framing (`(MAX_ENTRY / 2) + 4096 = 2_111_488` bytes).
pub const PEER_MSG_OVERHEAD: usize = (MAX_ENTRY / 2) + 4096;

/// Maximum peer message payload length enforced before decode (`MAX_ENTRY + PEER_MSG_OVERHEAD`).
pub const MAX_PEER_MESSAGE_LEN: usize = MAX_ENTRY + PEER_MSG_OVERHEAD;

/// Maximum total peer transport frame size on the wire (`PEER_FRAME_HEADER_LEN + MAX_PEER_MESSAGE_LEN`).
pub const MAX_TRANSPORT_FRAME_LEN: usize = PEER_FRAME_HEADER_LEN + MAX_PEER_MESSAGE_LEN;

const ALL_SIGNALS_MASK: u16 = (1u16 << SIGNALS) - 1;

const _: () = {
    assert!(MAX_BATCH_ENTRY_LEN == 4_211_944);
    assert!(MAX_ENTRY == 4_214_784);
    assert!(PEER_MSG_OVERHEAD == 2_111_488);
    assert!(MAX_PEER_MESSAGE_LEN == 6_326_272);
    assert!(MAX_TRANSPORT_FRAME_LEN == 6_326_304);
    assert!(MAX_BATCH_ENTRY_LEN < MAX_ENTRY);
    assert!(MAX_ENTRY < MAX_PAYLOAD as usize);
    assert!(MAX_PEER_MESSAGE_LEN < MAX_PAYLOAD as usize);
    assert!(MAX_TRANSPORT_FRAME_LEN < MAX_PAYLOAD as usize);
    assert!(RAFT_MAX_UNCOMMITTED_SIZE >= MAX_ENTRY as u64);
    assert!(RAFT_MAX_COMMITTED_SIZE_PER_READY >= MAX_ENTRY as u64);
};

fn corrupt() -> Fault {
    Fault::from(Cause::Corrupt)
}

fn too_large() -> Fault {
    Fault::from(Cause::TooLarge)
}

/// Refuses an entry length above [`MAX_ENTRY`] with non-retryable [`Cause::TooLarge`].
pub fn check_entry_bound(len: usize) -> Result<(), Fault> {
    if len > MAX_ENTRY {
        return Err(too_large());
    }
    Ok(())
}

/// Refuses a peer message payload length above [`MAX_PEER_MESSAGE_LEN`] with non-retryable
/// [`Cause::TooLarge`] before allocation or decode.
pub fn check_peer_message_bound(len: usize) -> Result<(), Fault> {
    if len > MAX_PEER_MESSAGE_LEN {
        return Err(too_large());
    }
    Ok(())
}

/// Bitmask of [`Signal`] kinds present in a batch entry header (`bit i == 1 << signal.code()`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignalMask(u16);

impl SignalMask {
    /// No signals set.
    pub const EMPTY: SignalMask = SignalMask(0);

    /// Builds a validated mask; nonzero bits beyond [`SIGNALS`] are refused as `corrupt`.
    pub fn from_bits(bits: u16) -> Result<SignalMask, Fault> {
        if bits & !ALL_SIGNALS_MASK != 0 {
            return Err(corrupt());
        }
        Ok(SignalMask(bits))
    }

    /// Raw bitmask representation (bits `0..SIGNALS`).
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Sets the bit for `signal`.
    pub fn insert(&mut self, signal: Signal) {
        self.0 |= 1u16 << signal.code();
    }

    /// Whether `signal` is set in this mask.
    pub const fn contains(self, signal: Signal) -> bool {
        (self.0 & (1u16 << signal.code())) != 0
    }

    /// Whether no signal is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Computes the exact signal bitmask of `records`.
    pub fn of_records(records: &[Record]) -> SignalMask {
        let mut mask = SignalMask::EMPTY;
        for record in records {
            mask.insert(record.kind);
        }
        mask
    }
}

/// Pinned erasure probe extracted from a `Batch` (`SPBE`) fixed header without decoding records
/// (rows `D6-18` and `O110-21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BatchProbe {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub signals: SignalMask,
    pub min_time_ns: i64,
    pub max_time_ns: i64,
    pub policy_epoch: u64,
    pub record_count: u32,
}

/// Header probe of a deny `Fence` (`SPDN`) entry extracted without decoding predicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FenceProbe {
    pub org: Id,
    pub principal: Id,
    pub operation: Id,
    pub policy_epoch: u64,
    pub predicate_count: u16,
}

/// A reservation cancellation fence (`SPCF` v1): orders cancellation of `reservation` in the
/// data-group log before control may release the reservation (`C12-2`, `C12-14`, `D6-18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CancelFence {
    pub reservation: Id,
}

/// Header-level erasure probe of any replicated entry (`Batch`, `Fence`, `CancelFence`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryProbe {
    Batch(BatchProbe),
    Fence(FenceProbe),
    CancelFence(CancelFence),
}

/// Entity root kind for Phase 5 entity-mode deletion (row `O110-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntityKind {
    Replay,
    Profile,
    Artifact,
}

/// Deletion predicate evaluated against a replicated entry's pinned erasure probe
/// (D112 PR-12, rows `D6-18`, `O110-20`, `O110-21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErasureModePredicate {
    /// Retire an entire organization (`retire_org`).
    RetireOrg { org: Id },
    /// Retire one project of an organization (`retire_project`).
    RetireProject { org: Id, project: Id },
    /// Delete records of `signal` in `project` whose observation time lies in `[start_ns, end_ns)`
    /// (`historical_range`).
    HistoricalRange {
        org: Id,
        project: Id,
        signal: Signal,
        start_ns: i64,
        end_ns: i64,
    },
    /// Entity-mode deletion (replay, profile, or artifact root): Phase 5 only (row `O110-20`).
    /// Refused by Phase 2 erasure with typed non-retryable [`Cause::Unsupported`].
    Entity {
        org: Id,
        project: Id,
        kind: EntityKind,
        entity_id: Id,
    },
}

impl ErasureModePredicate {
    /// The organization this predicate targets.
    pub const fn org(&self) -> Id {
        match *self {
            ErasureModePredicate::RetireOrg { org }
            | ErasureModePredicate::RetireProject { org, .. }
            | ErasureModePredicate::HistoricalRange { org, .. }
            | ErasureModePredicate::Entity { org, .. } => org,
        }
    }

    /// Validates that this predicate is supported by Phase 2 erasure (`retire_org`, `retire_project`,
    /// `historical_range`) and well-formed. Entity mode is refused with typed non-retryable
    /// [`Cause::Unsupported`] (D112 PR-12, row `O110-20`).
    pub fn validate_phase2(&self) -> Result<(), Fault> {
        match *self {
            ErasureModePredicate::RetireOrg { .. } | ErasureModePredicate::RetireProject { .. } => {
                Ok(())
            }
            ErasureModePredicate::HistoricalRange {
                start_ns, end_ns, ..
            } => {
                if start_ns < end_ns {
                    Ok(())
                } else {
                    Err(Fault::from(Cause::Invalid(InvalidReason::Batch)))
                }
            }
            ErasureModePredicate::Entity { .. } => Err(Fault::from(Cause::Unsupported)),
        }
    }
}

impl EntryProbe {
    /// Whether the entry represented by this header probe may hold a record matching `predicate`.
    /// Sound over-approximation: never returns `Ok(false)` if any record in the entry matches
    /// `predicate` (`D6-18`, `O110-21`). Refuses entity-mode predicates with typed non-retryable
    /// [`Cause::Unsupported`].
    pub fn may_match(&self, predicate: &ErasureModePredicate) -> Result<bool, Fault> {
        predicate.validate_phase2()?;
        let EntryProbe::Batch(batch) = self else {
            // `Fence` and `CancelFence` entries hold identifiers/predicates only, never record payloads.
            return Ok(false);
        };
        Ok(match *predicate {
            ErasureModePredicate::RetireOrg { org } => batch.org == org,
            ErasureModePredicate::RetireProject { org, project } => {
                batch.org == org && batch.project == project
            }
            ErasureModePredicate::HistoricalRange {
                org,
                project,
                signal,
                start_ns,
                end_ns,
            } => {
                batch.org == org
                    && batch.project == project
                    && batch.record_count > 0
                    && batch.signals.contains(signal)
                    && batch.min_time_ns < end_ns
                    && batch.max_time_ns >= start_ns
            }
            ErasureModePredicate::Entity { .. } => unreachable!("validated above"),
        })
    }
}

/// Any decoded entry of a replicated data-group log (`Batch`, `Fence`, `CancelFence`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplicatedEntry {
    Batch(NormalizedBatch),
    Fence(Fence),
    CancelFence(CancelFence),
}

/// A growing buffer with the fixed-width writers the formats of this crate use.
#[derive(Default)]
pub(crate) struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub fn raw(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    pub fn id(&mut self, v: &Id) {
        self.0.extend_from_slice(v.as_bytes());
    }
}

/// A cursor over bytes with the matching bounded readers: a read past the end is `corrupt`.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, at: 0 }
    }

    pub fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    pub fn raw(&mut self, n: usize) -> Result<&'a [u8], Fault> {
        if n > self.left() {
            return Err(corrupt());
        }
        let out = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Fault> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.raw(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, Fault> {
        Ok(self.array::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Fault> {
        Ok(u16::from_le_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32, Fault> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, Fault> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    pub fn i32(&mut self) -> Result<i32, Fault> {
        Ok(i32::from_le_bytes(self.array()?))
    }
    pub fn i64(&mut self) -> Result<i64, Fault> {
        Ok(i64::from_le_bytes(self.array()?))
    }
    pub fn id(&mut self) -> Result<Id, Fault> {
        Id::from_bytes(self.array()?).map_err(|_| corrupt())
    }
}

const TAG_FLOAT: u8 = 1;
const TAG_COUNT: u8 = 2;
const TAG_BODY: u8 = 3;
const TAG_HISTOGRAM: u8 = 4;

/// Exact encoded byte length of one record in `SPBE` v1.
fn encoded_record_len(record: &Record) -> usize {
    // kind (1) + owner_key_len (4) + owner_key + time (8) + admitted (8) + retain (8) + tag (1)
    let base = 30usize.saturating_add(record.owner_key.len());
    match &record.payload {
        Payload::Sample(Value::Float { .. } | Value::Count(_)) => base.saturating_add(8),
        Payload::Sample(Value::Histogram(h)) => {
            base.saturating_add(4).saturating_add(h.encoded_len())
        }
        Payload::Body(body) => base.saturating_add(4).saturating_add(body.len()),
    }
}

pub(crate) fn write_histogram(w: &mut Writer, h: &NativeHistogram) {
    let is_float = u8::from(h.is_float());
    let stale = u8::from(h.stale) << 1;
    let reset = h.reset_hint.code() << 2;
    let (pos_abs, neg_abs) = match &h.flavor {
        HistogramFlavor::Integer {
            positive_buckets,
            negative_buckets,
            ..
        } => (
            u8::from(matches!(positive_buckets, IntegerBuckets::Absolute(_))) << 4,
            u8::from(matches!(negative_buckets, IntegerBuckets::Absolute(_))) << 5,
        ),
        HistogramFlavor::Float { .. } => (0, 0),
    };
    w.u8(is_float | stale | reset | pos_abs | neg_abs);
    w.i32(h.schema);
    w.u64(h.zero_threshold_bits);
    w.u64(h.sum_bits);
    w.u32(u32::try_from(h.positive_spans.len()).unwrap_or(u32::MAX));
    for s in &h.positive_spans {
        w.i32(s.offset);
        w.u32(s.length);
    }
    w.u32(u32::try_from(h.negative_spans.len()).unwrap_or(u32::MAX));
    for s in &h.negative_spans {
        w.i32(s.offset);
        w.u32(s.length);
    }
    w.u32(u32::try_from(h.custom_bounds_bits.len()).unwrap_or(u32::MAX));
    for &b in &h.custom_bounds_bits {
        w.u64(b);
    }
    match &h.flavor {
        HistogramFlavor::Integer {
            count,
            zero_count,
            positive_buckets,
            negative_buckets,
        } => {
            w.u64(*count);
            w.u64(*zero_count);
            match positive_buckets {
                IntegerBuckets::Delta(v) => {
                    w.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
                    for &d in v {
                        w.i64(d);
                    }
                }
                IntegerBuckets::Absolute(v) => {
                    w.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
                    for &c in v {
                        w.u64(c);
                    }
                }
            }
            match negative_buckets {
                IntegerBuckets::Delta(v) => {
                    w.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
                    for &d in v {
                        w.i64(d);
                    }
                }
                IntegerBuckets::Absolute(v) => {
                    w.u32(u32::try_from(v.len()).unwrap_or(u32::MAX));
                    for &c in v {
                        w.u64(c);
                    }
                }
            }
        }
        HistogramFlavor::Float {
            count_bits,
            zero_count_bits,
            positive_buckets,
            negative_buckets,
        } => {
            w.u64(*count_bits);
            w.u64(*zero_count_bits);
            w.u32(u32::try_from(positive_buckets.len()).unwrap_or(u32::MAX));
            for &b in positive_buckets {
                w.u64(b);
            }
            w.u32(u32::try_from(negative_buckets.len()).unwrap_or(u32::MAX));
            for &b in negative_buckets {
                w.u64(b);
            }
        }
    }
}

pub(crate) fn read_histogram(r: &mut Reader<'_>) -> Result<NativeHistogram, Fault> {
    let flags = r.u8()?;
    if flags & 0b1100_0000 != 0 {
        return Err(corrupt());
    }
    let is_float = (flags & 1) != 0;
    let stale = (flags & 2) != 0;
    let reset_hint = CounterResetHint::from_code((flags >> 2) & 0x03).ok_or_else(corrupt)?;
    let pos_abs = (flags & 0x10) != 0;
    let neg_abs = (flags & 0x20) != 0;
    if is_float && (pos_abs || neg_abs) {
        return Err(corrupt());
    }
    let schema = r.i32()?;
    let zero_threshold_bits = r.u64()?;
    let sum_bits = r.u64()?;

    let read_spans = |r: &mut Reader<'_>| -> Result<Vec<HistogramSpan>, Fault> {
        let n = r.u32()? as usize;
        if n.checked_mul(8).is_none_or(|b| b > r.left()) {
            return Err(corrupt());
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(HistogramSpan {
                offset: r.i32()?,
                length: r.u32()?,
            });
        }
        Ok(out)
    };
    let positive_spans = read_spans(r)?;
    let negative_spans = read_spans(r)?;

    let bounds_len = r.u32()? as usize;
    if bounds_len.checked_mul(8).is_none_or(|b| b > r.left()) {
        return Err(corrupt());
    }
    let mut custom_bounds_bits = Vec::with_capacity(bounds_len);
    for _ in 0..bounds_len {
        custom_bounds_bits.push(r.u64()?);
    }

    let read_u64s = |r: &mut Reader<'_>| -> Result<Vec<u64>, Fault> {
        let n = r.u32()? as usize;
        if n.checked_mul(8).is_none_or(|b| b > r.left()) {
            return Err(corrupt());
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(r.u64()?);
        }
        Ok(out)
    };
    let read_i64s = |r: &mut Reader<'_>| -> Result<Vec<i64>, Fault> {
        let n = r.u32()? as usize;
        if n.checked_mul(8).is_none_or(|b| b > r.left()) {
            return Err(corrupt());
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(r.i64()?);
        }
        Ok(out)
    };

    let flavor = if is_float {
        let count_bits = r.u64()?;
        let zero_count_bits = r.u64()?;
        let positive_buckets = read_u64s(r)?;
        let negative_buckets = read_u64s(r)?;
        HistogramFlavor::Float {
            count_bits,
            zero_count_bits,
            positive_buckets,
            negative_buckets,
        }
    } else {
        let count = r.u64()?;
        let zero_count = r.u64()?;
        let positive_buckets = if pos_abs {
            IntegerBuckets::Absolute(read_u64s(r)?)
        } else {
            IntegerBuckets::Delta(read_i64s(r)?)
        };
        let negative_buckets = if neg_abs {
            IntegerBuckets::Absolute(read_u64s(r)?)
        } else {
            IntegerBuckets::Delta(read_i64s(r)?)
        };
        HistogramFlavor::Integer {
            count,
            zero_count,
            positive_buckets,
            negative_buckets,
        }
    };

    Ok(NativeHistogram {
        schema,
        zero_threshold_bits,
        sum_bits,
        reset_hint,
        positive_spans,
        negative_spans,
        custom_bounds_bits,
        stale,
        flavor,
    })
}

/// Computes the exact encoded byte length of `batch` under `SPBE` v1 without allocating.
pub fn encoded_batch_len(batch: &NormalizedBatch) -> usize {
    batch.records.iter().fold(BATCH_HEADER_LEN, |acc, r| {
        acc.saturating_add(encoded_record_len(r))
    })
}

fn records_probe_summary(records: &[Record]) -> (SignalMask, i64, i64) {
    if records.is_empty() {
        return (SignalMask::EMPTY, 0, 0);
    }
    let mut signals = SignalMask::EMPTY;
    let mut min_time = i64::MAX;
    let mut max_time = i64::MIN;
    for record in records {
        signals.insert(record.kind);
        min_time = min_time.min(record.time_ns);
        max_time = max_time.max(record.time_ns);
    }
    (signals, min_time, max_time)
}

/// A record's fields, in the order both the entry and the segment rows carry them.
pub(crate) fn write_record(w: &mut Writer, record: &Record) {
    w.u8(record.kind.code());
    // A record is bounded (`MAX_OWNER_KEY`, `MAX_BODY`) before it is encoded; a longer one saturates and is refused on
    // decode.
    w.u32(u32::try_from(record.owner_key.len()).unwrap_or(u32::MAX));
    w.raw(&record.owner_key);
    w.i64(record.time_ns);
    w.u64(record.admitted_ns);
    w.u64(record.retain_until_ns);
    match &record.payload {
        Payload::Sample(Value::Float { bits }) => {
            w.u8(TAG_FLOAT);
            w.u64(*bits);
        }
        Payload::Sample(Value::Count(n)) => {
            w.u8(TAG_COUNT);
            w.u64(*n);
        }
        Payload::Sample(Value::Histogram(h)) => {
            w.u8(TAG_HISTOGRAM);
            let mut buf = Writer(Vec::with_capacity(h.encoded_len()));
            write_histogram(&mut buf, h);
            debug_assert_eq!(buf.0.len(), h.encoded_len());
            w.u32(u32::try_from(buf.0.len()).unwrap_or(u32::MAX));
            w.raw(&buf.0);
        }
        Payload::Body(body) => {
            w.u8(TAG_BODY);
            w.u32(u32::try_from(body.len()).unwrap_or(u32::MAX));
            w.raw(body);
        }
    }
}

pub(crate) fn read_record(r: &mut Reader<'_>) -> Result<Record, Fault> {
    let kind = Signal::from_code(r.u8()?).ok_or_else(corrupt)?;
    let key_len = r.u32()? as usize;
    let owner_key = r.raw(key_len)?.to_vec();
    let time_ns = r.i64()?;
    let admitted_ns = r.u64()?;
    let retain_until_ns = r.u64()?;
    let payload = match r.u8()? {
        TAG_FLOAT => Payload::Sample(Value::Float { bits: r.u64()? }),
        TAG_COUNT => Payload::Sample(Value::Count(r.u64()?)),
        TAG_HISTOGRAM => {
            let len = r.u32()? as usize;
            if len > MAX_BODY {
                return Err(corrupt());
            }
            let raw = r.raw(len)?;
            let mut hr = Reader::new(raw);
            let hist = read_histogram(&mut hr)?;
            if hr.left() != 0 {
                return Err(corrupt());
            }
            Payload::Sample(Value::Histogram(Box::new(hist)))
        }
        TAG_BODY => {
            let len = r.u32()? as usize;
            Payload::Body(r.raw(len)?.to_vec())
        }
        _ => return Err(corrupt()),
    };
    Ok(Record {
        kind,
        owner_key,
        time_ns,
        admitted_ns,
        retain_until_ns,
        payload,
    })
}

/// The bytes of `batch` as a WAL entry payload (`SPBE` format version 1, with pinned erasure probe
/// and [`QuotaConsumption`]).
pub fn encode_batch(batch: &NormalizedBatch) -> Vec<u8> {
    let (signals, min_time_ns, max_time_ns) = records_probe_summary(&batch.records);
    let mut w = Writer(Vec::with_capacity(encoded_batch_len(batch)));
    w.raw(&BATCH_MAGIC);
    w.u16(BATCH_VERSION);
    w.u16(batch.slot.get());
    w.id(&batch.org);
    w.id(&batch.project);
    w.id(&batch.source);
    w.id(&batch.producer);
    w.id(&batch.batch);
    w.raw(batch.hash.as_bytes());
    w.u64(batch.policy_epoch);
    w.raw(&batch.policy_hash);
    w.u8(batch.source_class);
    w.u8(0); // reserved
    w.u16(signals.bits());
    w.i64(min_time_ns);
    w.i64(max_time_ns);
    w.id(&batch.consumption.reservation_id);
    w.u64(batch.consumption.admitted_bytes);
    w.u64(batch.consumption.new_series_count);
    w.u64(batch.admitted_ns);
    w.u64(batch.dedup_until_ns);
    w.u32(u32::try_from(batch.records.len()).unwrap_or(u32::MAX));
    debug_assert_eq!(w.0.len(), BATCH_HEADER_LEN);
    for record in &batch.records {
        write_record(&mut w, record);
    }
    w.0
}

/// Encodes `batch` after enforcing [`MAX_ENTRY`] without allocating for an oversized batch.
pub fn encode_batch_checked(batch: &NormalizedBatch) -> Result<Vec<u8>, Fault> {
    check_entry_bound(encoded_batch_len(batch))?;
    Ok(encode_batch(batch))
}

struct DecodedBatchHeader {
    slot: RouteSlot,
    org: Id,
    project: Id,
    source: Id,
    producer: Id,
    batch: Id,
    hash: BatchHash,
    policy_epoch: u64,
    policy_hash: [u8; 32],
    source_class: u8,
    signals: SignalMask,
    min_time_ns: i64,
    max_time_ns: i64,
    consumption: QuotaConsumption,
    admitted_ns: u64,
    dedup_until_ns: u64,
    count: u32,
}

fn parse_batch_header(r: &mut Reader<'_>) -> Result<DecodedBatchHeader, Fault> {
    if r.array::<4>()? != BATCH_MAGIC || r.u16()? != BATCH_VERSION {
        return Err(corrupt());
    }
    let slot = RouteSlot::new(r.u16()?).map_err(|_| corrupt())?;
    let org = r.id()?;
    let project = r.id()?;
    let source = r.id()?;
    let producer = r.id()?;
    let batch = r.id()?;
    let hash = BatchHash::from_stored(r.array()?);
    let policy_epoch = r.u64()?;
    let policy_hash = r.array()?;
    let source_class = r.u8()?;
    let reserved = r.u8()?;
    if reserved != 0 {
        return Err(corrupt());
    }
    let signals = SignalMask::from_bits(r.u16()?)?;
    let min_time_ns = r.i64()?;
    let max_time_ns = r.i64()?;
    let reservation_id = r.id()?;
    let admitted_bytes = r.u64()?;
    let new_series_count = r.u64()?;
    let admitted_ns = r.u64()?;
    let dedup_until_ns = r.u64()?;
    let count = r.u32()?;
    if count as usize > MAX_RECORDS {
        return Err(corrupt());
    }
    if count == 0 {
        if !signals.is_empty() || min_time_ns != 0 || max_time_ns != 0 {
            return Err(corrupt());
        }
    } else if signals.is_empty() || signals.bits().count_ones() > count || min_time_ns > max_time_ns
    {
        return Err(corrupt());
    }
    Ok(DecodedBatchHeader {
        slot,
        org,
        project,
        source,
        producer,
        batch,
        hash,
        policy_epoch,
        policy_hash,
        source_class,
        signals,
        min_time_ns,
        max_time_ns,
        consumption: QuotaConsumption {
            reservation_id,
            admitted_bytes,
            new_series_count,
        },
        admitted_ns,
        dedup_until_ns,
        count,
    })
}

/// The batch an entry payload holds. Refuses payloads above [`MAX_ENTRY`] as non-retryable
/// [`Cause::TooLarge`] before decode, and refuses malformed bytes or a pinned header probe that
/// disagrees with the decoded records as [`Cause::Corrupt`].
pub fn decode_batch(bytes: &[u8]) -> Result<NormalizedBatch, Fault> {
    check_entry_bound(bytes.len())?;
    let mut r = Reader::new(bytes);
    let hdr = parse_batch_header(&mut r)?;
    let count = hdr.count as usize;
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        records.push(read_record(&mut r)?);
    }
    if r.left() != 0 {
        return Err(corrupt());
    }
    let (actual_signals, actual_min, actual_max) = records_probe_summary(&records);
    if hdr.signals != actual_signals
        || hdr.min_time_ns != actual_min
        || hdr.max_time_ns != actual_max
    {
        return Err(corrupt());
    }
    Ok(NormalizedBatch {
        org: hdr.org,
        project: hdr.project,
        source: hdr.source,
        producer: hdr.producer,
        slot: hdr.slot,
        batch: hdr.batch,
        hash: hdr.hash,
        policy_epoch: hdr.policy_epoch,
        policy_hash: hdr.policy_hash,
        source_class: hdr.source_class,
        consumption: hdr.consumption,
        admitted_ns: hdr.admitted_ns,
        dedup_until_ns: hdr.dedup_until_ns,
        records,
    })
}

/// Whether `payload` carries the `CancelFence` (`SPCF`) magic.
pub fn is_cancel_fence(payload: &[u8]) -> bool {
    payload.starts_with(&CANCEL_MAGIC)
}

/// Encodes a `CancelFence { reservation }` (`SPCF` version 1, 24 bytes).
pub fn encode_cancel_fence(reservation: Id) -> Vec<u8> {
    let mut w = Writer(Vec::with_capacity(CANCEL_FENCE_LEN));
    w.raw(&CANCEL_MAGIC);
    w.u16(CANCEL_VERSION);
    w.u16(0); // reserved
    w.id(&reservation);
    debug_assert_eq!(w.0.len(), CANCEL_FENCE_LEN);
    w.0
}

/// Decodes a `CancelFence` (`SPCF` version 1); refuses payloads above [`MAX_ENTRY`] as
/// non-retryable [`Cause::TooLarge`] and any other length besides 24, wrong magic or version,
/// nonzero reserved bytes, or an all-zero reservation ID as `corrupt`.
pub fn decode_cancel_fence(bytes: &[u8]) -> Result<CancelFence, Fault> {
    check_entry_bound(bytes.len())?;
    if bytes.len() != CANCEL_FENCE_LEN {
        return Err(corrupt());
    }
    let mut r = Reader::new(bytes);
    if r.array::<4>()? != CANCEL_MAGIC || r.u16()? != CANCEL_VERSION || r.u16()? != 0 {
        return Err(corrupt());
    }
    let reservation = r.id()?;
    Ok(CancelFence { reservation })
}

/// Decodes any replicated entry payload (`Batch`, `Fence`, `CancelFence`), refusing buffers larger
/// than [`MAX_ENTRY`] as non-retryable [`Cause::TooLarge`] before decode.
pub fn decode_entry(bytes: &[u8]) -> Result<ReplicatedEntry, Fault> {
    check_entry_bound(bytes.len())?;
    if bytes.len() < 4 {
        return Err(corrupt());
    }
    match &bytes[..4] {
        b"SPBE" => Ok(ReplicatedEntry::Batch(decode_batch(bytes)?)),
        b"SPDN" => Ok(ReplicatedEntry::Fence(deny::decode_fence(bytes)?)),
        b"SPCF" => Ok(ReplicatedEntry::CancelFence(decode_cancel_fence(bytes)?)),
        _ => Err(corrupt()),
    }
}

/// Extracts the pinned erasure probe from the fixed header of a replicated entry **without**
/// decoding any record or predicate bytes (`D6-18`, `O110-21`). Accepts either a full entry buffer
/// (up to [`MAX_ENTRY`]) or a header-only prefix (`BATCH_HEADER_LEN` / `FENCE_HEADER_LEN` /
/// `CANCEL_FENCE_LEN`).
pub fn decode_probe(bytes: &[u8]) -> Result<EntryProbe, Fault> {
    check_entry_bound(bytes.len())?;
    if bytes.len() < 4 {
        return Err(corrupt());
    }
    match &bytes[..4] {
        b"SPBE" => {
            if bytes.len() < BATCH_HEADER_LEN {
                return Err(corrupt());
            }
            let mut r = Reader::new(&bytes[..BATCH_HEADER_LEN]);
            let hdr = parse_batch_header(&mut r)?;
            Ok(EntryProbe::Batch(BatchProbe {
                org: hdr.org,
                project: hdr.project,
                source: hdr.source,
                signals: hdr.signals,
                min_time_ns: hdr.min_time_ns,
                max_time_ns: hdr.max_time_ns,
                policy_epoch: hdr.policy_epoch,
                record_count: hdr.count,
            }))
        }
        b"SPDN" => {
            if bytes.len() < FENCE_HEADER_LEN {
                return Err(corrupt());
            }
            Ok(EntryProbe::Fence(deny::decode_fence_header(
                &bytes[..FENCE_HEADER_LEN],
            )?))
        }
        b"SPCF" => Ok(EntryProbe::CancelFence(decode_cancel_fence(bytes)?)),
        _ => Err(corrupt()),
    }
}
