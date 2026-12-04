//! Wire DTOs, canonical decimal/float codecs, clock domains, native histogram wire codec, and the
//! ten closed C04 telemetry payloads (contracts C01, C03, C04; obligations `C01-3`, `C01-5`,
//! `C01-6`, `C04-1`).
//!
//! Built directly on `sp-model`'s strict JSON parser rules (valid UTF-8, duplicate keys rejected
//! at the key, lone surrogates rejected, nesting <= 64, no implicit number-to-string coercion).
//! Zero external serialization dependencies and 100% sans-IO (`cargo xtask lint-seams`).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use crate::batch::{
    CounterResetHint, HistogramFlavor, HistogramSpan, IntegerBuckets, MAX_BATCH_BYTES, MAX_RECORDS,
    NativeHistogram, RECEIPT_VERSION, RouteSlot, STALE_NAN_BITS, SourceClass, Value,
};
use crate::cursor::Cursor;
use crate::fault::{Cause, Fault, InvalidReason};
use crate::id::{Id, SpanId};
use crate::json::{BatchHash, write_string};
use crate::labels::{Label, Labels};
use crate::signal::{SIGNALS, Signal};

/// Supported native ingestion v1 batch wire version.
pub const WIRE_BATCH_VERSION: u16 = 1;

/// Supported replay chunk recorder version (`docs/protocol/replay-v1.md`).
pub const REPLAY_RECORDER_VERSION: &str = "1";

/// Maximum replay chunk sequence number (`docs/protocol/replay-v1.md`).
pub const MAX_REPLAY_SEQUENCE: u64 = 65_536;

/// Maximum replay nodes per chunk (`docs/protocol/replay-v1.md`).
pub const MAX_REPLAY_NODES: usize = 4096;

/// Maximum replay events per chunk (`docs/protocol/replay-v1.md`).
pub const MAX_REPLAY_EVENTS: usize = 4096;

/// Maximum replay node ID (`2^31`, `docs/protocol/replay-v1.md`).
pub const MAX_REPLAY_NODE_ID: u32 = 1 << 31;

/// Maximum replay coordinate magnitude (`2^24`, `docs/protocol/replay-v1.md`).
pub const MAX_REPLAY_COORD: i32 = 1 << 24;

/// Maximum strict JSON container nesting depth (matches `json.rs`).
const MAX_DEPTH: usize = 64;

fn invalid(reason: InvalidReason) -> Fault {
    Fault::from(Cause::Invalid(reason))
}

// ------------------------------------------------------------------------------------------------
// Canonical decimal-string & IEEE-754 hex float-bits codecs (`C01-3`, `C01-5`)
// ------------------------------------------------------------------------------------------------

/// Parses a canonical decimal `u64` string (`C01-3`, `C01-5`, `ingestion-v1.md`):
/// accepts `"0"` or `[1-9][0-9]*` within `0..=u64::MAX`.
/// Strictly rejects empty strings, leading zeros (`"01"`, `"00"`), `"+"`, `"-"`, `"-0"`,
/// fractions, exponents, whitespace, non-ASCII digits, and overflow. Never passes through `f64`.
pub fn parse_canonical_u64(s: &str) -> Result<u64, Fault> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(invalid(InvalidReason::Json));
    }
    if bytes == b"0" {
        return Ok(0);
    }
    if !(b'1'..=b'9').contains(&bytes[0]) {
        return Err(invalid(InvalidReason::Json));
    }
    if !bytes[1..].iter().all(u8::is_ascii_digit) {
        return Err(invalid(InvalidReason::Json));
    }
    s.parse::<u64>().map_err(|_| invalid(InvalidReason::Json))
}

/// Formats `v` as a canonical decimal `u64` string (`C01-3`, `C01-5`).
pub fn format_canonical_u64(v: u64) -> String {
    v.to_string()
}

/// Parses a canonical decimal `i64` string (`C01-3`, `ingestion-v1.md`):
/// accepts `"0"`, `[1-9][0-9]*`, or `-[1-9][0-9]*` within `i64::MIN..=i64::MAX`.
/// Strictly rejects `""`, `"-"`, `"-0"`, `"-01"`, `"01"`, `"+1"`, `"+0"`, fractions, exponents,
/// whitespace, non-ASCII digits, and overflow. Never passes through `f64`.
pub fn parse_canonical_i64(s: &str) -> Result<i64, Fault> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(invalid(InvalidReason::Json));
    }
    if bytes == b"0" {
        return Ok(0);
    }
    let digits = if bytes[0] == b'-' { &bytes[1..] } else { bytes };
    if digits.is_empty() || !(b'1'..=b'9').contains(&digits[0]) {
        return Err(invalid(InvalidReason::Json));
    }
    if !digits[1..].iter().all(u8::is_ascii_digit) {
        return Err(invalid(InvalidReason::Json));
    }
    s.parse::<i64>().map_err(|_| invalid(InvalidReason::Json))
}

/// Formats `v` as a canonical decimal `i64` string (`C01-3`).
pub fn format_canonical_i64(v: i64) -> String {
    v.to_string()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Parses an exact IEEE-754 `FloatBits` wire string: exactly 16 lowercase hexadecimal digits
/// (`C01-3`, `C01-6`). Rejects uppercase hex, wrong length, prefixes, signs, and whitespace.
/// Allows all-zero (`0000000000000000`, i.e. `+0.0`) and distinguishes ordinary NaNs from
/// [`STALE_NAN_BITS`].
pub fn parse_float_bits_hex(s: &str) -> Result<u64, Fault> {
    let bytes = s.as_bytes();
    if bytes.len() != 16 {
        return Err(invalid(InvalidReason::Json));
    }
    let mut out = 0u64;
    for &b in bytes {
        let v = hex_nibble(b).ok_or_else(|| invalid(InvalidReason::Json))?;
        out = (out << 4) | u64::from(v);
    }
    Ok(out)
}

/// Formats `bits` as exactly 16 lowercase hexadecimal digits (`C01-3`, `C01-6`).
pub fn format_float_bits_hex(bits: u64) -> String {
    format!("{bits:016x}")
}

/// Parses a 64 lowercase hexadecimal digit SHA-256 digest (all-zero allowed, e.g. replay seq 1).
pub fn parse_hash_hex(s: &str) -> Result<[u8; 32], Fault> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(invalid(InvalidReason::Json));
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| invalid(InvalidReason::Json))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| invalid(InvalidReason::Json))?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

/// Formats a 32-byte digest as 64 lowercase hexadecimal digits.
pub fn format_hash_hex(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in hash {
        use core::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

// ------------------------------------------------------------------------------------------------
// Clock domains and trace clocks (`C01-3`)
// ------------------------------------------------------------------------------------------------

/// Explicit clock domain identity (`C01-3`): monotonic domains carry host, boot, and runtime
/// identity so durations are never subtracted across unlike monotonic domains.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ClockDomain {
    HostMonotonic { host: Id },
    BootMonotonic { host: Id, boot: Id },
    RuntimeMonotonic { host: Id, boot: Id, runtime: Id },
    WallUnixNs,
}

impl ClockDomain {
    /// Whether this domain is monotonic (as opposed to `WallUnixNs`).
    pub const fn is_monotonic(&self) -> bool {
        !matches!(self, ClockDomain::WallUnixNs)
    }

    fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        match self {
            ClockDomain::HostMonotonic { host } => {
                obj.insert(
                    "kind".to_owned(),
                    JsonValue::String("host_monotonic".to_owned()),
                );
                obj.insert("host".to_owned(), JsonValue::String(host.to_string()));
            }
            ClockDomain::BootMonotonic { host, boot } => {
                obj.insert(
                    "kind".to_owned(),
                    JsonValue::String("boot_monotonic".to_owned()),
                );
                obj.insert("host".to_owned(), JsonValue::String(host.to_string()));
                obj.insert("boot".to_owned(), JsonValue::String(boot.to_string()));
            }
            ClockDomain::RuntimeMonotonic {
                host,
                boot,
                runtime,
            } => {
                obj.insert(
                    "kind".to_owned(),
                    JsonValue::String("runtime_monotonic".to_owned()),
                );
                obj.insert("host".to_owned(), JsonValue::String(host.to_string()));
                obj.insert("boot".to_owned(), JsonValue::String(boot.to_string()));
                obj.insert("runtime".to_owned(), JsonValue::String(runtime.to_string()));
            }
            ClockDomain::WallUnixNs => {
                obj.insert(
                    "kind".to_owned(),
                    JsonValue::String("wall_unix_ns".to_owned()),
                );
            }
        }
        JsonValue::Object(obj)
    }

    fn from_json_value(v: &JsonValue) -> Result<ClockDomain, Fault> {
        match v {
            JsonValue::String(s) if s == "wall_unix_ns" => Ok(ClockDomain::WallUnixNs),
            JsonValue::Object(map) => {
                let kind = map.get("kind").map(req_str).transpose()?;
                match kind {
                    Some("wall_unix_ns") => {
                        check_allowed_keys(map, &["kind"])?;
                        Ok(ClockDomain::WallUnixNs)
                    }
                    Some("host_monotonic") => {
                        check_allowed_keys(map, &["kind", "host"])?;
                        Ok(ClockDomain::HostMonotonic {
                            host: req_id(map, "host")?,
                        })
                    }
                    Some("boot_monotonic") => {
                        check_allowed_keys(map, &["kind", "host", "boot"])?;
                        Ok(ClockDomain::BootMonotonic {
                            host: req_id(map, "host")?,
                            boot: req_id(map, "boot")?,
                        })
                    }
                    Some("runtime_monotonic") => {
                        check_allowed_keys(map, &["kind", "host", "boot", "runtime"])?;
                        Ok(ClockDomain::RuntimeMonotonic {
                            host: req_id(map, "host")?,
                            boot: req_id(map, "boot")?,
                            runtime: req_id(map, "runtime")?,
                        })
                    }
                    Some(_) => Err(invalid(InvalidReason::Batch)),
                    None => {
                        // Also accept the SDK object form `{host, boot, runtime}` without `kind`.
                        check_allowed_keys(map, &["host", "boot", "runtime"])?;
                        let host = req_id(map, "host")?;
                        match (map.get("boot"), map.get("runtime")) {
                            (None, None) => Ok(ClockDomain::HostMonotonic { host }),
                            (Some(_), None) => Ok(ClockDomain::BootMonotonic {
                                host,
                                boot: req_id(map, "boot")?,
                            }),
                            (Some(_), Some(_)) => Ok(ClockDomain::RuntimeMonotonic {
                                host,
                                boot: req_id(map, "boot")?,
                                runtime: req_id(map, "runtime")?,
                            }),
                            (None, Some(_)) => Err(invalid(InvalidReason::Batch)),
                        }
                    }
                }
            }
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// Trace/record clock stamp (`C01-3`): `{wall_ns, mono_ns, domain, uncertainty_ns}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClockStamp {
    pub wall_ns: i64,
    pub mono_ns: u64,
    pub domain: ClockDomain,
    pub uncertainty_ns: u64,
}

impl ClockStamp {
    fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "wall_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.wall_ns)),
        );
        obj.insert(
            "mono_ns".to_owned(),
            JsonValue::String(format_canonical_u64(self.mono_ns)),
        );
        obj.insert("domain".to_owned(), self.domain.to_json_value());
        obj.insert(
            "uncertainty_ns".to_owned(),
            JsonValue::String(format_canonical_u64(self.uncertainty_ns)),
        );
        JsonValue::Object(obj)
    }

    fn from_json_value(v: &JsonValue) -> Result<ClockStamp, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(map, &["wall_ns", "mono_ns", "domain", "uncertainty_ns"])?;
        Ok(ClockStamp {
            wall_ns: req_canonical_i64(map, "wall_ns")?,
            mono_ns: req_canonical_u64(map, "mono_ns")?,
            domain: ClockDomain::from_json_value(req_field(map, "domain")?)?,
            uncertainty_ns: req_canonical_u64(map, "uncertainty_ns")?,
        })
    }
}

/// Computes the nanosecond duration between `start` and `end` (`C01-3`).
///
/// Strictly refuses subtraction across unlike clock domains (e.g. different hosts, different boots,
/// different runtimes, or monotonic vs wall clock). For monotonic domains, refuses backward
/// timestamps (`end.mono_ns < start.mono_ns`) and `i64` overflow. For `WallUnixNs`, computes the
/// overflow-checked signed difference `end.wall_ns - start.wall_ns`.
pub fn duration_between(start: &ClockStamp, end: &ClockStamp) -> Result<i64, Fault> {
    if start.domain != end.domain {
        return Err(invalid(InvalidReason::Batch));
    }
    match &start.domain {
        ClockDomain::WallUnixNs => end
            .wall_ns
            .checked_sub(start.wall_ns)
            .ok_or_else(|| invalid(InvalidReason::Batch)),
        ClockDomain::HostMonotonic { .. }
        | ClockDomain::BootMonotonic { .. }
        | ClockDomain::RuntimeMonotonic { .. } => {
            let diff = end
                .mono_ns
                .checked_sub(start.mono_ns)
                .ok_or_else(|| invalid(InvalidReason::Batch))?;
            i64::try_from(diff).map_err(|_| invalid(InvalidReason::Batch))
        }
    }
}

// ------------------------------------------------------------------------------------------------
// WireCursor (`C01-5`) and WireReceipt
// ------------------------------------------------------------------------------------------------

/// Wire representation of [`Cursor`] (`C01-5`, ruling R-5): `group` is 32 lowercase hex digits and
/// `index` is ALWAYS a canonical decimal string (never a JSON number).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WireCursor {
    pub group: Id,
    pub index: u64,
}

impl WireCursor {
    pub const fn new(cursor: Cursor) -> WireCursor {
        WireCursor {
            group: cursor.group,
            index: cursor.index,
        }
    }

    pub const fn into_cursor(self) -> Cursor {
        Cursor {
            group: self.group,
            index: self.index,
        }
    }

    /// Encodes `self` as canonical JSON `{"group":"<32 hex>","index":"<decimal u64>"}`.
    pub fn encode_canonical_json(&self) -> Vec<u8> {
        self.to_json_value().to_canonical_bytes()
    }

    /// Strictly decodes a `WireCursor` from JSON bytes, rejecting JSON numbers/nulls/leading zeros
    /// for `index` and rejecting zero/malformed IDs for `group`.
    pub fn decode_json(raw: &[u8]) -> Result<WireCursor, Fault> {
        let v = parse_json(raw)?;
        Self::from_json_value(&v)
    }

    fn to_json_value(self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "group".to_owned(),
            JsonValue::String(self.group.to_string()),
        );
        obj.insert(
            "index".to_owned(),
            JsonValue::String(format_canonical_u64(self.index)),
        );
        JsonValue::Object(obj)
    }

    fn from_json_value(v: &JsonValue) -> Result<WireCursor, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(map, &["group", "index"])?;
        Ok(WireCursor {
            group: req_id(map, "group")?,
            index: req_canonical_u64(map, "index")?,
        })
    }
}

impl From<Cursor> for WireCursor {
    fn from(c: Cursor) -> WireCursor {
        WireCursor::new(c)
    }
}

impl From<WireCursor> for Cursor {
    fn from(c: WireCursor) -> Cursor {
        c.into_cursor()
    }
}

/// Per-signal retention deadline in [`WireReceipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireSignalDeadline {
    pub kind: Signal,
    pub retain_until_ns: u64,
}

/// Wire representation of a public [`crate::Receipt`] (`C01-5`, `C03-7`), carrying `cursor` as a
/// [`WireCursor`] and all nanosecond deadlines as canonical decimal strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireReceipt {
    pub version: u8,
    pub batch_id: Id,
    pub hash: BatchHash,
    pub cursor: WireCursor,
    pub retain_until_ns: u64,
    pub signal_deadlines: Vec<WireSignalDeadline>,
    pub dedup_until_ns: u64,
    pub historical: bool,
}

impl WireReceipt {
    pub fn from_receipt(receipt: &crate::Receipt) -> WireReceipt {
        let mut signal_deadlines = Vec::new();
        for signal in Signal::ALL {
            let dl = receipt.deadline(signal);
            if dl != 0 {
                signal_deadlines.push(WireSignalDeadline {
                    kind: signal,
                    retain_until_ns: dl,
                });
            }
        }
        WireReceipt {
            version: receipt.version,
            batch_id: receipt.batch_id,
            hash: receipt.hash,
            cursor: WireCursor::new(receipt.cursor),
            retain_until_ns: receipt.retain_until_ns,
            signal_deadlines,
            dedup_until_ns: receipt.dedup_until_ns,
            historical: false,
        }
    }

    pub fn to_receipt(&self) -> Result<crate::Receipt, Fault> {
        if self.version != RECEIPT_VERSION {
            return Err(Fault::from(Cause::Unsupported));
        }
        let mut deadlines = [0u64; SIGNALS];
        let mut seen = [false; SIGNALS];
        for sd in &self.signal_deadlines {
            let idx = usize::from(sd.kind.code());
            if seen[idx] {
                return Err(invalid(InvalidReason::Batch));
            }
            seen[idx] = true;
            deadlines[idx] = sd.retain_until_ns;
        }
        Ok(crate::Receipt {
            version: self.version,
            batch_id: self.batch_id,
            hash: self.hash,
            cursor: self.cursor.into_cursor(),
            retain_until_ns: self.retain_until_ns,
            signal_deadlines: deadlines,
            dedup_until_ns: self.dedup_until_ns,
        })
    }

    pub fn encode_canonical_json(&self) -> Vec<u8> {
        let mut obj = BTreeMap::new();
        obj.insert(
            "version".to_owned(),
            JsonValue::Number(self.version.to_string()),
        );
        obj.insert(
            "batch_id".to_owned(),
            JsonValue::String(self.batch_id.to_string()),
        );
        obj.insert("hash".to_owned(), JsonValue::String(self.hash.to_string()));
        obj.insert("cursor".to_owned(), self.cursor.to_json_value());
        obj.insert(
            "retain_until_ns".to_owned(),
            JsonValue::String(format_canonical_u64(self.retain_until_ns)),
        );
        let dls: Vec<JsonValue> = self
            .signal_deadlines
            .iter()
            .map(|sd| {
                let mut m = BTreeMap::new();
                m.insert(
                    "kind".to_owned(),
                    JsonValue::String(sd.kind.as_str().to_owned()),
                );
                m.insert(
                    "retain_until_ns".to_owned(),
                    JsonValue::String(format_canonical_u64(sd.retain_until_ns)),
                );
                JsonValue::Object(m)
            })
            .collect();
        obj.insert("signal_deadlines".to_owned(), JsonValue::Array(dls));
        obj.insert(
            "dedup_until_ns".to_owned(),
            JsonValue::String(format_canonical_u64(self.dedup_until_ns)),
        );
        if self.historical {
            obj.insert("historical".to_owned(), JsonValue::Bool(true));
        }
        JsonValue::Object(obj).to_canonical_bytes()
    }

    pub fn decode_json(raw: &[u8]) -> Result<WireReceipt, Fault> {
        let v = parse_json(raw)?;
        let map = req_object(&v)?;
        check_allowed_keys(
            map,
            &[
                "version",
                "batch_id",
                "hash",
                "cursor",
                "retain_until_ns",
                "signal_deadlines",
                "dedup_until_ns",
                "historical",
            ],
        )?;
        let ver_u64 = req_json_u64(map, "version")?;
        if ver_u64 != u64::from(RECEIPT_VERSION) {
            return Err(Fault::from(Cause::Unsupported));
        }
        let hash_bytes = parse_hash_hex(req_str(req_field(map, "hash")?)?)?;
        let dls_arr = req_array(req_field(map, "signal_deadlines")?)?;
        let mut signal_deadlines = Vec::with_capacity(dls_arr.len());
        let mut seen = BTreeSet::new();
        for item in dls_arr {
            let im = req_object(item)?;
            check_allowed_keys(im, &["kind", "retain_until_ns"])?;
            let kind = req_signal(im, "kind")?;
            if !seen.insert(kind) {
                return Err(invalid(InvalidReason::Batch));
            }
            signal_deadlines.push(WireSignalDeadline {
                kind,
                retain_until_ns: req_canonical_u64(im, "retain_until_ns")?,
            });
        }
        let historical = match map.get("historical") {
            None => false,
            Some(hv) => req_bool(hv)?,
        };
        Ok(WireReceipt {
            version: RECEIPT_VERSION,
            batch_id: req_id(map, "batch_id")?,
            hash: BatchHash::from_stored(hash_bytes),
            cursor: WireCursor::from_json_value(req_field(map, "cursor")?)?,
            retain_until_ns: req_canonical_u64(map, "retain_until_ns")?,
            signal_deadlines,
            dedup_until_ns: req_canonical_u64(map, "dedup_until_ns")?,
            historical,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// Native histogram wire codec (`C01-6`)
// ------------------------------------------------------------------------------------------------

fn reset_hint_to_str(h: CounterResetHint) -> &'static str {
    match h {
        CounterResetHint::Unknown => "unknown",
        CounterResetHint::Reset => "reset",
        CounterResetHint::NotReset => "not_reset",
        CounterResetHint::Gauge => "gauge",
    }
}

fn parse_reset_hint(s: &str) -> Result<CounterResetHint, Fault> {
    match s {
        "unknown" => Ok(CounterResetHint::Unknown),
        "reset" => Ok(CounterResetHint::Reset),
        "not_reset" => Ok(CounterResetHint::NotReset),
        "gauge" => Ok(CounterResetHint::Gauge),
        _ => Err(invalid(InvalidReason::Batch)),
    }
}

fn spans_to_json(spans: &[HistogramSpan]) -> JsonValue {
    JsonValue::Array(
        spans
            .iter()
            .map(|s| {
                let mut m = BTreeMap::new();
                m.insert("offset".to_owned(), JsonValue::Number(s.offset.to_string()));
                m.insert("length".to_owned(), JsonValue::Number(s.length.to_string()));
                JsonValue::Object(m)
            })
            .collect(),
    )
}

fn spans_from_json(v: &JsonValue) -> Result<Vec<HistogramSpan>, Fault> {
    let arr = req_array(v)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let m = req_object(item)?;
        check_allowed_keys(m, &["offset", "length"])?;
        let offset = req_json_i32(m, "offset")?;
        let length = req_json_u32(m, "length")?;
        out.push(HistogramSpan { offset, length });
    }
    Ok(out)
}

fn histogram_to_json_value(h: &NativeHistogram) -> Result<JsonValue, Fault> {
    h.validate()?;
    let mut obj = BTreeMap::new();
    obj.insert("schema".to_owned(), JsonValue::Number(h.schema.to_string()));
    obj.insert(
        "zero_threshold".to_owned(),
        JsonValue::String(format_float_bits_hex(h.zero_threshold_bits)),
    );
    obj.insert(
        "sum".to_owned(),
        JsonValue::String(format_float_bits_hex(h.sum_bits)),
    );
    obj.insert(
        "reset_hint".to_owned(),
        JsonValue::String(reset_hint_to_str(h.reset_hint).to_owned()),
    );
    obj.insert(
        "positive_spans".to_owned(),
        spans_to_json(&h.positive_spans),
    );
    obj.insert(
        "negative_spans".to_owned(),
        spans_to_json(&h.negative_spans),
    );
    if !h.custom_bounds_bits.is_empty() {
        obj.insert(
            "custom_bounds".to_owned(),
            JsonValue::Array(
                h.custom_bounds_bits
                    .iter()
                    .map(|&b| JsonValue::String(format_float_bits_hex(b)))
                    .collect(),
            ),
        );
    }
    if h.stale {
        obj.insert("stale".to_owned(), JsonValue::Bool(true));
    }
    match &h.flavor {
        HistogramFlavor::Integer {
            count,
            zero_count,
            positive_buckets,
            negative_buckets,
        } => {
            obj.insert("flavor".to_owned(), JsonValue::String("int".to_owned()));
            obj.insert(
                "count".to_owned(),
                JsonValue::String(format_canonical_u64(*count)),
            );
            obj.insert(
                "zero_count".to_owned(),
                JsonValue::String(format_canonical_u64(*zero_count)),
            );
            match (positive_buckets, negative_buckets) {
                (IntegerBuckets::Delta(pos), IntegerBuckets::Delta(neg)) => {
                    obj.insert(
                        "positive_deltas".to_owned(),
                        JsonValue::Array(
                            pos.iter()
                                .map(|&d| JsonValue::String(format_canonical_i64(d)))
                                .collect(),
                        ),
                    );
                    obj.insert(
                        "negative_deltas".to_owned(),
                        JsonValue::Array(
                            neg.iter()
                                .map(|&d| JsonValue::String(format_canonical_i64(d)))
                                .collect(),
                        ),
                    );
                }
                (IntegerBuckets::Absolute(pos), IntegerBuckets::Absolute(neg)) => {
                    obj.insert(
                        "positive_counts".to_owned(),
                        JsonValue::Array(
                            pos.iter()
                                .map(|&c| JsonValue::String(format_canonical_u64(c)))
                                .collect(),
                        ),
                    );
                    obj.insert(
                        "negative_counts".to_owned(),
                        JsonValue::Array(
                            neg.iter()
                                .map(|&c| JsonValue::String(format_canonical_u64(c)))
                                .collect(),
                        ),
                    );
                }
                _ => return Err(invalid(InvalidReason::Batch)),
            }
        }
        HistogramFlavor::Float {
            count_bits,
            zero_count_bits,
            positive_buckets,
            negative_buckets,
        } => {
            obj.insert("flavor".to_owned(), JsonValue::String("float".to_owned()));
            obj.insert(
                "count".to_owned(),
                JsonValue::String(format_float_bits_hex(*count_bits)),
            );
            obj.insert(
                "zero_count".to_owned(),
                JsonValue::String(format_float_bits_hex(*zero_count_bits)),
            );
            obj.insert(
                "positive_buckets".to_owned(),
                JsonValue::Array(
                    positive_buckets
                        .iter()
                        .map(|&b| JsonValue::String(format_float_bits_hex(b)))
                        .collect(),
                ),
            );
            obj.insert(
                "negative_buckets".to_owned(),
                JsonValue::Array(
                    negative_buckets
                        .iter()
                        .map(|&b| JsonValue::String(format_float_bits_hex(b)))
                        .collect(),
                ),
            );
        }
    }
    Ok(JsonValue::Object(obj))
}

fn histogram_from_json_value(v: &JsonValue) -> Result<NativeHistogram, Fault> {
    let map = req_object(v)?;
    let flavor_tag = req_str(req_field(map, "flavor")?)?;
    let schema = req_json_i32(map, "schema")?;
    let zero_threshold_bits = req_float_bits(map, "zero_threshold")?;
    let sum_bits = req_float_bits(map, "sum")?;
    let reset_hint = parse_reset_hint(req_str(req_field(map, "reset_hint")?)?)?;
    let positive_spans = spans_from_json(req_field(map, "positive_spans")?)?;
    let negative_spans = spans_from_json(req_field(map, "negative_spans")?)?;
    let custom_bounds_bits = match map.get("custom_bounds") {
        None => Vec::new(),
        Some(cb) => {
            let arr = req_array(cb)?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(parse_float_bits_hex(req_str(item)?)?);
            }
            out
        }
    };
    let stale = match map.get("stale") {
        None => false,
        Some(sv) => req_bool(sv)?,
    };

    let flavor = match flavor_tag {
        "int" => {
            check_allowed_keys(
                map,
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
                ],
            )?;
            let count = req_canonical_u64(map, "count")?;
            let zero_count = req_canonical_u64(map, "zero_count")?;
            let has_deltas =
                map.contains_key("positive_deltas") || map.contains_key("negative_deltas");
            let has_counts =
                map.contains_key("positive_counts") || map.contains_key("negative_counts");
            if has_deltas && has_counts {
                return Err(invalid(InvalidReason::Batch));
            }
            let (positive_buckets, negative_buckets) = if has_counts {
                let pos = parse_canonical_u64_array(req_field(map, "positive_counts")?)?;
                let neg = parse_canonical_u64_array(req_field(map, "negative_counts")?)?;
                (IntegerBuckets::Absolute(pos), IntegerBuckets::Absolute(neg))
            } else {
                let pos = parse_canonical_i64_array(req_field(map, "positive_deltas")?)?;
                let neg = parse_canonical_i64_array(req_field(map, "negative_deltas")?)?;
                (IntegerBuckets::Delta(pos), IntegerBuckets::Delta(neg))
            };
            HistogramFlavor::Integer {
                count,
                zero_count,
                positive_buckets,
                negative_buckets,
            }
        }
        "float" => {
            check_allowed_keys(
                map,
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
                    "positive_buckets",
                    "negative_buckets",
                ],
            )?;
            let count_bits = req_float_bits(map, "count")?;
            let zero_count_bits = req_float_bits(map, "zero_count")?;
            let positive_buckets = parse_float_bits_array(req_field(map, "positive_buckets")?)?;
            let negative_buckets = parse_float_bits_array(req_field(map, "negative_buckets")?)?;
            HistogramFlavor::Float {
                count_bits,
                zero_count_bits,
                positive_buckets,
                negative_buckets,
            }
        }
        _ => return Err(invalid(InvalidReason::Batch)),
    };

    let hist = NativeHistogram {
        schema,
        zero_threshold_bits,
        sum_bits,
        reset_hint,
        positive_spans,
        negative_spans,
        custom_bounds_bits,
        stale,
        flavor,
    };
    hist.validate()?;
    Ok(hist)
}

/// Validates and encodes a [`NativeHistogram`] into canonical wire JSON (`C01-6`).
pub fn encode_native_histogram_json(hist: &NativeHistogram) -> Result<Vec<u8>, Fault> {
    Ok(histogram_to_json_value(hist)?.to_canonical_bytes())
}

/// Strictly decodes and validates a [`NativeHistogram`] from wire JSON BEFORE ACK (`C01-6`).
pub fn decode_native_histogram_json(raw: &[u8]) -> Result<NativeHistogram, Fault> {
    let v = parse_json(raw)?;
    histogram_from_json_value(&v)
}

// ------------------------------------------------------------------------------------------------
// Closed C04 telemetry payloads (`C04-1`)
// ------------------------------------------------------------------------------------------------

/// Tagged sample kind for [`MetricPoint`] (C04).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MetricSampleKind {
    Float,
    Count,
    Stale,
    IntegerHistogram,
    FloatHistogram,
}

impl MetricSampleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            MetricSampleKind::Float => "float",
            MetricSampleKind::Count => "count",
            MetricSampleKind::Stale => "stale",
            MetricSampleKind::IntegerHistogram => "integer_histogram",
            MetricSampleKind::FloatHistogram => "float_histogram",
        }
    }

    pub fn parse(s: &str) -> Result<MetricSampleKind, Fault> {
        match s {
            "float" => Ok(MetricSampleKind::Float),
            "count" => Ok(MetricSampleKind::Count),
            "stale" => Ok(MetricSampleKind::Stale),
            "integer_histogram" => Ok(MetricSampleKind::IntegerHistogram),
            "float_histogram" => Ok(MetricSampleKind::FloatHistogram),
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// C04 `MetricPoint` payload (`Signal::Metric`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricPoint {
    pub name: String,
    pub labels: Labels,
    pub sample_kind: MetricSampleKind,
    pub value: Value,
    pub unit: String,
    pub metric_type: String,
    pub exemplar_trace_id: Option<Id>,
    pub exemplar_span_id: Option<SpanId>,
}

impl MetricPoint {
    /// Canonical metric owner key (`ingestion-v1.md`: canonical JSON of name and sorted labels).
    /// Independent of producer identity (`C04-1`).
    pub fn series_owner_key(&self) -> Vec<u8> {
        let mut obj = BTreeMap::new();
        obj.insert("name".to_owned(), JsonValue::String(self.name.clone()));
        obj.insert("labels".to_owned(), labels_to_json(&self.labels));
        JsonValue::Object(obj).to_canonical_bytes()
    }

    pub fn validate(&self) -> Result<(), Fault> {
        if self.name.is_empty() || self.metric_type.is_empty() {
            return Err(invalid(InvalidReason::Batch));
        }
        match (self.sample_kind, &self.value) {
            (MetricSampleKind::Float, Value::Float { .. }) => Ok(()),
            (MetricSampleKind::Count, Value::Count(_)) => Ok(()),
            (MetricSampleKind::Stale, Value::Float { bits }) if *bits == STALE_NAN_BITS => Ok(()),
            (MetricSampleKind::IntegerHistogram, Value::Histogram(h)) if !h.is_float() => {
                h.validate()
            }
            (MetricSampleKind::FloatHistogram, Value::Histogram(h)) if h.is_float() => h.validate(),
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert("name".to_owned(), JsonValue::String(self.name.clone()));
        obj.insert("labels".to_owned(), labels_to_json(&self.labels));
        obj.insert(
            "sample_kind".to_owned(),
            JsonValue::String(self.sample_kind.as_str().to_owned()),
        );
        let val_json = match (self.sample_kind, &self.value) {
            (MetricSampleKind::Float, Value::Float { bits }) => {
                JsonValue::String(format_float_bits_hex(*bits))
            }
            (MetricSampleKind::Count, Value::Count(n)) => {
                JsonValue::String(format_canonical_u64(*n))
            }
            (MetricSampleKind::Stale, Value::Float { bits }) => {
                JsonValue::String(format_float_bits_hex(*bits))
            }
            (
                MetricSampleKind::IntegerHistogram | MetricSampleKind::FloatHistogram,
                Value::Histogram(h),
            ) => histogram_to_json_value(h)?,
            _ => return Err(invalid(InvalidReason::Batch)),
        };
        obj.insert("value".to_owned(), val_json);
        obj.insert("unit".to_owned(), JsonValue::String(self.unit.clone()));
        obj.insert(
            "type".to_owned(),
            JsonValue::String(self.metric_type.clone()),
        );
        if let Some(tid) = self.exemplar_trace_id {
            obj.insert(
                "exemplar_trace_id".to_owned(),
                JsonValue::String(tid.to_string()),
            );
        }
        if let Some(sid) = self.exemplar_span_id {
            obj.insert(
                "exemplar_span_id".to_owned(),
                JsonValue::String(sid.to_string()),
            );
        }
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<MetricPoint, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
                "name",
                "labels",
                "sample_kind",
                "value",
                "unit",
                "type",
                "exemplar_trace_id",
                "exemplar_span_id",
            ],
        )?;
        let name = req_nonempty_str(map, "name")?;
        let labels = parse_labels_json(req_field(map, "labels")?)?;
        let sample_kind = MetricSampleKind::parse(req_str(req_field(map, "sample_kind")?)?)?;
        let value = match sample_kind {
            MetricSampleKind::Float => Value::Float {
                bits: req_float_bits(map, "value")?,
            },
            MetricSampleKind::Count => Value::Count(req_canonical_u64(map, "value")?),
            MetricSampleKind::Stale => match map.get("value") {
                None | Some(JsonValue::Null) => Value::stale_float(),
                Some(sv) => {
                    let bits = parse_float_bits_hex(req_str(sv)?)?;
                    if bits != STALE_NAN_BITS {
                        return Err(invalid(InvalidReason::Batch));
                    }
                    Value::stale_float()
                }
            },
            MetricSampleKind::IntegerHistogram => {
                let hist = histogram_from_json_value(req_field(map, "value")?)?;
                if hist.is_float() {
                    return Err(invalid(InvalidReason::Batch));
                }
                Value::Histogram(Box::new(hist))
            }
            MetricSampleKind::FloatHistogram => {
                let hist = histogram_from_json_value(req_field(map, "value")?)?;
                if !hist.is_float() {
                    return Err(invalid(InvalidReason::Batch));
                }
                Value::Histogram(Box::new(hist))
            }
        };
        let unit = req_str(req_field(map, "unit")?)?.to_owned();
        let metric_type = req_nonempty_str(map, "type")?;
        let exemplar_trace_id = opt_id(map, "exemplar_trace_id")?;
        let exemplar_span_id = opt_span_id(map, "exemplar_span_id")?;
        let point = MetricPoint {
            name,
            labels,
            sample_kind,
            value,
            unit,
            metric_type,
            exemplar_trace_id,
            exemplar_span_id,
        };
        point.validate()?;
        Ok(point)
    }
}

/// C04 `LogRecord` payload (`Signal::Log`).
/// Keeps `stream_labels`, `fields`, and `metadata` strictly distinct, and carries an immutable
/// `rendered_line` produced once from `(template_id, template_revision)` and safe fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    pub timestamp_ns: i64,
    pub severity: String,
    pub template_id: Id,
    pub template_revision: u64,
    pub fields: Labels,
    pub rendered_line: String,
    pub stream_labels: Labels,
    pub metadata: Labels,
    pub source_class: SourceClass,
    pub trace_id: Option<Id>,
    pub span_id: Option<SpanId>,
    pub run_id: Option<Id>,
}

impl LogRecord {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.severity.is_empty() || self.template_revision == 0 {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "timestamp_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.timestamp_ns)),
        );
        obj.insert(
            "severity".to_owned(),
            JsonValue::String(self.severity.clone()),
        );
        obj.insert(
            "template_id".to_owned(),
            JsonValue::String(self.template_id.to_string()),
        );
        obj.insert(
            "template_revision".to_owned(),
            JsonValue::String(format_canonical_u64(self.template_revision)),
        );
        obj.insert("fields".to_owned(), labels_to_json(&self.fields));
        obj.insert(
            "rendered_line".to_owned(),
            JsonValue::String(self.rendered_line.clone()),
        );
        obj.insert(
            "stream_labels".to_owned(),
            labels_to_json(&self.stream_labels),
        );
        obj.insert("metadata".to_owned(), labels_to_json(&self.metadata));
        obj.insert(
            "source_class".to_owned(),
            JsonValue::String(source_class_to_str(self.source_class).to_owned()),
        );
        if let Some(id) = self.trace_id {
            obj.insert("trace_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.span_id {
            obj.insert("span_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.run_id {
            obj.insert("run_id".to_owned(), JsonValue::String(id.to_string()));
        }
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<LogRecord, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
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
        )?;
        let rec = LogRecord {
            timestamp_ns: req_canonical_i64(map, "timestamp_ns")?,
            severity: req_nonempty_str(map, "severity")?,
            template_id: req_id(map, "template_id")?,
            template_revision: req_canonical_u64(map, "template_revision")?,
            fields: parse_labels_json(req_field(map, "fields")?)?,
            rendered_line: req_str(req_field(map, "rendered_line")?)?.to_owned(),
            // `ingestion-v1.md`: an empty SDK log-label object `{}` normalizes to `[]`; nonempty maps deny.
            stream_labels: parse_log_labels_json(req_field(map, "stream_labels")?)?,
            metadata: parse_labels_json(req_field(map, "metadata")?)?,
            source_class: parse_source_class(req_str(req_field(map, "source_class")?)?)?,
            trace_id: opt_id(map, "trace_id")?,
            span_id: opt_span_id(map, "span_id")?,
            run_id: opt_id(map, "run_id")?,
        };
        rec.validate()?;
        Ok(rec)
    }
}

/// Closed status of a [`Span`] (C04: explicit incomplete-end / cancel status).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpanStatus {
    Ok,
    Error,
    Incomplete,
    Cancelled,
}

impl SpanStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            SpanStatus::Ok => "ok",
            SpanStatus::Error => "error",
            SpanStatus::Incomplete => "incomplete",
            SpanStatus::Cancelled => "cancelled",
        }
    }

    pub fn parse(s: &str) -> Result<SpanStatus, Fault> {
        match s {
            "ok" => Ok(SpanStatus::Ok),
            "error" => Ok(SpanStatus::Error),
            "incomplete" => Ok(SpanStatus::Incomplete),
            "cancelled" => Ok(SpanStatus::Cancelled),
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// Link carried by a [`Span`] (non-authorizing reference to another span).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpanLink {
    pub trace_id: Id,
    pub span_id: SpanId,
}

/// C04 `Span` payload (`Signal::Span`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub trace_id: Id,
    pub span_id: SpanId,
    pub parent_span_id: Option<SpanId>,
    pub kind: String,
    pub operation: String,
    pub start: ClockStamp,
    /// Nullable when `status` is [`SpanStatus::Incomplete`] or [`SpanStatus::Cancelled`] (C04).
    pub end: Option<ClockStamp>,
    pub status: SpanStatus,
    pub dependency_alias: Option<String>,
    pub links: Vec<SpanLink>,
    pub sample_probability_bits: u64,
    pub sampled: bool,
    pub job_run_id: Option<Id>,
    pub replay_id: Option<Id>,
    pub profile_id: Option<Id>,
}

impl Span {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.kind.is_empty() || self.operation.is_empty() {
            return Err(invalid(InvalidReason::Batch));
        }
        match &self.end {
            None => {
                if !matches!(self.status, SpanStatus::Incomplete | SpanStatus::Cancelled) {
                    return Err(invalid(InvalidReason::Batch));
                }
            }
            Some(end) => {
                let dur = duration_between(&self.start, end)?;
                if dur < 0 {
                    return Err(invalid(InvalidReason::Batch));
                }
            }
        }
        let prob = f64::from_bits(self.sample_probability_bits);
        if !prob.is_finite() || !(0.0..=1.0).contains(&prob) {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "trace_id".to_owned(),
            JsonValue::String(self.trace_id.to_string()),
        );
        obj.insert(
            "span_id".to_owned(),
            JsonValue::String(self.span_id.to_string()),
        );
        if let Some(p) = self.parent_span_id {
            obj.insert(
                "parent_span_id".to_owned(),
                JsonValue::String(p.to_string()),
            );
        }
        obj.insert("kind".to_owned(), JsonValue::String(self.kind.clone()));
        obj.insert(
            "operation".to_owned(),
            JsonValue::String(self.operation.clone()),
        );
        obj.insert("start".to_owned(), self.start.to_json_value());
        obj.insert(
            "end".to_owned(),
            match &self.end {
                Some(e) => e.to_json_value(),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            "status".to_owned(),
            JsonValue::String(self.status.as_str().to_owned()),
        );
        if let Some(ref dep) = self.dependency_alias {
            obj.insert(
                "dependency_alias".to_owned(),
                JsonValue::String(dep.clone()),
            );
        }
        obj.insert(
            "links".to_owned(),
            JsonValue::Array(
                self.links
                    .iter()
                    .map(|l| {
                        let mut m = BTreeMap::new();
                        m.insert(
                            "trace_id".to_owned(),
                            JsonValue::String(l.trace_id.to_string()),
                        );
                        m.insert(
                            "span_id".to_owned(),
                            JsonValue::String(l.span_id.to_string()),
                        );
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "sample_probability".to_owned(),
            JsonValue::String(format_float_bits_hex(self.sample_probability_bits)),
        );
        obj.insert("sampled".to_owned(), JsonValue::Bool(self.sampled));
        if let Some(id) = self.job_run_id {
            obj.insert("job_run_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.replay_id {
            obj.insert("replay_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.profile_id {
            obj.insert("profile_id".to_owned(), JsonValue::String(id.to_string()));
        }
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<Span, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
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
        )?;
        let links_arr = req_array(req_field(map, "links")?)?;
        let mut links = Vec::with_capacity(links_arr.len());
        for item in links_arr {
            let lm = req_object(item)?;
            check_allowed_keys(lm, &["trace_id", "span_id"])?;
            links.push(SpanLink {
                trace_id: req_id(lm, "trace_id")?,
                span_id: req_span_id(lm, "span_id")?,
            });
        }
        let end = match map.get("end") {
            None | Some(JsonValue::Null) => None,
            Some(ev) => Some(ClockStamp::from_json_value(ev)?),
        };
        let span = Span {
            trace_id: req_id(map, "trace_id")?,
            span_id: req_span_id(map, "span_id")?,
            parent_span_id: opt_span_id(map, "parent_span_id")?,
            kind: req_nonempty_str(map, "kind")?,
            operation: req_nonempty_str(map, "operation")?,
            start: ClockStamp::from_json_value(req_field(map, "start")?)?,
            end,
            status: SpanStatus::parse(req_str(req_field(map, "status")?)?)?,
            dependency_alias: opt_str(map, "dependency_alias")?,
            links,
            sample_probability_bits: req_float_bits(map, "sample_probability")?,
            sampled: req_bool(req_field(map, "sampled")?)?,
            job_run_id: opt_id(map, "job_run_id")?,
            replay_id: opt_id(map, "replay_id")?,
            profile_id: opt_id(map, "profile_id")?,
        };
        span.validate()?;
        Ok(span)
    }
}

/// Sanitized stack frame of an [`ErrorOccurrence`] (C04: bounded metadata only; no source text,
/// locals, or heap values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedFrame {
    pub module_id: String,
    pub function: String,
    /// Project-relative artifact identity (never an absolute path or traversal).
    pub artifact_id: String,
    pub line: u32,
    pub column: Option<u32>,
    pub in_app: bool,
    pub is_async: bool,
}

impl SanitizedFrame {
    fn validate(&self) -> Result<(), Fault> {
        if self.module_id.is_empty()
            || self.function.is_empty()
            || self.line == 0
            || !is_safe_artifact_path(&self.artifact_id)
        {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "module_id".to_owned(),
            JsonValue::String(self.module_id.clone()),
        );
        m.insert(
            "function".to_owned(),
            JsonValue::String(self.function.clone()),
        );
        m.insert(
            "artifact_id".to_owned(),
            JsonValue::String(self.artifact_id.clone()),
        );
        m.insert("line".to_owned(), JsonValue::Number(self.line.to_string()));
        m.insert(
            "column".to_owned(),
            match self.column {
                Some(c) => JsonValue::Number(c.to_string()),
                None => JsonValue::Null,
            },
        );
        m.insert("in_app".to_owned(), JsonValue::Bool(self.in_app));
        m.insert("async".to_owned(), JsonValue::Bool(self.is_async));
        JsonValue::Object(m)
    }

    fn from_json_value(v: &JsonValue) -> Result<SanitizedFrame, Fault> {
        let fm = req_object(v)?;
        check_allowed_keys(
            fm,
            &[
                "module_id",
                "function",
                "artifact_id",
                "line",
                "column",
                "in_app",
                "async",
            ],
        )?;
        let frame = SanitizedFrame {
            module_id: req_str(req_field(fm, "module_id")?)?.to_owned(),
            function: req_str(req_field(fm, "function")?)?.to_owned(),
            artifact_id: req_str(req_field(fm, "artifact_id")?)?.to_owned(),
            line: req_json_u32(fm, "line")?,
            column: opt_json_u32(fm, "column")?,
            in_app: req_bool(req_field(fm, "in_app")?)?,
            is_async: req_bool(req_field(fm, "async")?)?,
        };
        frame.validate()?;
        Ok(frame)
    }
}

/// Closed edge kind in an SDK [`ExceptionGraph`] (`ingestion-v1.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExceptionEdgeKind {
    Cause,
    Context,
    Group,
}

impl ExceptionEdgeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            ExceptionEdgeKind::Cause => "cause",
            ExceptionEdgeKind::Context => "context",
            ExceptionEdgeKind::Group => "group",
        }
    }

    pub fn parse(s: &str) -> Result<ExceptionEdgeKind, Fault> {
        match s {
            "cause" => Ok(ExceptionEdgeKind::Cause),
            "context" => Ok(ExceptionEdgeKind::Context),
            "group" => Ok(ExceptionEdgeKind::Group),
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// One node in an SDK [`ExceptionGraph`] (`ingestion-v1.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExceptionNode {
    pub id: u32,
    pub exception_class: String,
    pub frames: Vec<SanitizedFrame>,
    pub context_suppressed: bool,
}

/// One directed edge in an SDK [`ExceptionGraph`] (`ingestion-v1.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExceptionEdge {
    pub from: u32,
    pub to: u32,
    pub kind: ExceptionEdgeKind,
    pub ordinal: Option<u32>,
}

/// Closed allowlisted SDK exception-graph truncation/capture reasons (`ingestion-v1.md`).
const EXCEPTION_GRAPH_REASONS: [&str; 17] = [
    "cycle",
    "node_limit",
    "frame_limit",
    "group_limit",
    "unknown_throw",
    "project_root_unconfigured",
    "frame_not_project_safe",
    "foreign_or_custom_error_class",
    "safe_original_stack_unavailable",
    "stack_formatter_hooked",
    "stack_not_plain",
    "stack_unparsed",
    "native_brand_unavailable",
    "cause_accessor",
    "group_accessor",
    "safe_group_boundary_unavailable",
    "unsafe_group_container",
];

/// Closed SDK exception chain/group graph carried by [`ErrorOccurrence`] (`ingestion-v1.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExceptionGraph {
    pub nodes: Vec<ExceptionNode>,
    pub edges: Vec<ExceptionEdge>,
    pub reasons: Vec<String>,
}

impl ExceptionGraph {
    pub fn validate(&self, root_class: &str, root_frames: &[SanitizedFrame]) -> Result<(), Fault> {
        if self.nodes.is_empty()
            || self.nodes.len() > 16
            || self.edges.len() > 272
            || self.reasons.len() > 16
        {
            return Err(invalid(InvalidReason::Batch));
        }
        if self.nodes[0].exception_class != root_class || self.nodes[0].frames != root_frames {
            return Err(invalid(InvalidReason::Batch));
        }
        let mut total_frames = 0usize;
        for (i, node) in self.nodes.iter().enumerate() {
            if node.id != i as u32 || node.exception_class.is_empty() || node.frames.len() > 128 {
                return Err(invalid(InvalidReason::Batch));
            }
            for f in &node.frames {
                f.validate()?;
            }
            total_frames += node.frames.len();
        }
        if total_frames > 128 {
            return Err(invalid(InvalidReason::Batch));
        }
        let node_count = self.nodes.len() as u32;
        for edge in &self.edges {
            if edge.from >= node_count || edge.to >= node_count {
                return Err(invalid(InvalidReason::Batch));
            }
            match edge.kind {
                ExceptionEdgeKind::Group => {
                    if !matches!(edge.ordinal, Some(ord) if ord < 16) {
                        return Err(invalid(InvalidReason::Batch));
                    }
                }
                ExceptionEdgeKind::Cause | ExceptionEdgeKind::Context => {
                    if edge.ordinal.is_some() {
                        return Err(invalid(InvalidReason::Batch));
                    }
                }
            }
        }
        for reason in &self.reasons {
            if !EXCEPTION_GRAPH_REASONS.contains(&reason.as_str()) {
                return Err(invalid(InvalidReason::Batch));
            }
        }
        Ok(())
    }

    fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert(
            "nodes".to_owned(),
            JsonValue::Array(
                self.nodes
                    .iter()
                    .map(|n| {
                        let mut m = BTreeMap::new();
                        m.insert("id".to_owned(), JsonValue::Number(n.id.to_string()));
                        m.insert(
                            "exception_class".to_owned(),
                            JsonValue::String(n.exception_class.clone()),
                        );
                        m.insert(
                            "frames".to_owned(),
                            JsonValue::Array(
                                n.frames.iter().map(SanitizedFrame::to_json_value).collect(),
                            ),
                        );
                        m.insert(
                            "context_suppressed".to_owned(),
                            JsonValue::Bool(n.context_suppressed),
                        );
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "edges".to_owned(),
            JsonValue::Array(
                self.edges
                    .iter()
                    .map(|e| {
                        let mut m = BTreeMap::new();
                        m.insert("from".to_owned(), JsonValue::Number(e.from.to_string()));
                        m.insert("to".to_owned(), JsonValue::Number(e.to.to_string()));
                        m.insert(
                            "kind".to_owned(),
                            JsonValue::String(e.kind.as_str().to_owned()),
                        );
                        if let Some(ord) = e.ordinal {
                            m.insert("ordinal".to_owned(), JsonValue::Number(ord.to_string()));
                        }
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "reasons".to_owned(),
            JsonValue::Array(
                self.reasons
                    .iter()
                    .map(|r| JsonValue::String(r.clone()))
                    .collect(),
            ),
        );
        JsonValue::Object(obj)
    }

    fn from_json_value(v: &JsonValue) -> Result<ExceptionGraph, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(map, &["nodes", "edges", "reasons"])?;
        let nodes_arr = req_array(req_field(map, "nodes")?)?;
        let mut nodes = Vec::with_capacity(nodes_arr.len());
        for item in nodes_arr {
            let nm = req_object(item)?;
            check_allowed_keys(
                nm,
                &["id", "exception_class", "frames", "context_suppressed"],
            )?;
            let farr = req_array(req_field(nm, "frames")?)?;
            let mut frames = Vec::with_capacity(farr.len());
            for f in farr {
                frames.push(SanitizedFrame::from_json_value(f)?);
            }
            nodes.push(ExceptionNode {
                id: req_json_u32(nm, "id")?,
                exception_class: req_nonempty_str(nm, "exception_class")?,
                frames,
                context_suppressed: req_bool(req_field(nm, "context_suppressed")?)?,
            });
        }
        let edges_arr = req_array(req_field(map, "edges")?)?;
        let mut edges = Vec::with_capacity(edges_arr.len());
        for item in edges_arr {
            let em = req_object(item)?;
            check_allowed_keys(em, &["from", "to", "kind", "ordinal"])?;
            edges.push(ExceptionEdge {
                from: req_json_u32(em, "from")?,
                to: req_json_u32(em, "to")?,
                kind: ExceptionEdgeKind::parse(req_str(req_field(em, "kind")?)?)?,
                ordinal: opt_json_u32(em, "ordinal")?,
            });
        }
        let reasons_arr = req_array(req_field(map, "reasons")?)?;
        let mut reasons = Vec::with_capacity(reasons_arr.len());
        for item in reasons_arr {
            reasons.push(req_str(item)?.to_owned());
        }
        Ok(ExceptionGraph {
            nodes,
            edges,
            reasons,
        })
    }
}

/// C04 `ErrorOccurrence` payload (`Signal::Error`).
/// Closed DTO: exception messages, values, and locals have no fields; SDK `exception_graph`
/// nodes/edges/reasons are part of this closed payload (`ingestion-v1.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorOccurrence {
    pub occurrence_id: Id,
    pub exception_class: String,
    pub mechanism: String,
    pub frames: Vec<SanitizedFrame>,
    pub exception_graph: Option<ExceptionGraph>,
    pub template_id: Option<String>,
    pub code: Option<String>,
    pub build_id: Id,
    pub release_id: Option<Id>,
    pub handled: bool,
    pub fatal: bool,
    pub trace_id: Option<Id>,
    pub span_id: Option<SpanId>,
    pub replay_id: Option<Id>,
    pub profile_id: Option<Id>,
    pub run_id: Option<Id>,
}

impl ErrorOccurrence {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.exception_class.is_empty() || self.mechanism.is_empty() || self.frames.len() > 128 {
            return Err(invalid(InvalidReason::Batch));
        }
        for f in &self.frames {
            f.validate()?;
        }
        if let Some(ref graph) = self.exception_graph {
            graph.validate(&self.exception_class, &self.frames)?;
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "occurrence_id".to_owned(),
            JsonValue::String(self.occurrence_id.to_string()),
        );
        obj.insert(
            "exception_class".to_owned(),
            JsonValue::String(self.exception_class.clone()),
        );
        obj.insert(
            "mechanism".to_owned(),
            JsonValue::String(self.mechanism.clone()),
        );
        obj.insert(
            "frames".to_owned(),
            JsonValue::Array(
                self.frames
                    .iter()
                    .map(SanitizedFrame::to_json_value)
                    .collect(),
            ),
        );
        if let Some(ref graph) = self.exception_graph {
            obj.insert("exception_graph".to_owned(), graph.to_json_value());
        }
        if let Some(ref tid) = self.template_id {
            obj.insert("template_id".to_owned(), JsonValue::String(tid.clone()));
        }
        obj.insert(
            "code".to_owned(),
            match &self.code {
                Some(c) => JsonValue::String(c.clone()),
                None => JsonValue::Null,
            },
        );
        obj.insert(
            "build_id".to_owned(),
            JsonValue::String(self.build_id.to_string()),
        );
        if let Some(rid) = self.release_id {
            obj.insert("release_id".to_owned(), JsonValue::String(rid.to_string()));
        }
        obj.insert("handled".to_owned(), JsonValue::Bool(self.handled));
        obj.insert("fatal".to_owned(), JsonValue::Bool(self.fatal));
        if let Some(id) = self.trace_id {
            obj.insert("trace_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.span_id {
            obj.insert("span_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.replay_id {
            obj.insert("replay_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.profile_id {
            obj.insert("profile_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.run_id {
            obj.insert("run_id".to_owned(), JsonValue::String(id.to_string()));
        }
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<ErrorOccurrence, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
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
        )?;
        let frames_arr = req_array(req_field(map, "frames")?)?;
        let mut frames = Vec::with_capacity(frames_arr.len());
        for item in frames_arr {
            frames.push(SanitizedFrame::from_json_value(item)?);
        }
        let exception_graph = match map.get("exception_graph") {
            None | Some(JsonValue::Null) => None,
            Some(gv) => Some(ExceptionGraph::from_json_value(gv)?),
        };
        let err = ErrorOccurrence {
            occurrence_id: req_id(map, "occurrence_id")?,
            exception_class: req_nonempty_str(map, "exception_class")?,
            mechanism: req_nonempty_str(map, "mechanism")?,
            frames,
            exception_graph,
            template_id: opt_str(map, "template_id")?,
            code: opt_str(map, "code")?,
            build_id: req_id(map, "build_id")?,
            release_id: opt_id(map, "release_id")?,
            handled: req_bool(req_field(map, "handled")?)?,
            fatal: req_bool(req_field(map, "fatal")?)?,
            trace_id: opt_id(map, "trace_id")?,
            span_id: opt_span_id(map, "span_id")?,
            replay_id: opt_id(map, "replay_id")?,
            profile_id: opt_id(map, "profile_id")?,
            run_id: opt_id(map, "run_id")?,
        };
        err.validate()?;
        Ok(err)
    }
}

/// Closed state of a [`JobAttemptEvent`] (C04).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JobAttemptState {
    Started,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobAttemptState {
    pub const fn as_str(self) -> &'static str {
        match self {
            JobAttemptState::Started => "started",
            JobAttemptState::Succeeded => "succeeded",
            JobAttemptState::Failed => "failed",
            JobAttemptState::Cancelled => "cancelled",
        }
    }

    pub const fn is_terminal(self) -> bool {
        !matches!(self, JobAttemptState::Started)
    }

    pub fn parse(s: &str) -> Result<JobAttemptState, Fault> {
        match s {
            "started" => Ok(JobAttemptState::Started),
            "succeeded" => Ok(JobAttemptState::Succeeded),
            "failed" => Ok(JobAttemptState::Failed),
            "cancelled" => Ok(JobAttemptState::Cancelled),
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// C04 `JobAttemptEvent` payload (`Signal::JobAttempt`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobAttemptEvent {
    pub job_id: Id,
    pub run_id: Id,
    pub attempt_id: Id,
    pub schedule_key: String,
    pub ordinal: u32,
    pub producer_epoch: u64,
    pub producer_sequence: u64,
    pub state: JobAttemptState,
    pub observed_at_ns: i64,
    pub terminal_at_ns: Option<i64>,
    pub cause_trace_id: Option<Id>,
    pub cause_error_id: Option<Id>,
}

impl JobAttemptEvent {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.schedule_key.is_empty() || self.ordinal == 0 {
            return Err(invalid(InvalidReason::Batch));
        }
        if self.state.is_terminal() != self.terminal_at_ns.is_some() {
            return Err(invalid(InvalidReason::Batch));
        }
        if let Some(term) = self.terminal_at_ns
            && term < self.observed_at_ns
        {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "job_id".to_owned(),
            JsonValue::String(self.job_id.to_string()),
        );
        obj.insert(
            "run_id".to_owned(),
            JsonValue::String(self.run_id.to_string()),
        );
        obj.insert(
            "attempt_id".to_owned(),
            JsonValue::String(self.attempt_id.to_string()),
        );
        obj.insert(
            "schedule_key".to_owned(),
            JsonValue::String(self.schedule_key.clone()),
        );
        obj.insert(
            "ordinal".to_owned(),
            JsonValue::Number(self.ordinal.to_string()),
        );
        obj.insert(
            "producer_epoch".to_owned(),
            JsonValue::String(format_canonical_u64(self.producer_epoch)),
        );
        obj.insert(
            "producer_sequence".to_owned(),
            JsonValue::String(format_canonical_u64(self.producer_sequence)),
        );
        obj.insert(
            "state".to_owned(),
            JsonValue::String(self.state.as_str().to_owned()),
        );
        obj.insert(
            "observed_at_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.observed_at_ns)),
        );
        if let Some(t) = self.terminal_at_ns {
            obj.insert(
                "terminal_at_ns".to_owned(),
                JsonValue::String(format_canonical_i64(t)),
            );
        }
        if let Some(id) = self.cause_trace_id {
            obj.insert(
                "cause_trace_id".to_owned(),
                JsonValue::String(id.to_string()),
            );
        }
        if let Some(id) = self.cause_error_id {
            obj.insert(
                "cause_error_id".to_owned(),
                JsonValue::String(id.to_string()),
            );
        }
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<JobAttemptEvent, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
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
        )?;
        let ev = JobAttemptEvent {
            job_id: req_id(map, "job_id")?,
            run_id: req_id(map, "run_id")?,
            attempt_id: req_id(map, "attempt_id")?,
            schedule_key: req_nonempty_str(map, "schedule_key")?,
            ordinal: req_json_u32(map, "ordinal")?,
            producer_epoch: req_canonical_u64(map, "producer_epoch")?,
            producer_sequence: req_canonical_u64(map, "producer_sequence")?,
            state: JobAttemptState::parse(req_str(req_field(map, "state")?)?)?,
            observed_at_ns: req_canonical_i64(map, "observed_at_ns")?,
            terminal_at_ns: opt_canonical_i64(map, "terminal_at_ns")?,
            cause_trace_id: opt_id(map, "cause_trace_id")?,
            cause_error_id: opt_id(map, "cause_error_id")?,
        };
        ev.validate()?;
        Ok(ev)
    }
}

/// Closed masked node vocabulary for [`ReplayChunk`] (`docs/protocol/replay-v1.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskedNode {
    pub id: u32,
    pub parent: u32,
    pub tag: String,
    pub class: String,
    pub text: String,
}

/// Closed masked event vocabulary for [`ReplayChunk`] (`docs/protocol/replay-v1.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskedEvent {
    pub at_ns: u64,
    pub kind: String,
    pub target_node_id: Option<u32>,
    pub x: Option<i32>,
    pub y: Option<i32>,
}

/// C04 `ReplayChunk` payload (`Signal::ReplayChunk`, `docs/protocol/replay-v1.md`).
/// Closed field set with no raw DOM, HTML, attributes, CSS, URLs, or text content channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayChunk {
    pub replay_id: Id,
    pub session_id: Id,
    pub recorder_version: String,
    pub sequence: u64,
    pub previous_hash: [u8; 32],
    pub checkpoint_sequence: u64,
    pub checkpoint_hash: [u8; 32],
    pub clock: ClockStamp,
    pub nodes: Vec<MaskedNode>,
    pub events: Vec<MaskedEvent>,
    pub loss: u64,
    pub gap: bool,
    pub capture_policy_revision: u64,
}

const REPLAY_ALLOWED_TAGS: [&str; 8] = [
    "div", "span", "p", "button", "input", "section", "canvas", "masked",
];

const REPLAY_ALLOWED_EVENTS: [&str; 6] = [
    "pointer",
    "scroll",
    "resize",
    "mutation",
    "checkpoint",
    "gap",
];

impl ReplayChunk {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.recorder_version != REPLAY_RECORDER_VERSION {
            return Err(Fault::from(Cause::Unsupported));
        }
        if self.sequence == 0 || self.sequence > MAX_REPLAY_SEQUENCE {
            return Err(invalid(InvalidReason::Batch));
        }
        if self.capture_policy_revision == 0 {
            return Err(invalid(InvalidReason::Batch));
        }
        if self.clock.wall_ns == 0 || !self.clock.domain.is_monotonic() {
            return Err(invalid(InvalidReason::Batch));
        }
        let zero_hash = [0u8; 32];
        if self.sequence == 1 {
            if self.previous_hash != zero_hash
                || self.checkpoint_sequence != 1
                || self.checkpoint_hash != zero_hash
            {
                return Err(invalid(InvalidReason::Batch));
            }
        } else {
            if self.previous_hash == zero_hash {
                return Err(invalid(InvalidReason::Batch));
            }
            if self.checkpoint_sequence == self.sequence {
                if self.checkpoint_hash != self.previous_hash {
                    return Err(invalid(InvalidReason::Batch));
                }
            } else if self.checkpoint_sequence == 0
                || self.checkpoint_sequence > self.sequence
                || self.checkpoint_hash == zero_hash
            {
                return Err(invalid(InvalidReason::Batch));
            }
        }
        if self.nodes.len() > MAX_REPLAY_NODES || self.events.len() > MAX_REPLAY_EVENTS {
            return Err(invalid(InvalidReason::Batch));
        }
        let mut seen_ids = BTreeSet::new();
        for node in &self.nodes {
            if node.id == 0
                || node.id > MAX_REPLAY_NODE_ID
                || node.parent == node.id
                || !seen_ids.insert(node.id)
            {
                return Err(invalid(InvalidReason::Batch));
            }
            if !REPLAY_ALLOWED_TAGS.contains(&node.tag.as_str()) {
                return Err(invalid(InvalidReason::Batch));
            }
            if !node.class.is_empty() && node.class != "masked" {
                return Err(invalid(InvalidReason::Batch));
            }
            if !node.text.is_empty() && node.text != "[masked]" {
                return Err(invalid(InvalidReason::Batch));
            }
        }
        for ev in &self.events {
            if !REPLAY_ALLOWED_EVENTS.contains(&ev.kind.as_str()) {
                return Err(invalid(InvalidReason::Batch));
            }
            if let Some(x) = ev.x
                && x.unsigned_abs() > MAX_REPLAY_COORD as u32
            {
                return Err(invalid(InvalidReason::Batch));
            }
            if let Some(y) = ev.y
                && y.unsigned_abs() > MAX_REPLAY_COORD as u32
            {
                return Err(invalid(InvalidReason::Batch));
            }
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "replay_id".to_owned(),
            JsonValue::String(self.replay_id.to_string()),
        );
        obj.insert(
            "session_id".to_owned(),
            JsonValue::String(self.session_id.to_string()),
        );
        obj.insert(
            "recorder_version".to_owned(),
            JsonValue::String(self.recorder_version.clone()),
        );
        obj.insert(
            "sequence".to_owned(),
            JsonValue::String(format_canonical_u64(self.sequence)),
        );
        obj.insert(
            "previous_hash".to_owned(),
            JsonValue::String(format_hash_hex(&self.previous_hash)),
        );
        obj.insert(
            "checkpoint_sequence".to_owned(),
            JsonValue::String(format_canonical_u64(self.checkpoint_sequence)),
        );
        obj.insert(
            "checkpoint_hash".to_owned(),
            JsonValue::String(format_hash_hex(&self.checkpoint_hash)),
        );
        obj.insert("clock".to_owned(), self.clock.to_json_value());
        obj.insert(
            "nodes".to_owned(),
            JsonValue::Array(
                self.nodes
                    .iter()
                    .map(|n| {
                        let mut m = BTreeMap::new();
                        m.insert("id".to_owned(), JsonValue::Number(n.id.to_string()));
                        m.insert("parent".to_owned(), JsonValue::Number(n.parent.to_string()));
                        m.insert("tag".to_owned(), JsonValue::String(n.tag.clone()));
                        m.insert("class".to_owned(), JsonValue::String(n.class.clone()));
                        m.insert("text".to_owned(), JsonValue::String(n.text.clone()));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "events".to_owned(),
            JsonValue::Array(
                self.events
                    .iter()
                    .map(|e| {
                        let mut m = BTreeMap::new();
                        m.insert(
                            "at_ns".to_owned(),
                            JsonValue::String(format_canonical_u64(e.at_ns)),
                        );
                        m.insert("kind".to_owned(), JsonValue::String(e.kind.clone()));
                        if let Some(tid) = e.target_node_id {
                            m.insert(
                                "target_node_id".to_owned(),
                                JsonValue::Number(tid.to_string()),
                            );
                        }
                        if let Some(x) = e.x {
                            m.insert("x".to_owned(), JsonValue::Number(x.to_string()));
                        }
                        if let Some(y) = e.y {
                            m.insert("y".to_owned(), JsonValue::Number(y.to_string()));
                        }
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "loss".to_owned(),
            JsonValue::String(format_canonical_u64(self.loss)),
        );
        obj.insert("gap".to_owned(), JsonValue::Bool(self.gap));
        obj.insert(
            "capture_policy_revision".to_owned(),
            JsonValue::String(format_canonical_u64(self.capture_policy_revision)),
        );
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<ReplayChunk, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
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
        )?;
        let nodes_arr = req_array(req_field(map, "nodes")?)?;
        let mut nodes = Vec::with_capacity(nodes_arr.len());
        for item in nodes_arr {
            let nm = req_object(item)?;
            check_allowed_keys(nm, &["id", "parent", "tag", "class", "text"])?;
            nodes.push(MaskedNode {
                id: req_json_u32(nm, "id")?,
                parent: req_json_u32(nm, "parent")?,
                tag: req_str(req_field(nm, "tag")?)?.to_owned(),
                class: req_str(req_field(nm, "class")?)?.to_owned(),
                text: req_str(req_field(nm, "text")?)?.to_owned(),
            });
        }
        let events_arr = req_array(req_field(map, "events")?)?;
        let mut events = Vec::with_capacity(events_arr.len());
        for item in events_arr {
            let em = req_object(item)?;
            check_allowed_keys(em, &["at_ns", "kind", "target_node_id", "x", "y"])?;
            events.push(MaskedEvent {
                at_ns: req_canonical_u64(em, "at_ns")?,
                kind: req_str(req_field(em, "kind")?)?.to_owned(),
                target_node_id: opt_json_u32(em, "target_node_id")?,
                x: opt_json_i32(em, "x")?,
                y: opt_json_i32(em, "y")?,
            });
        }
        let chunk = ReplayChunk {
            replay_id: req_id(map, "replay_id")?,
            session_id: req_id(map, "session_id")?,
            recorder_version: req_str(req_field(map, "recorder_version")?)?.to_owned(),
            sequence: req_canonical_u64(map, "sequence")?,
            previous_hash: parse_hash_hex(req_str(req_field(map, "previous_hash")?)?)?,
            checkpoint_sequence: req_canonical_u64(map, "checkpoint_sequence")?,
            checkpoint_hash: parse_hash_hex(req_str(req_field(map, "checkpoint_hash")?)?)?,
            clock: ClockStamp::from_json_value(req_field(map, "clock")?)?,
            nodes,
            events,
            loss: req_canonical_u64(map, "loss")?,
            gap: req_bool(req_field(map, "gap")?)?,
            capture_policy_revision: req_canonical_u64(map, "capture_policy_revision")?,
        };
        chunk.validate()?;
        Ok(chunk)
    }
}

/// Sanitized frame table entry in a [`ProfileChunk`] (C04: no registers, locals, heap, or memory).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileFrame {
    pub module_id: String,
    pub function: String,
    /// Project-relative artifact path, 32-hex artifact ID, or empty string for unresolved native frames.
    pub artifact_id: String,
    pub offset: u64,
    pub reason: Option<String>,
}

/// Stack table entry referencing frame indices in [`ProfileChunk::frames`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileStack {
    pub frames: Vec<u32>,
}

/// Closed native-collector host/boot domain metadata on a [`ProfileChunk`] (C10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProfileNativeDomain {
    pub host_id: Id,
    pub boot_id: Id,
}

/// Closed native-collector loss entry on a [`ProfileChunk`] (C10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileNativeLoss {
    pub at_ns: u64,
    pub count: u64,
    pub cpu: u32,
    pub reason: String,
    pub throttle_event_id: Option<u64>,
    pub throttle_stream_id: Option<u64>,
}

/// Closed native-collector task identity on a [`ProfileNativeSample`] (C10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProfileNativeTask {
    pub boot_id: Id,
    pub generation: u64,
    pub pid_namespace: u64,
    pub process_start_ns: u64,
    pub tgid: u32,
    pub tid: u32,
}

/// Closed native-collector sample provenance on a [`ProfileSample`] (C10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileNativeSample {
    pub coverage: String,
    pub method: String,
    pub period: u64,
    pub requested_hz: u32,
    pub task: ProfileNativeTask,
    pub throttle_event_id: Option<u64>,
    pub throttle_reason: Option<String>,
    pub throttle_stream_id: Option<u64>,
    pub truncation: String,
    pub unit: String,
}

/// Sample record referencing a stack index in [`ProfileChunk::stacks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileSample {
    pub at_ns: i64,
    pub stack: u32,
    pub count: u64,
    pub thread: String,
    pub native: Option<ProfileNativeSample>,
}

/// Interval record in a [`ProfileChunk`] (C04/C10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileInterval {
    pub start_ns: i64,
    pub end_ns: i64,
    pub stack: Option<u32>,
    pub kind: String,
    pub correction: bool,
}

/// C04 `ProfileChunk` payload (`Signal::ProfileChunk`).
/// Uses frame/stack/sample/interval tables with no stack-memory blobs, locals, heap, or registers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileChunk {
    pub profile_id: Id,
    pub process_id: Id,
    pub capability_id: Id,
    pub method: String,
    pub units: String,
    pub requested_interval_ns: Option<u64>,
    pub start_ns: i64,
    pub end_ns: i64,
    pub clock: ClockStamp,
    pub frames: Vec<ProfileFrame>,
    pub stacks: Vec<ProfileStack>,
    pub samples: Vec<ProfileSample>,
    pub intervals: Vec<ProfileInterval>,
    pub loss: u64,
    pub truncated: bool,
    pub native_domain: Option<ProfileNativeDomain>,
    pub policy_revision: Option<u64>,
    pub sequence: Option<u64>,
    pub complete: Option<bool>,
    pub native_capabilities: Vec<Id>,
    pub native_loss: Vec<ProfileNativeLoss>,
}

impl ProfileChunk {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.method.is_empty() || self.units.is_empty() || self.end_ns < self.start_ns {
            return Err(invalid(InvalidReason::Batch));
        }
        let n_frames = self.frames.len();
        let n_stacks = self.stacks.len();
        for stack in &self.stacks {
            if stack.frames.iter().any(|&idx| (idx as usize) >= n_frames) {
                return Err(invalid(InvalidReason::Batch));
            }
        }
        for sample in &self.samples {
            if (sample.stack as usize) >= n_stacks {
                return Err(invalid(InvalidReason::Batch));
            }
        }
        for iv in &self.intervals {
            if iv.end_ns < iv.start_ns || iv.kind.is_empty() {
                return Err(invalid(InvalidReason::Batch));
            }
            if let Some(s) = iv.stack
                && (s as usize) >= n_stacks
            {
                return Err(invalid(InvalidReason::Batch));
            }
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "profile_id".to_owned(),
            JsonValue::String(self.profile_id.to_string()),
        );
        obj.insert(
            "process_id".to_owned(),
            JsonValue::String(self.process_id.to_string()),
        );
        obj.insert(
            "capability_id".to_owned(),
            JsonValue::String(self.capability_id.to_string()),
        );
        obj.insert("method".to_owned(), JsonValue::String(self.method.clone()));
        obj.insert("units".to_owned(), JsonValue::String(self.units.clone()));
        if let Some(req_iv) = self.requested_interval_ns {
            obj.insert(
                "requested_interval_ns".to_owned(),
                JsonValue::String(format_canonical_u64(req_iv)),
            );
        }
        obj.insert(
            "start_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.start_ns)),
        );
        obj.insert(
            "end_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.end_ns)),
        );
        obj.insert("clock".to_owned(), self.clock.to_json_value());
        obj.insert(
            "frames".to_owned(),
            JsonValue::Array(
                self.frames
                    .iter()
                    .map(|f| {
                        let mut m = BTreeMap::new();
                        m.insert(
                            "module_id".to_owned(),
                            JsonValue::String(f.module_id.clone()),
                        );
                        m.insert("function".to_owned(), JsonValue::String(f.function.clone()));
                        m.insert(
                            "artifact_id".to_owned(),
                            JsonValue::String(f.artifact_id.clone()),
                        );
                        m.insert(
                            "offset".to_owned(),
                            JsonValue::String(format_canonical_u64(f.offset)),
                        );
                        if let Some(ref r) = f.reason {
                            m.insert("reason".to_owned(), JsonValue::String(r.clone()));
                        }
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "stacks".to_owned(),
            JsonValue::Array(
                self.stacks
                    .iter()
                    .map(|s| {
                        let mut m = BTreeMap::new();
                        m.insert(
                            "frames".to_owned(),
                            JsonValue::Array(
                                s.frames
                                    .iter()
                                    .map(|idx| JsonValue::Number(idx.to_string()))
                                    .collect(),
                            ),
                        );
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "samples".to_owned(),
            JsonValue::Array(
                self.samples
                    .iter()
                    .map(|s| {
                        let mut m = BTreeMap::new();
                        m.insert(
                            "at_ns".to_owned(),
                            JsonValue::String(format_canonical_i64(s.at_ns)),
                        );
                        m.insert("stack".to_owned(), JsonValue::Number(s.stack.to_string()));
                        m.insert(
                            "count".to_owned(),
                            JsonValue::String(format_canonical_u64(s.count)),
                        );
                        m.insert("thread".to_owned(), JsonValue::String(s.thread.clone()));
                        if let Some(ref nat) = s.native {
                            let mut tm = BTreeMap::new();
                            tm.insert(
                                "boot_id".to_owned(),
                                JsonValue::String(nat.task.boot_id.to_string()),
                            );
                            tm.insert(
                                "generation".to_owned(),
                                JsonValue::String(format_canonical_u64(nat.task.generation)),
                            );
                            tm.insert(
                                "pid_namespace".to_owned(),
                                JsonValue::String(format_canonical_u64(nat.task.pid_namespace)),
                            );
                            tm.insert(
                                "process_start_ns".to_owned(),
                                JsonValue::String(format_canonical_u64(nat.task.process_start_ns)),
                            );
                            tm.insert(
                                "tgid".to_owned(),
                                JsonValue::Number(nat.task.tgid.to_string()),
                            );
                            tm.insert(
                                "tid".to_owned(),
                                JsonValue::Number(nat.task.tid.to_string()),
                            );
                            let mut nm = BTreeMap::new();
                            nm.insert(
                                "coverage".to_owned(),
                                JsonValue::String(nat.coverage.clone()),
                            );
                            nm.insert("method".to_owned(), JsonValue::String(nat.method.clone()));
                            nm.insert(
                                "period".to_owned(),
                                JsonValue::String(format_canonical_u64(nat.period)),
                            );
                            nm.insert(
                                "requested_hz".to_owned(),
                                JsonValue::Number(nat.requested_hz.to_string()),
                            );
                            nm.insert("task".to_owned(), JsonValue::Object(tm));
                            if let Some(ev) = nat.throttle_event_id {
                                nm.insert(
                                    "throttle_event_id".to_owned(),
                                    JsonValue::String(format_canonical_u64(ev)),
                                );
                            }
                            if let Some(ref tr) = nat.throttle_reason {
                                nm.insert(
                                    "throttle_reason".to_owned(),
                                    JsonValue::String(tr.clone()),
                                );
                            }
                            if let Some(st) = nat.throttle_stream_id {
                                nm.insert(
                                    "throttle_stream_id".to_owned(),
                                    JsonValue::String(format_canonical_u64(st)),
                                );
                            }
                            nm.insert(
                                "truncation".to_owned(),
                                JsonValue::String(nat.truncation.clone()),
                            );
                            nm.insert("unit".to_owned(), JsonValue::String(nat.unit.clone()));
                            m.insert("native".to_owned(), JsonValue::Object(nm));
                        }
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "intervals".to_owned(),
            JsonValue::Array(
                self.intervals
                    .iter()
                    .map(|iv| {
                        let mut m = BTreeMap::new();
                        m.insert(
                            "start_ns".to_owned(),
                            JsonValue::String(format_canonical_i64(iv.start_ns)),
                        );
                        m.insert(
                            "end_ns".to_owned(),
                            JsonValue::String(format_canonical_i64(iv.end_ns)),
                        );
                        if let Some(s) = iv.stack {
                            m.insert("stack".to_owned(), JsonValue::Number(s.to_string()));
                        }
                        m.insert("kind".to_owned(), JsonValue::String(iv.kind.clone()));
                        m.insert("correction".to_owned(), JsonValue::Bool(iv.correction));
                        JsonValue::Object(m)
                    })
                    .collect(),
            ),
        );
        obj.insert(
            "loss".to_owned(),
            JsonValue::String(format_canonical_u64(self.loss)),
        );
        obj.insert("truncated".to_owned(), JsonValue::Bool(self.truncated));
        if let Some(nd) = self.native_domain {
            let mut m = BTreeMap::new();
            m.insert(
                "host_id".to_owned(),
                JsonValue::String(nd.host_id.to_string()),
            );
            m.insert(
                "boot_id".to_owned(),
                JsonValue::String(nd.boot_id.to_string()),
            );
            obj.insert("native_domain".to_owned(), JsonValue::Object(m));
        }
        if let Some(rev) = self.policy_revision {
            obj.insert(
                "policy_revision".to_owned(),
                JsonValue::String(format_canonical_u64(rev)),
            );
        }
        if let Some(seq) = self.sequence {
            obj.insert(
                "sequence".to_owned(),
                JsonValue::String(format_canonical_u64(seq)),
            );
        }
        if let Some(complete) = self.complete {
            obj.insert("complete".to_owned(), JsonValue::Bool(complete));
        }
        if !self.native_capabilities.is_empty() {
            obj.insert(
                "native_capabilities".to_owned(),
                JsonValue::Array(
                    self.native_capabilities
                        .iter()
                        .map(|cid| JsonValue::String(cid.to_string()))
                        .collect(),
                ),
            );
        }
        if !self.native_loss.is_empty() {
            obj.insert(
                "native_loss".to_owned(),
                JsonValue::Array(
                    self.native_loss
                        .iter()
                        .map(|nl| {
                            let mut m = BTreeMap::new();
                            m.insert(
                                "at_ns".to_owned(),
                                JsonValue::String(format_canonical_u64(nl.at_ns)),
                            );
                            m.insert(
                                "count".to_owned(),
                                JsonValue::String(format_canonical_u64(nl.count)),
                            );
                            m.insert("cpu".to_owned(), JsonValue::Number(nl.cpu.to_string()));
                            m.insert("reason".to_owned(), JsonValue::String(nl.reason.clone()));
                            if let Some(ev) = nl.throttle_event_id {
                                m.insert(
                                    "throttle_event_id".to_owned(),
                                    JsonValue::String(format_canonical_u64(ev)),
                                );
                            }
                            if let Some(st) = nl.throttle_stream_id {
                                m.insert(
                                    "throttle_stream_id".to_owned(),
                                    JsonValue::String(format_canonical_u64(st)),
                                );
                            }
                            JsonValue::Object(m)
                        })
                        .collect(),
                ),
            );
        }
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<ProfileChunk, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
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
        )?;
        let frames_arr = req_array(req_field(map, "frames")?)?;
        let mut frames = Vec::with_capacity(frames_arr.len());
        for item in frames_arr {
            let fm = req_object(item)?;
            check_allowed_keys(
                fm,
                &["module_id", "function", "artifact_id", "offset", "reason"],
            )?;
            let artifact_id = opt_str(fm, "artifact_id")?.unwrap_or_default();
            frames.push(ProfileFrame {
                module_id: req_str(req_field(fm, "module_id")?)?.to_owned(),
                function: req_str(req_field(fm, "function")?)?.to_owned(),
                artifact_id,
                offset: req_canonical_u64(fm, "offset")?,
                reason: opt_str(fm, "reason")?,
            });
        }
        let stacks_arr = req_array(req_field(map, "stacks")?)?;
        let mut stacks = Vec::with_capacity(stacks_arr.len());
        for item in stacks_arr {
            let sm = req_object(item)?;
            check_allowed_keys(sm, &["frames"])?;
            let idxs = req_array(req_field(sm, "frames")?)?;
            let mut sframes = Vec::with_capacity(idxs.len());
            for idx in idxs {
                sframes.push(parse_json_u32_value(idx)?);
            }
            stacks.push(ProfileStack { frames: sframes });
        }
        let samples_arr = req_array(req_field(map, "samples")?)?;
        let mut samples = Vec::with_capacity(samples_arr.len());
        for item in samples_arr {
            let sm = req_object(item)?;
            check_allowed_keys(sm, &["at_ns", "stack", "count", "thread", "native"])?;
            let native = match sm.get("native") {
                None | Some(JsonValue::Null) => None,
                Some(nv) => {
                    let nm = req_object(nv)?;
                    check_allowed_keys(
                        nm,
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
                    )?;
                    let tm = req_object(req_field(nm, "task")?)?;
                    check_allowed_keys(
                        tm,
                        &[
                            "boot_id",
                            "generation",
                            "pid_namespace",
                            "process_start_ns",
                            "tgid",
                            "tid",
                        ],
                    )?;
                    Some(ProfileNativeSample {
                        coverage: req_str(req_field(nm, "coverage")?)?.to_owned(),
                        method: req_str(req_field(nm, "method")?)?.to_owned(),
                        period: req_canonical_u64(nm, "period")?,
                        requested_hz: req_json_u32(nm, "requested_hz")?,
                        task: ProfileNativeTask {
                            boot_id: req_id(tm, "boot_id")?,
                            generation: req_canonical_u64(tm, "generation")?,
                            pid_namespace: req_canonical_u64(tm, "pid_namespace")?,
                            process_start_ns: req_canonical_u64(tm, "process_start_ns")?,
                            tgid: req_json_u32(tm, "tgid")?,
                            tid: req_json_u32(tm, "tid")?,
                        },
                        throttle_event_id: opt_canonical_u64(nm, "throttle_event_id")?,
                        throttle_reason: opt_str(nm, "throttle_reason")?,
                        throttle_stream_id: opt_canonical_u64(nm, "throttle_stream_id")?,
                        truncation: req_str(req_field(nm, "truncation")?)?.to_owned(),
                        unit: req_str(req_field(nm, "unit")?)?.to_owned(),
                    })
                }
            };
            samples.push(ProfileSample {
                at_ns: req_canonical_i64(sm, "at_ns")?,
                stack: req_json_u32(sm, "stack")?,
                count: req_canonical_u64(sm, "count")?,
                thread: req_str(req_field(sm, "thread")?)?.to_owned(),
                native,
            });
        }
        let intervals_arr = req_array(req_field(map, "intervals")?)?;
        let mut intervals = Vec::with_capacity(intervals_arr.len());
        for item in intervals_arr {
            let im = req_object(item)?;
            check_allowed_keys(im, &["start_ns", "end_ns", "stack", "kind", "correction"])?;
            intervals.push(ProfileInterval {
                start_ns: req_canonical_i64(im, "start_ns")?,
                end_ns: req_canonical_i64(im, "end_ns")?,
                stack: opt_json_u32(im, "stack")?,
                kind: req_nonempty_str(im, "kind")?,
                correction: req_bool(req_field(im, "correction")?)?,
            });
        }
        let native_domain = match map.get("native_domain") {
            None | Some(JsonValue::Null) => None,
            Some(dv) => {
                let dm = req_object(dv)?;
                check_allowed_keys(dm, &["host_id", "boot_id"])?;
                Some(ProfileNativeDomain {
                    host_id: req_id(dm, "host_id")?,
                    boot_id: req_id(dm, "boot_id")?,
                })
            }
        };
        let native_capabilities = match map.get("native_capabilities") {
            None | Some(JsonValue::Null) => Vec::new(),
            Some(cv) => {
                let arr = req_array(cv)?;
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(Id::from_str(req_str(item)?)?);
                }
                out
            }
        };
        let native_loss = match map.get("native_loss") {
            None | Some(JsonValue::Null) => Vec::new(),
            Some(lv) => {
                let arr = req_array(lv)?;
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let lm = req_object(item)?;
                    check_allowed_keys(
                        lm,
                        &[
                            "at_ns",
                            "count",
                            "cpu",
                            "reason",
                            "throttle_event_id",
                            "throttle_stream_id",
                        ],
                    )?;
                    out.push(ProfileNativeLoss {
                        at_ns: req_canonical_u64(lm, "at_ns")?,
                        count: req_canonical_u64(lm, "count")?,
                        cpu: req_json_u32(lm, "cpu")?,
                        reason: req_nonempty_str(lm, "reason")?,
                        throttle_event_id: opt_canonical_u64(lm, "throttle_event_id")?,
                        throttle_stream_id: opt_canonical_u64(lm, "throttle_stream_id")?,
                    });
                }
                out
            }
        };
        let complete = match map.get("complete") {
            None | Some(JsonValue::Null) => None,
            Some(bv) => Some(req_bool(bv)?),
        };
        let chunk = ProfileChunk {
            profile_id: req_id(map, "profile_id")?,
            process_id: req_id(map, "process_id")?,
            capability_id: req_id(map, "capability_id")?,
            method: req_nonempty_str(map, "method")?,
            units: req_nonempty_str(map, "units")?,
            requested_interval_ns: opt_canonical_u64(map, "requested_interval_ns")?,
            start_ns: req_canonical_i64(map, "start_ns")?,
            end_ns: req_canonical_i64(map, "end_ns")?,
            clock: ClockStamp::from_json_value(req_field(map, "clock")?)?,
            frames,
            stacks,
            samples,
            intervals,
            loss: req_canonical_u64(map, "loss")?,
            truncated: req_bool(req_field(map, "truncated")?)?,
            native_domain,
            policy_revision: opt_canonical_u64(map, "policy_revision")?,
            sequence: opt_canonical_u64(map, "sequence")?,
            complete,
            native_capabilities,
            native_loss,
        };
        chunk.validate()?;
        Ok(chunk)
    }
}

/// Closed status of a [`Capability`] record (C04).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CapabilityStatus {
    Supported,
    Denied,
    Unsupported,
    Error,
}

impl CapabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            CapabilityStatus::Supported => "supported",
            CapabilityStatus::Denied => "denied",
            CapabilityStatus::Unsupported => "unsupported",
            CapabilityStatus::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Result<CapabilityStatus, Fault> {
        match s {
            "supported" => Ok(CapabilityStatus::Supported),
            "denied" => Ok(CapabilityStatus::Denied),
            "unsupported" => Ok(CapabilityStatus::Unsupported),
            "error" => Ok(CapabilityStatus::Error),
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// Closed acquisition scope vocabulary for [`Capability`] (C10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AcquisitionScope {
    TargetOnly,
    SystemWideSchedulerReadOperatorAuthorized,
}

impl AcquisitionScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            AcquisitionScope::TargetOnly => "target_only",
            AcquisitionScope::SystemWideSchedulerReadOperatorAuthorized => {
                "system_wide_scheduler_read_operator_authorized"
            }
        }
    }

    pub fn parse(s: &str) -> Result<AcquisitionScope, Fault> {
        match s {
            "target_only" => Ok(AcquisitionScope::TargetOnly),
            "system_wide_scheduler_read_operator_authorized" => {
                Ok(AcquisitionScope::SystemWideSchedulerReadOperatorAuthorized)
            }
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// C04 `Capability` payload (`Signal::Capability`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub runtime: String,
    pub version: String,
    pub build_id: Id,
    pub os: String,
    pub arch: String,
    pub signal: Signal,
    pub method: String,
    pub status: CapabilityStatus,
    pub reason_code: String,
    pub frame_coverage: String,
    pub thread_coverage: String,
    pub clock_domain: ClockDomain,
    pub expires_ns: i64,
    pub acquisition_scope: Option<AcquisitionScope>,
}

impl Capability {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.runtime.is_empty()
            || self.version.is_empty()
            || self.os.is_empty()
            || self.arch.is_empty()
            || self.method.is_empty()
        {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "runtime".to_owned(),
            JsonValue::String(self.runtime.clone()),
        );
        obj.insert(
            "version".to_owned(),
            JsonValue::String(self.version.clone()),
        );
        obj.insert(
            "build_id".to_owned(),
            JsonValue::String(self.build_id.to_string()),
        );
        obj.insert("os".to_owned(), JsonValue::String(self.os.clone()));
        obj.insert("arch".to_owned(), JsonValue::String(self.arch.clone()));
        obj.insert(
            "signal".to_owned(),
            JsonValue::String(self.signal.as_str().to_owned()),
        );
        obj.insert("method".to_owned(), JsonValue::String(self.method.clone()));
        obj.insert(
            "status".to_owned(),
            JsonValue::String(self.status.as_str().to_owned()),
        );
        obj.insert(
            "reason_code".to_owned(),
            JsonValue::String(self.reason_code.clone()),
        );
        obj.insert(
            "frame_coverage".to_owned(),
            JsonValue::String(self.frame_coverage.clone()),
        );
        obj.insert(
            "thread_coverage".to_owned(),
            JsonValue::String(self.thread_coverage.clone()),
        );
        obj.insert("clock_domain".to_owned(), self.clock_domain.to_json_value());
        obj.insert(
            "expires_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.expires_ns)),
        );
        if let Some(scope) = self.acquisition_scope {
            obj.insert(
                "acquisition_scope".to_owned(),
                JsonValue::String(scope.as_str().to_owned()),
            );
        }
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<Capability, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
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
        )?;
        let acquisition_scope = match map.get("acquisition_scope") {
            None | Some(JsonValue::Null) => None,
            Some(sv) => Some(AcquisitionScope::parse(req_str(sv)?)?),
        };
        let cap = Capability {
            runtime: req_nonempty_str(map, "runtime")?,
            version: req_nonempty_str(map, "version")?,
            build_id: req_id(map, "build_id")?,
            os: req_nonempty_str(map, "os")?,
            arch: req_nonempty_str(map, "arch")?,
            signal: req_signal(map, "signal")?,
            method: req_nonempty_str(map, "method")?,
            status: CapabilityStatus::parse(req_str(req_field(map, "status")?)?)?,
            reason_code: req_str(req_field(map, "reason_code")?)?.to_owned(),
            frame_coverage: req_str(req_field(map, "frame_coverage")?)?.to_owned(),
            thread_coverage: req_str(req_field(map, "thread_coverage")?)?.to_owned(),
            clock_domain: ClockDomain::from_json_value(req_field(map, "clock_domain")?)?,
            expires_ns: req_canonical_i64(map, "expires_ns")?,
            acquisition_scope,
        };
        cap.validate()?;
        Ok(cap)
    }
}

/// Closed reason enum for [`LossReport`] (C04).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LossReason {
    QueueFull,
    RateLimited,
    Oversized,
    PolicyDenied,
    ExportTimeout,
    CollectorOverflow,
}

impl LossReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            LossReason::QueueFull => "queue_full",
            LossReason::RateLimited => "rate_limited",
            LossReason::Oversized => "oversized",
            LossReason::PolicyDenied => "policy_denied",
            LossReason::ExportTimeout => "export_timeout",
            LossReason::CollectorOverflow => "collector_overflow",
        }
    }

    pub fn parse(s: &str) -> Result<LossReason, Fault> {
        match s {
            "queue_full" => Ok(LossReason::QueueFull),
            "rate_limited" => Ok(LossReason::RateLimited),
            "oversized" => Ok(LossReason::Oversized),
            "policy_denied" => Ok(LossReason::PolicyDenied),
            "export_timeout" => Ok(LossReason::ExportTimeout),
            "collector_overflow" => Ok(LossReason::CollectorOverflow),
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// C04 `LossReport` payload (`Signal::Loss`): no dropped content; counters reset by `producer_epoch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LossReport {
    pub source: Id,
    pub producer: Id,
    pub producer_epoch: u64,
    pub start_ns: i64,
    pub end_ns: i64,
    pub signal: Signal,
    pub reason: LossReason,
    pub count: u64,
    pub last_acked_cursor: Option<WireCursor>,
    pub queue_limit_bytes: u64,
    pub queue_limit_records: u64,
}

impl LossReport {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.end_ns < self.start_ns {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "source".to_owned(),
            JsonValue::String(self.source.to_string()),
        );
        obj.insert(
            "producer".to_owned(),
            JsonValue::String(self.producer.to_string()),
        );
        obj.insert(
            "producer_epoch".to_owned(),
            JsonValue::String(format_canonical_u64(self.producer_epoch)),
        );
        obj.insert(
            "start_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.start_ns)),
        );
        obj.insert(
            "end_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.end_ns)),
        );
        obj.insert(
            "signal".to_owned(),
            JsonValue::String(self.signal.as_str().to_owned()),
        );
        obj.insert(
            "reason".to_owned(),
            JsonValue::String(self.reason.as_str().to_owned()),
        );
        obj.insert(
            "count".to_owned(),
            JsonValue::String(format_canonical_u64(self.count)),
        );
        if let Some(c) = self.last_acked_cursor {
            obj.insert("last_acked_cursor".to_owned(), c.to_json_value());
        }
        obj.insert(
            "queue_limit_bytes".to_owned(),
            JsonValue::String(format_canonical_u64(self.queue_limit_bytes)),
        );
        obj.insert(
            "queue_limit_records".to_owned(),
            JsonValue::String(format_canonical_u64(self.queue_limit_records)),
        );
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<LossReport, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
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
        )?;
        let last_acked_cursor = match map.get("last_acked_cursor") {
            None | Some(JsonValue::Null) => None,
            Some(cv) => Some(WireCursor::from_json_value(cv)?),
        };
        let report = LossReport {
            source: req_id(map, "source")?,
            producer: req_id(map, "producer")?,
            producer_epoch: req_canonical_u64(map, "producer_epoch")?,
            start_ns: req_canonical_i64(map, "start_ns")?,
            end_ns: req_canonical_i64(map, "end_ns")?,
            signal: req_signal(map, "signal")?,
            reason: LossReason::parse(req_str(req_field(map, "reason")?)?)?,
            count: req_canonical_u64(map, "count")?,
            last_acked_cursor,
            queue_limit_bytes: req_canonical_u64(map, "queue_limit_bytes")?,
            queue_limit_records: req_canonical_u64(map, "queue_limit_records")?,
        };
        report.validate()?;
        Ok(report)
    }
}

/// Closed status of a [`Condition`] event (C04: `Unknown` is never treated as `Recovered`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConditionStatus {
    Firing,
    Recovered,
    Unknown,
}

impl ConditionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            ConditionStatus::Firing => "firing",
            ConditionStatus::Recovered => "recovered",
            ConditionStatus::Unknown => "unknown",
        }
    }

    pub const fn is_recovered(self) -> bool {
        matches!(self, ConditionStatus::Recovered)
    }

    pub fn parse(s: &str) -> Result<ConditionStatus, Fault> {
        match s {
            "firing" => Ok(ConditionStatus::Firing),
            "recovered" => Ok(ConditionStatus::Recovered),
            "unknown" => Ok(ConditionStatus::Unknown),
            _ => Err(invalid(InvalidReason::Batch)),
        }
    }
}

/// C04 `Condition` / `ConditionEvent` payload (`Signal::Condition`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub condition_id: Id,
    pub epoch: u64,
    pub sequence: u64,
    pub event_time_ns: i64,
    pub status: ConditionStatus,
    pub severity: String,
    pub labels: Labels,
    pub trace_id: Option<Id>,
    pub error_id: Option<Id>,
    pub run_id: Option<Id>,
}

/// Contract C04 alias for [`Condition`].
pub type ConditionEvent = Condition;

impl Condition {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.severity.is_empty() {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "condition_id".to_owned(),
            JsonValue::String(self.condition_id.to_string()),
        );
        obj.insert(
            "epoch".to_owned(),
            JsonValue::String(format_canonical_u64(self.epoch)),
        );
        obj.insert(
            "sequence".to_owned(),
            JsonValue::String(format_canonical_u64(self.sequence)),
        );
        obj.insert(
            "event_time_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.event_time_ns)),
        );
        obj.insert(
            "status".to_owned(),
            JsonValue::String(self.status.as_str().to_owned()),
        );
        obj.insert(
            "severity".to_owned(),
            JsonValue::String(self.severity.clone()),
        );
        obj.insert("labels".to_owned(), labels_to_json(&self.labels));
        if let Some(id) = self.trace_id {
            obj.insert("trace_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.error_id {
            obj.insert("error_id".to_owned(), JsonValue::String(id.to_string()));
        }
        if let Some(id) = self.run_id {
            obj.insert("run_id".to_owned(), JsonValue::String(id.to_string()));
        }
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<Condition, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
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
        )?;
        let cond = Condition {
            condition_id: req_id(map, "condition_id")?,
            epoch: req_canonical_u64(map, "epoch")?,
            sequence: req_canonical_u64(map, "sequence")?,
            event_time_ns: req_canonical_i64(map, "event_time_ns")?,
            status: ConditionStatus::parse(req_str(req_field(map, "status")?)?)?,
            severity: req_nonempty_str(map, "severity")?,
            labels: parse_labels_json(req_field(map, "labels")?)?,
            trace_id: opt_id(map, "trace_id")?,
            error_id: opt_id(map, "error_id")?,
            run_id: opt_id(map, "run_id")?,
        };
        cond.validate()?;
        Ok(cond)
    }
}

/// Closed 10-variant tagged union matching [`Signal`] (C03, C04, `C04-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WirePayload {
    Metric(MetricPoint),
    Log(LogRecord),
    Span(Span),
    Error(ErrorOccurrence),
    JobAttempt(JobAttemptEvent),
    ReplayChunk(ReplayChunk),
    ProfileChunk(ProfileChunk),
    Capability(Capability),
    Loss(LossReport),
    Condition(Condition),
}

impl WirePayload {
    pub const fn signal(&self) -> Signal {
        match self {
            WirePayload::Metric(_) => Signal::Metric,
            WirePayload::Log(_) => Signal::Log,
            WirePayload::Span(_) => Signal::Span,
            WirePayload::Error(_) => Signal::Error,
            WirePayload::JobAttempt(_) => Signal::JobAttempt,
            WirePayload::ReplayChunk(_) => Signal::ReplayChunk,
            WirePayload::ProfileChunk(_) => Signal::ProfileChunk,
            WirePayload::Capability(_) => Signal::Capability,
            WirePayload::Loss(_) => Signal::Loss,
            WirePayload::Condition(_) => Signal::Condition,
        }
    }

    pub fn validate(&self) -> Result<(), Fault> {
        match self {
            WirePayload::Metric(p) => p.validate(),
            WirePayload::Log(p) => p.validate(),
            WirePayload::Span(p) => p.validate(),
            WirePayload::Error(p) => p.validate(),
            WirePayload::JobAttempt(p) => p.validate(),
            WirePayload::ReplayChunk(p) => p.validate(),
            WirePayload::ProfileChunk(p) => p.validate(),
            WirePayload::Capability(p) => p.validate(),
            WirePayload::Loss(p) => p.validate(),
            WirePayload::Condition(p) => p.validate(),
        }
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        match self {
            WirePayload::Metric(p) => p.to_json_value(),
            WirePayload::Log(p) => p.to_json_value(),
            WirePayload::Span(p) => p.to_json_value(),
            WirePayload::Error(p) => p.to_json_value(),
            WirePayload::JobAttempt(p) => p.to_json_value(),
            WirePayload::ReplayChunk(p) => p.to_json_value(),
            WirePayload::ProfileChunk(p) => p.to_json_value(),
            WirePayload::Capability(p) => p.to_json_value(),
            WirePayload::Loss(p) => p.to_json_value(),
            WirePayload::Condition(p) => p.to_json_value(),
        }
    }

    fn from_json_for_signal(kind: Signal, v: &JsonValue) -> Result<WirePayload, Fault> {
        Ok(match kind {
            Signal::Metric => WirePayload::Metric(MetricPoint::from_json_value(v)?),
            Signal::Log => WirePayload::Log(LogRecord::from_json_value(v)?),
            Signal::Span => WirePayload::Span(Span::from_json_value(v)?),
            Signal::Error => WirePayload::Error(ErrorOccurrence::from_json_value(v)?),
            Signal::JobAttempt => WirePayload::JobAttempt(JobAttemptEvent::from_json_value(v)?),
            Signal::ReplayChunk => WirePayload::ReplayChunk(ReplayChunk::from_json_value(v)?),
            Signal::ProfileChunk => WirePayload::ProfileChunk(ProfileChunk::from_json_value(v)?),
            Signal::Capability => WirePayload::Capability(Capability::from_json_value(v)?),
            Signal::Loss => WirePayload::Loss(LossReport::from_json_value(v)?),
            Signal::Condition => WirePayload::Condition(Condition::from_json_value(v)?),
        })
    }
}

// ------------------------------------------------------------------------------------------------
// WireResource, WireRecord, WireBatch (C03, `ingestion-v1.md`)
// ------------------------------------------------------------------------------------------------

/// Registered resource identities carried by each [`WireRecord`] (`ingestion-v1.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireResource {
    pub service_id: Id,
    pub environment_id: Id,
    pub build_id: Id,
    pub instance_pseudonym: String,
    pub labels: Labels,
}

impl WireResource {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.instance_pseudonym.is_empty() {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "service_id".to_owned(),
            JsonValue::String(self.service_id.to_string()),
        );
        obj.insert(
            "environment_id".to_owned(),
            JsonValue::String(self.environment_id.to_string()),
        );
        obj.insert(
            "build_id".to_owned(),
            JsonValue::String(self.build_id.to_string()),
        );
        obj.insert(
            "instance_pseudonym".to_owned(),
            JsonValue::String(self.instance_pseudonym.clone()),
        );
        obj.insert("labels".to_owned(), labels_to_json(&self.labels));
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<WireResource, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &[
                "service_id",
                "environment_id",
                "build_id",
                "instance_pseudonym",
                "labels",
            ],
        )?;
        let res = WireResource {
            service_id: req_id(map, "service_id")?,
            environment_id: req_id(map, "environment_id")?,
            build_id: req_id(map, "build_id")?,
            instance_pseudonym: req_nonempty_str(map, "instance_pseudonym")?,
            labels: parse_labels_json(req_field(map, "labels")?)?,
        };
        res.validate()?;
        Ok(res)
    }
}

/// One typed telemetry record inside a [`WireBatch`] (C03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireRecord {
    pub id: Id,
    pub kind: Signal,
    pub observed_at_ns: i64,
    pub resource: WireResource,
    pub payload: WirePayload,
}

impl WireRecord {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.kind != self.payload.signal() {
            return Err(invalid(InvalidReason::Batch));
        }
        self.resource.validate()?;
        self.payload.validate()?;
        // `ingestion-v1.md`: error payload build_id must match the record's resource build_id.
        if let WirePayload::Error(err) = &self.payload
            && err.build_id != self.resource.build_id
        {
            return Err(invalid(InvalidReason::Batch));
        }
        Ok(())
    }

    fn to_json_value(&self) -> Result<JsonValue, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert("id".to_owned(), JsonValue::String(self.id.to_string()));
        obj.insert(
            "kind".to_owned(),
            JsonValue::String(self.kind.as_str().to_owned()),
        );
        obj.insert(
            "observed_at_ns".to_owned(),
            JsonValue::String(format_canonical_i64(self.observed_at_ns)),
        );
        obj.insert("resource".to_owned(), self.resource.to_json_value()?);
        obj.insert("payload".to_owned(), self.payload.to_json_value()?);
        Ok(JsonValue::Object(obj))
    }

    fn from_json_value(v: &JsonValue) -> Result<WireRecord, Fault> {
        let map = req_object(v)?;
        check_allowed_keys(
            map,
            &["id", "kind", "observed_at_ns", "resource", "payload"],
        )?;
        let kind = req_signal(map, "kind")?;
        let rec = WireRecord {
            id: req_id(map, "id")?,
            kind,
            observed_at_ns: req_canonical_i64(map, "observed_at_ns")?,
            resource: WireResource::from_json_value(req_field(map, "resource")?)?,
            payload: WirePayload::from_json_for_signal(kind, req_field(map, "payload")?)?,
        };
        rec.validate()?;
        Ok(rec)
    }
}

/// Top-level native ingestion v1 wire batch (`POST /ingest/v1/batches`, C03).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireBatch {
    pub version: u16,
    pub project: Id,
    pub source: Id,
    pub producer: Id,
    pub id: Id,
    pub policy_revision: u64,
    pub route_slot: RouteSlot,
    pub records: Vec<WireRecord>,
}

impl WireBatch {
    pub fn validate(&self) -> Result<(), Fault> {
        if self.version != WIRE_BATCH_VERSION {
            return Err(Fault::from(Cause::Unsupported));
        }
        if self.records.is_empty() || self.records.len() > MAX_RECORDS {
            return Err(invalid(InvalidReason::Batch));
        }
        for rec in &self.records {
            rec.validate()?;
        }
        Ok(())
    }

    /// Validates and encodes this batch as canonical JSON bytes.
    pub fn encode_canonical_json(&self) -> Result<Vec<u8>, Fault> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "version".to_owned(),
            JsonValue::Number(self.version.to_string()),
        );
        obj.insert(
            "project".to_owned(),
            JsonValue::String(self.project.to_string()),
        );
        obj.insert(
            "source".to_owned(),
            JsonValue::String(self.source.to_string()),
        );
        obj.insert(
            "producer".to_owned(),
            JsonValue::String(self.producer.to_string()),
        );
        obj.insert("id".to_owned(), JsonValue::String(self.id.to_string()));
        obj.insert(
            "policy_revision".to_owned(),
            JsonValue::String(format_canonical_u64(self.policy_revision)),
        );
        obj.insert(
            "route_slot".to_owned(),
            JsonValue::Number(self.route_slot.get().to_string()),
        );
        let mut recs = Vec::with_capacity(self.records.len());
        for r in &self.records {
            recs.push(r.to_json_value()?);
        }
        obj.insert("records".to_owned(), JsonValue::Array(recs));
        Ok(JsonValue::Object(obj).to_canonical_bytes())
    }

    /// Strictly parses and validates a `WireBatch` from raw JSON bytes, enforcing the 4 MiB
    /// expanded wire limit (`ingestion-v1.md`) before DOM allocation.
    pub fn decode_json(raw: &[u8]) -> Result<WireBatch, Fault> {
        if raw.len() > MAX_BATCH_BYTES {
            return Err(Fault::from(Cause::TooLarge));
        }
        let v = parse_json(raw)?;
        let map = req_object(&v)?;
        check_allowed_keys(
            map,
            &[
                "version",
                "project",
                "source",
                "producer",
                "id",
                "policy_revision",
                "route_slot",
                "records",
            ],
        )?;
        let version_u64 = req_json_u64(map, "version")?;
        if version_u64 != u64::from(WIRE_BATCH_VERSION) {
            return Err(Fault::from(Cause::Unsupported));
        }
        let slot_u64 = req_json_u64(map, "route_slot")?;
        let slot_u16 = u16::try_from(slot_u64).map_err(|_| invalid(InvalidReason::Route))?;
        let route_slot = RouteSlot::new(slot_u16)?;
        let recs_arr = req_array(req_field(map, "records")?)?;
        if recs_arr.is_empty() || recs_arr.len() > MAX_RECORDS {
            return Err(invalid(InvalidReason::Batch));
        }
        let mut records = Vec::with_capacity(recs_arr.len());
        for item in recs_arr {
            records.push(WireRecord::from_json_value(item)?);
        }
        let batch = WireBatch {
            version: WIRE_BATCH_VERSION,
            project: req_id(map, "project")?,
            source: req_id(map, "source")?,
            producer: req_id(map, "producer")?,
            id: req_id(map, "id")?,
            policy_revision: req_canonical_u64(map, "policy_revision")?,
            route_slot,
            records,
        };
        batch.validate()?;
        Ok(batch)
    }
}

// ------------------------------------------------------------------------------------------------
// Internal helpers for field extraction & strict JSON DOM
// ------------------------------------------------------------------------------------------------

fn source_class_to_str(sc: SourceClass) -> &'static str {
    match sc {
        SourceClass::Structured => "structured",
        SourceClass::RestrictedRaw => "restricted_raw",
    }
}

fn parse_source_class(s: &str) -> Result<SourceClass, Fault> {
    match s {
        "structured" => Ok(SourceClass::Structured),
        "restricted_raw" => Ok(SourceClass::RestrictedRaw),
        _ => Err(invalid(InvalidReason::Batch)),
    }
}

fn labels_to_json(labels: &Labels) -> JsonValue {
    JsonValue::Array(
        labels
            .as_slice()
            .iter()
            .map(|l| {
                let mut m = BTreeMap::new();
                m.insert("name".to_owned(), JsonValue::String(l.name.clone()));
                m.insert("value".to_owned(), JsonValue::String(l.value.clone()));
                JsonValue::Object(m)
            })
            .collect(),
    )
}

fn parse_labels_json(v: &JsonValue) -> Result<Labels, Fault> {
    let arr = req_array(v)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let m = req_object(item)?;
        check_allowed_keys(m, &["name", "value"])?;
        let name = req_str(req_field(m, "name")?)?.to_owned();
        let value = req_str(req_field(m, "value")?)?.to_owned();
        out.push(Label { name, value });
    }
    Labels::new(out)
}

/// Like [`parse_labels_json`], also normalizing an empty JSON object `{}` to `Labels::new(vec![])`
/// per `ingestion-v1.md` ("An empty SDK log-label object is normalized to the empty list; nonempty
/// label maps are not accepted").
fn parse_log_labels_json(v: &JsonValue) -> Result<Labels, Fault> {
    match v {
        JsonValue::Object(map) if map.is_empty() => Labels::new(Vec::new()),
        JsonValue::Object(_) => Err(invalid(InvalidReason::Labels)),
        _ => parse_labels_json(v),
    }
}

fn check_allowed_keys(map: &BTreeMap<String, JsonValue>, allowed: &[&str]) -> Result<(), Fault> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(invalid(InvalidReason::Batch));
        }
    }
    Ok(())
}

fn req_object(v: &JsonValue) -> Result<&BTreeMap<String, JsonValue>, Fault> {
    match v {
        JsonValue::Object(m) => Ok(m),
        _ => Err(invalid(InvalidReason::Json)),
    }
}

fn req_array(v: &JsonValue) -> Result<&[JsonValue], Fault> {
    match v {
        JsonValue::Array(a) => Ok(a),
        _ => Err(invalid(InvalidReason::Json)),
    }
}

fn req_str(v: &JsonValue) -> Result<&str, Fault> {
    match v {
        JsonValue::String(s) => Ok(s.as_str()),
        _ => Err(invalid(InvalidReason::Json)),
    }
}

fn req_bool(v: &JsonValue) -> Result<bool, Fault> {
    match v {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(invalid(InvalidReason::Json)),
    }
}

fn req_field<'a>(map: &'a BTreeMap<String, JsonValue>, name: &str) -> Result<&'a JsonValue, Fault> {
    map.get(name).ok_or_else(|| invalid(InvalidReason::Batch))
}

fn req_nonempty_str(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<String, Fault> {
    let s = req_str(req_field(map, name)?)?;
    if s.is_empty() {
        return Err(invalid(InvalidReason::Batch));
    }
    Ok(s.to_owned())
}

fn opt_str(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Option<String>, Fault> {
    match map.get(name) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => Ok(Some(req_str(v)?.to_owned())),
    }
}

fn req_id(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Id, Fault> {
    Id::from_str(req_str(req_field(map, name)?)?)
}

fn opt_id(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Option<Id>, Fault> {
    match map.get(name) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => Ok(Some(Id::from_str(req_str(v)?)?)),
    }
}

fn req_span_id(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<SpanId, Fault> {
    SpanId::from_str(req_str(req_field(map, name)?)?)
}

fn opt_span_id(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Option<SpanId>, Fault> {
    match map.get(name) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => Ok(Some(SpanId::from_str(req_str(v)?)?)),
    }
}

fn req_signal(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Signal, Fault> {
    Signal::parse(req_str(req_field(map, name)?)?).ok_or_else(|| invalid(InvalidReason::Batch))
}

fn is_safe_artifact_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 {
        return false;
    }
    if s.starts_with('/')
        || s.contains('\\')
        || s.contains(':')
        || s.contains('?')
        || s.contains('#')
        || s.contains('\0')
    {
        return false;
    }
    s.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn opt_canonical_u64(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Option<u64>, Fault> {
    match map.get(name) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => Ok(Some(parse_canonical_u64(req_str(v)?)?)),
    }
}

fn req_canonical_u64(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<u64, Fault> {
    parse_canonical_u64(req_str(req_field(map, name)?)?)
}

fn req_canonical_i64(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<i64, Fault> {
    parse_canonical_i64(req_str(req_field(map, name)?)?)
}

fn opt_canonical_i64(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Option<i64>, Fault> {
    match map.get(name) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => Ok(Some(parse_canonical_i64(req_str(v)?)?)),
    }
}

fn req_float_bits(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<u64, Fault> {
    parse_float_bits_hex(req_str(req_field(map, name)?)?)
}

fn parse_canonical_u64_array(v: &JsonValue) -> Result<Vec<u64>, Fault> {
    let arr = req_array(v)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(parse_canonical_u64(req_str(item)?)?);
    }
    Ok(out)
}

fn parse_canonical_i64_array(v: &JsonValue) -> Result<Vec<i64>, Fault> {
    let arr = req_array(v)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(parse_canonical_i64(req_str(item)?)?);
    }
    Ok(out)
}

fn parse_float_bits_array(v: &JsonValue) -> Result<Vec<u64>, Fault> {
    let arr = req_array(v)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(parse_float_bits_hex(req_str(item)?)?);
    }
    Ok(out)
}

fn req_json_u64(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<u64, Fault> {
    match req_field(map, name)? {
        JsonValue::Number(n) => parse_canonical_u64(n),
        _ => Err(invalid(InvalidReason::Json)),
    }
}

fn parse_json_u32_value(v: &JsonValue) -> Result<u32, Fault> {
    match v {
        JsonValue::Number(n) => {
            let val = parse_canonical_u64(n)?;
            u32::try_from(val).map_err(|_| invalid(InvalidReason::Json))
        }
        _ => Err(invalid(InvalidReason::Json)),
    }
}

fn req_json_u32(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<u32, Fault> {
    parse_json_u32_value(req_field(map, name)?)
}

fn opt_json_u32(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Option<u32>, Fault> {
    match map.get(name) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => Ok(Some(parse_json_u32_value(v)?)),
    }
}

fn parse_json_i32_value(v: &JsonValue) -> Result<i32, Fault> {
    match v {
        JsonValue::Number(n) => {
            let val = parse_canonical_i64(n)?;
            i32::try_from(val).map_err(|_| invalid(InvalidReason::Json))
        }
        _ => Err(invalid(InvalidReason::Json)),
    }
}

fn req_json_i32(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<i32, Fault> {
    parse_json_i32_value(req_field(map, name)?)
}

fn opt_json_i32(map: &BTreeMap<String, JsonValue>, name: &str) -> Result<Option<i32>, Fault> {
    match map.get(name) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => Ok(Some(parse_json_i32_value(v)?)),
    }
}

// ------------------------------------------------------------------------------------------------
// Strict JSON DOM parser & canonical writer (matches `json.rs` rules exactly)
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write_canonical(&mut out);
        out
    }

    fn write_canonical(&self, out: &mut Vec<u8>) {
        match self {
            JsonValue::Null => out.extend_from_slice(b"null"),
            JsonValue::Bool(true) => out.extend_from_slice(b"true"),
            JsonValue::Bool(false) => out.extend_from_slice(b"false"),
            JsonValue::Number(n) => out.extend_from_slice(n.as_bytes()),
            JsonValue::String(s) => write_string(out, s),
            JsonValue::Array(items) => {
                out.push(b'[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    item.write_canonical(out);
                }
                out.push(b']');
            }
            JsonValue::Object(map) => {
                out.push(b'{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    write_string(out, k);
                    out.push(b':');
                    v.write_canonical(out);
                }
                out.push(b'}');
            }
        }
    }
}

fn parse_json(raw: &[u8]) -> Result<JsonValue, Fault> {
    let text = core::str::from_utf8(raw).map_err(|_| invalid(InvalidReason::Utf8))?;
    let mut parser = DomParser {
        text,
        bytes: raw,
        at: 0,
    };
    parser.skip_space();
    let val = parser.value(0)?;
    parser.skip_space();
    if parser.at != raw.len() {
        return Err(invalid(InvalidReason::Json));
    }
    Ok(val)
}

struct DomParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
}

impl DomParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, Fault> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => Ok(JsonValue::String(self.string()?)),
            Some(b't') => {
                self.literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => Ok(JsonValue::Number(self.number()?)),
            _ => Err(invalid(InvalidReason::Json)),
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), Fault> {
        if !self.bytes[self.at..].starts_with(word) {
            return Err(invalid(InvalidReason::Json));
        }
        self.at += word.len();
        Ok(())
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, Fault> {
        if depth > MAX_DEPTH {
            return Err(invalid(InvalidReason::Depth));
        }
        self.at += 1;
        self.skip_space();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            self.skip_space();
            items.push(self.value(depth)?);
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(invalid(InvalidReason::Json)),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, Fault> {
        if depth > MAX_DEPTH {
            return Err(invalid(InvalidReason::Depth));
        }
        self.at += 1;
        self.skip_space();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_space();
            if self.peek() != Some(b'"') {
                return Err(invalid(InvalidReason::Json));
            }
            let key = self.string()?;
            if map.contains_key(&key) {
                return Err(invalid(InvalidReason::DuplicateKey));
            }
            self.skip_space();
            if self.peek() != Some(b':') {
                return Err(invalid(InvalidReason::Json));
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
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(invalid(InvalidReason::Json)),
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
                _ => return Err(invalid(InvalidReason::Json)),
            }
        }
    }

    fn escape(&mut self) -> Result<char, Fault> {
        let c = self.peek().ok_or_else(|| invalid(InvalidReason::Json))?;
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
                                return Err(invalid(InvalidReason::Surrogate));
                            }
                            let code = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                            char::from_u32(code).ok_or_else(|| invalid(InvalidReason::Surrogate))?
                        } else {
                            return Err(invalid(InvalidReason::Surrogate));
                        }
                    }
                    0xdc00..=0xdfff => return Err(invalid(InvalidReason::Surrogate)),
                    _ => char::from_u32(first).ok_or_else(|| invalid(InvalidReason::Json))?,
                }
            }
            _ => return Err(invalid(InvalidReason::Json)),
        })
    }

    fn hex4(&mut self) -> Result<u32, Fault> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or_else(|| invalid(InvalidReason::Json))?;
        let mut n = 0u32;
        for &d in digits {
            let v = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                b'A'..=b'F' => d - b'A' + 10,
                _ => return Err(invalid(InvalidReason::Json)),
            };
            n = (n << 4) | u32::from(v);
        }
        self.at += 4;
        Ok(n)
    }

    fn number(&mut self) -> Result<String, Fault> {
        let start = self.at;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err(invalid(InvalidReason::Json)),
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
            Err(invalid(InvalidReason::Json))
        } else {
            Ok(())
        }
    }
}
