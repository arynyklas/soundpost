// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Semantic conformance comparator: exact series order + `count_values` `unordered_vector`
//! multiset (`O71-1`), exact IEEE-754 float bits & native histogram projection, sorted
//! annotation key comparison, and error-family mapping (`C06-4`, `D8-9`, `O29-1`).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};
use sp_model::{
    CounterResetHint, HistogramFlavor, HistogramSpan, IntegerBuckets, Label, NativeHistogram,
};
use sp_query::profile::Profile;
use sp_query::promql::ast::{Node, NodeKind};

/// Deserializes either a missing field or an explicit JSON `null` as `T::default()`.
/// Needed because Go JSON encoders marshal nil slices/maps as `null`.
pub(crate) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Top-level SemanticResult wire types (used by OCI oracle adapter & Compare)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistogramSpanWire {
    pub offset: i32,
    pub length: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistogramWire {
    pub kind: String,
    pub schema: i32,
    pub reset_hint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub count: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub count_bits: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub zero_count: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub zero_count_bits: String,
    #[serde(default)]
    pub zero_threshold_bits: String,
    #[serde(default)]
    pub sum_bits: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub positive_spans: Vec<HistogramSpanWire>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub negative_spans: Vec<HistogramSpanWire>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub positive_deltas: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub negative_deltas: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub positive_bucket_bits: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub negative_bucket_bits: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub custom_boundary_bits: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueWire {
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bits: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub line: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub histogram: Option<HistogramWire>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticWire {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageErrorWire {
    pub code: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleIdentity {
    pub profile: String,
    pub revision: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub configuration_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolved_image_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub identity_basis: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticResult {
    #[serde(default)]
    pub kind: String,
    #[serde(rename = "type", default)]
    pub result_type: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub values: Vec<ValueWire>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub diagnostics: Vec<DiagnosticWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<LanguageErrorWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle: Option<OracleIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluation: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logql: Option<serde_json::Value>,
}

/// Ordering freedom flags: `unordered_vector` is permitted ONLY for top-level `count_values`
/// instant vectors (`O71-1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrderingFreedom {
    pub unordered_vector: bool,
}

/// Single semantic mismatch reported by a comparator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mismatch {
    pub field: String,
    pub want: String,
    pub got: String,
}

impl Mismatch {
    pub fn new(field: impl Into<String>, want: impl Into<String>, got: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            want: want.into(),
            got: got.into(),
        }
    }
}

/// Compares two [`SemanticResult`] values with exact series order unless `freedom.unordered_vector`
/// is set on a `"vector"` result (`O71-1`, `C06-4`).
pub fn compare(
    want: &SemanticResult,
    got: &SemanticResult,
    freedom: OrderingFreedom,
) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if want.kind != got.kind {
        out.push(Mismatch::new("kind", &want.kind, &got.kind));
    }
    if want.result_type != got.result_type {
        out.push(Mismatch::new("type", &want.result_type, &got.result_type));
    }
    if want.diagnostics != got.diagnostics {
        out.push(Mismatch::new(
            "diagnostics",
            format!("{:?}", want.diagnostics),
            format!("{:?}", got.diagnostics),
        ));
    }
    if want.error != got.error {
        out.push(Mismatch::new(
            "error",
            format!("{:?}", want.error),
            format!("{:?}", got.error),
        ));
    }
    if want.syntax != got.syntax {
        out.push(Mismatch::new(
            "syntax",
            format!("{:?}", want.syntax),
            format!("{:?}", got.syntax),
        ));
    }
    if want.evaluation != got.evaluation {
        out.push(Mismatch::new(
            "evaluation",
            format!("{:?}", want.evaluation),
            format!("{:?}", got.evaluation),
        ));
    }
    if want.logql != got.logql {
        out.push(Mismatch::new(
            "logql",
            format!("{:?}", want.logql),
            format!("{:?}", got.logql),
        ));
    }
    let mut a = want.values.clone();
    let mut b = got.values.clone();
    if freedom.unordered_vector && want.kind == "vector" && got.kind == "vector" {
        canonical_values(&mut a);
        canonical_values(&mut b);
    }
    if a != b {
        out.push(Mismatch::new("values", format!("{a:?}"), format!("{b:?}")));
    }
    out
}

fn canonical_values(vals: &mut [ValueWire]) {
    vals.sort_by_key(|v| serde_json::to_string(v).unwrap_or_default());
}

// ---------------------------------------------------------------------------
// EvaluationCase & EvaluationObservation (PromQL native & OCI differential)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireLabel {
    pub name: String,
    pub value: String,
}

impl From<&Label> for WireLabel {
    fn from(l: &Label) -> Self {
        Self {
            name: l.name.clone(),
            value: l.value.clone(),
        }
    }
}

impl From<&WireLabel> for Label {
    fn from(l: &WireLabel) -> Self {
        Self {
            name: l.name.clone(),
            value: l.value.clone(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegerHistJson {
    #[serde(default)]
    pub flavor: String,
    #[serde(default)]
    pub schema: i32,
    #[serde(default)]
    pub zero_threshold: String,
    #[serde(default)]
    pub sum: String,
    #[serde(default)]
    pub count: String,
    #[serde(default)]
    pub zero_count: String,
    #[serde(default)]
    pub positive_spans: Option<Vec<HistogramSpanWire>>,
    #[serde(default)]
    pub negative_spans: Option<Vec<HistogramSpanWire>>,
    #[serde(default)]
    pub positive_buckets: Option<Vec<String>>,
    #[serde(default)]
    pub negative_buckets: Option<Vec<String>>,
    #[serde(default)]
    pub positive_counts: Option<Vec<String>>,
    #[serde(default)]
    pub negative_counts: Option<Vec<String>>,
    #[serde(default)]
    pub reset_hint: String,
    #[serde(default)]
    pub custom_bounds: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloatHistJson {
    #[serde(default)]
    pub flavor: String,
    #[serde(default)]
    pub schema: i32,
    #[serde(default)]
    pub zero_threshold: String,
    #[serde(default)]
    pub sum: String,
    #[serde(default)]
    pub count: String,
    #[serde(default)]
    pub zero_count: String,
    #[serde(default)]
    pub positive_spans: Option<Vec<HistogramSpanWire>>,
    #[serde(default)]
    pub negative_spans: Option<Vec<HistogramSpanWire>>,
    #[serde(default)]
    pub positive_buckets: Option<Vec<String>>,
    #[serde(default)]
    pub negative_buckets: Option<Vec<String>>,
    #[serde(default)]
    pub reset_hint: String,
    #[serde(default)]
    pub custom_bounds: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHistogramJson {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integer: Option<IntegerHistJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub float: Option<FloatHistJson>,
}

fn parse_hex_u64(s: &str) -> Result<u64, String> {
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 16).map_err(|e| format!("invalid hex u64 {s:?}: {e}"))
}

fn fmt_hex_u64(v: u64) -> String {
    format!("{v:016x}")
}

fn parse_reset_hint(s: &str, flavor: &str) -> CounterResetHint {
    match s {
        "reset" => CounterResetHint::Reset,
        "not_reset" => CounterResetHint::NotReset,
        "gauge" => CounterResetHint::Gauge,
        "unknown" => CounterResetHint::Unknown,
        _ if flavor == "gauge" => CounterResetHint::Gauge,
        _ => CounterResetHint::Unknown,
    }
}

fn fmt_reset_hint(h: CounterResetHint) -> (&'static str, &'static str) {
    match h {
        CounterResetHint::Gauge => ("gauge", "gauge"),
        CounterResetHint::Reset => ("counter", "reset"),
        CounterResetHint::NotReset => ("counter", "not_reset"),
        CounterResetHint::Unknown => ("counter", "unknown"),
    }
}

impl NativeHistogramJson {
    pub fn to_model(&self) -> Result<NativeHistogram, String> {
        if let Some(ref ih) = self.integer {
            let positive_spans = ih
                .positive_spans
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|s| HistogramSpan {
                    offset: s.offset,
                    length: s.length,
                })
                .collect();
            let negative_spans = ih
                .negative_spans
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|s| HistogramSpan {
                    offset: s.offset,
                    length: s.length,
                })
                .collect();
            let positive_buckets = if let Some(ref cs) = ih.positive_counts {
                let mut vals = Vec::with_capacity(cs.len());
                for c in cs {
                    vals.push(
                        c.parse::<u64>()
                            .map_err(|e| format!("pos count {c}: {e}"))?,
                    );
                }
                IntegerBuckets::Absolute(vals)
            } else {
                let mut deltas = Vec::new();
                for d in ih.positive_buckets.as_deref().unwrap_or(&[]) {
                    deltas.push(
                        d.parse::<i64>()
                            .map_err(|e| format!("pos delta {d}: {e}"))?,
                    );
                }
                IntegerBuckets::Delta(deltas)
            };
            let negative_buckets = if let Some(ref cs) = ih.negative_counts {
                let mut vals = Vec::with_capacity(cs.len());
                for c in cs {
                    vals.push(
                        c.parse::<u64>()
                            .map_err(|e| format!("neg count {c}: {e}"))?,
                    );
                }
                IntegerBuckets::Absolute(vals)
            } else {
                let mut deltas = Vec::new();
                for d in ih.negative_buckets.as_deref().unwrap_or(&[]) {
                    deltas.push(
                        d.parse::<i64>()
                            .map_err(|e| format!("neg delta {d}: {e}"))?,
                    );
                }
                IntegerBuckets::Delta(deltas)
            };
            let mut custom_bounds_bits = Vec::new();
            for cb in ih.custom_bounds.as_deref().unwrap_or(&[]) {
                custom_bounds_bits.push(parse_hex_u64(cb)?);
            }
            let sum_bits = parse_hex_u64(&ih.sum)?;
            return Ok(NativeHistogram {
                schema: ih.schema,
                zero_threshold_bits: parse_hex_u64(&ih.zero_threshold)?,
                sum_bits,
                reset_hint: parse_reset_hint(&ih.reset_hint, &ih.flavor),
                positive_spans,
                negative_spans,
                custom_bounds_bits,
                stale: sum_bits == sp_model::STALE_NAN_BITS,
                flavor: HistogramFlavor::Integer {
                    count: ih.count.parse::<u64>().unwrap_or(0),
                    zero_count: ih.zero_count.parse::<u64>().unwrap_or(0),
                    positive_buckets,
                    negative_buckets,
                },
            });
        }
        if let Some(ref fh) = self.float {
            let positive_spans = fh
                .positive_spans
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|s| HistogramSpan {
                    offset: s.offset,
                    length: s.length,
                })
                .collect();
            let negative_spans = fh
                .negative_spans
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|s| HistogramSpan {
                    offset: s.offset,
                    length: s.length,
                })
                .collect();
            let mut positive_buckets = Vec::new();
            for b in fh.positive_buckets.as_deref().unwrap_or(&[]) {
                positive_buckets.push(parse_hex_u64(b)?);
            }
            let mut negative_buckets = Vec::new();
            for b in fh.negative_buckets.as_deref().unwrap_or(&[]) {
                negative_buckets.push(parse_hex_u64(b)?);
            }
            let mut custom_bounds_bits = Vec::new();
            for cb in fh.custom_bounds.as_deref().unwrap_or(&[]) {
                custom_bounds_bits.push(parse_hex_u64(cb)?);
            }
            let sum_bits = parse_hex_u64(&fh.sum)?;
            return Ok(NativeHistogram {
                schema: fh.schema,
                zero_threshold_bits: parse_hex_u64(&fh.zero_threshold)?,
                sum_bits,
                reset_hint: parse_reset_hint(&fh.reset_hint, &fh.flavor),
                positive_spans,
                negative_spans,
                custom_bounds_bits,
                stale: sum_bits == sp_model::STALE_NAN_BITS,
                flavor: HistogramFlavor::Float {
                    count_bits: parse_hex_u64(&fh.count)?,
                    zero_count_bits: parse_hex_u64(&fh.zero_count)?,
                    positive_buckets,
                    negative_buckets,
                },
            });
        }
        Err("empty NativeHistogramJson".to_owned())
    }

    pub fn from_model(h: &NativeHistogram) -> Self {
        let (flavor_str, hint_str) = fmt_reset_hint(h.reset_hint);
        let pos_spans: Vec<HistogramSpanWire> = h
            .positive_spans
            .iter()
            .map(|s| HistogramSpanWire {
                offset: s.offset,
                length: s.length,
            })
            .collect();
        let neg_spans: Vec<HistogramSpanWire> = h
            .negative_spans
            .iter()
            .map(|s| HistogramSpanWire {
                offset: s.offset,
                length: s.length,
            })
            .collect();
        let custom_bounds = if h.custom_bounds_bits.is_empty() {
            None
        } else {
            Some(
                h.custom_bounds_bits
                    .iter()
                    .map(|&b| fmt_hex_u64(b))
                    .collect(),
            )
        };
        match &h.flavor {
            HistogramFlavor::Integer {
                count,
                zero_count,
                positive_buckets,
                negative_buckets,
            } => {
                let (pos_counts, pos_deltas) = match positive_buckets {
                    IntegerBuckets::Absolute(v) => {
                        (Some(v.iter().map(u64::to_string).collect()), None)
                    }
                    IntegerBuckets::Delta(v) => {
                        let mut acc = 0i64;
                        let mut abs = Vec::with_capacity(v.len());
                        for &d in v {
                            acc += d;
                            abs.push(acc.to_string());
                        }
                        (Some(abs), None)
                    }
                };
                let (neg_counts, neg_deltas) = match negative_buckets {
                    IntegerBuckets::Absolute(v) => {
                        (Some(v.iter().map(u64::to_string).collect()), None)
                    }
                    IntegerBuckets::Delta(v) => {
                        let mut acc = 0i64;
                        let mut abs = Vec::with_capacity(v.len());
                        for &d in v {
                            acc += d;
                            abs.push(acc.to_string());
                        }
                        (Some(abs), None)
                    }
                };
                Self {
                    integer: Some(IntegerHistJson {
                        flavor: flavor_str.to_owned(),
                        schema: h.schema,
                        zero_threshold: fmt_hex_u64(h.zero_threshold_bits),
                        sum: fmt_hex_u64(h.sum_bits),
                        count: count.to_string(),
                        zero_count: zero_count.to_string(),
                        positive_spans: Some(pos_spans),
                        negative_spans: Some(neg_spans),
                        positive_buckets: pos_deltas,
                        negative_buckets: neg_deltas,
                        positive_counts: pos_counts,
                        negative_counts: neg_counts,
                        reset_hint: hint_str.to_owned(),
                        custom_bounds,
                    }),
                    float: None,
                }
            }
            HistogramFlavor::Float {
                count_bits,
                zero_count_bits,
                positive_buckets,
                negative_buckets,
            } => Self {
                integer: None,
                float: Some(FloatHistJson {
                    flavor: flavor_str.to_owned(),
                    schema: h.schema,
                    zero_threshold: fmt_hex_u64(h.zero_threshold_bits),
                    sum: fmt_hex_u64(h.sum_bits),
                    count: fmt_hex_u64(*count_bits),
                    zero_count: fmt_hex_u64(*zero_count_bits),
                    positive_spans: Some(pos_spans),
                    negative_spans: Some(neg_spans),
                    positive_buckets: Some(
                        positive_buckets.iter().map(|&b| fmt_hex_u64(b)).collect(),
                    ),
                    negative_buckets: Some(
                        negative_buckets.iter().map(|&b| fmt_hex_u64(b)).collect(),
                    ),
                    reset_hint: hint_str.to_owned(),
                    custom_bounds,
                }),
            },
        }
    }

    /// Normalizes zero-length slice `None` vs `Some([])` and resolves integer deltas to absolute counts
    /// for declared histogram projection parity.
    pub fn normalized(&self) -> Self {
        if let Ok(m) = self.to_model() {
            let mut out = Self::from_model(&m);
            if let Some(ref mut ih) = out.integer {
                if ih.positive_spans.as_ref().is_some_and(Vec::is_empty) {
                    ih.positive_spans = None;
                }
                if ih.negative_spans.as_ref().is_some_and(Vec::is_empty) {
                    ih.negative_spans = None;
                }
                if ih.positive_counts.as_ref().is_some_and(Vec::is_empty) {
                    ih.positive_counts = None;
                }
                if ih.negative_counts.as_ref().is_some_and(Vec::is_empty) {
                    ih.negative_counts = None;
                }
                ih.positive_buckets = None;
                ih.negative_buckets = None;
            }
            if let Some(ref mut fh) = out.float {
                if fh.positive_spans.as_ref().is_some_and(Vec::is_empty) {
                    fh.positive_spans = None;
                }
                if fh.negative_spans.as_ref().is_some_and(Vec::is_empty) {
                    fh.negative_spans = None;
                }
                if fh.positive_buckets.as_ref().is_some_and(Vec::is_empty) {
                    fh.positive_buckets = None;
                }
                if fh.negative_buckets.as_ref().is_some_and(Vec::is_empty) {
                    fh.negative_buckets = None;
                }
            }
            return out;
        }
        self.clone()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationSample {
    #[serde(default)]
    pub time: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub float_bits: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub histogram: Option<NativeHistogramJson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_timestamp_ns: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationSeries {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default)]
    pub labels: Option<Vec<WireLabel>>,
    #[serde(default)]
    pub samples: Option<Vec<EvaluationSample>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationCase {
    #[serde(default)]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub profiles: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub enabled_features: Vec<String>,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub end: String,
    #[serde(default)]
    pub step: String,
    #[serde(default)]
    pub lookback_ns: String,
    #[serde(default)]
    pub subquery_step_ns: String,
    #[serde(default)]
    pub unordered_vector: bool,
    #[serde(default)]
    pub series: Option<Vec<EvaluationSeries>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationAnnotation {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub start: usize,
    #[serde(default)]
    pub end: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationError {
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub start: usize,
    #[serde(default)]
    pub end: usize,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub range_exposed: bool,
    #[serde(default)]
    pub category_exposed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationObservation {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type", default)]
    pub result_type: String,
    #[serde(default)]
    pub string: String,
    #[serde(default)]
    pub series: Option<Vec<EvaluationSeries>>,
    #[serde(default)]
    pub annotations: Option<Vec<EvaluationAnnotation>>,
    #[serde(default)]
    pub complete: bool,
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub error: Option<EvaluationError>,
}

/// Validates that `unordered_vector` is only set on instant top-level `count_values` queries
/// containing NO ordering or order-sensitive selection operators (`O71-1`).
pub fn validate_unordered_vector(case: &EvaluationCase, profile: &Profile) -> Result<(), String> {
    if !case.unordered_vector {
        return Ok(());
    }
    if case.kind != "instant" {
        return Err(format!(
            "{}: unordered_vector applies only to instant rows",
            case.id
        ));
    }
    let ast = sp_query::promql::parse(&case.query, profile)
        .map_err(|e| format!("{}: unordered_vector on unparsable query: {e}", case.id))?;
    let mut root = &ast;
    while root.kind == NodeKind::Paren && root.children.len() == 1 {
        root = &root.children[0];
    }
    if root.kind != NodeKind::Aggregate || root.text != "count_values" {
        return Err(format!(
            "{}: unordered_vector requires top-level count_values",
            case.id
        ));
    }
    fn walk(id: &str, n: &Node) -> Result<(), String> {
        let forbidden = [
            "sort",
            "sort_desc",
            "sort_by_label",
            "sort_by_label_desc",
            "topk",
            "bottomk",
            "limitk",
            "limit_ratio",
        ];
        if matches!(
            n.kind,
            NodeKind::Call | NodeKind::Aggregate | NodeKind::DurationCall
        ) && forbidden.contains(&n.text.as_str())
        {
            return Err(format!(
                "{id}: unordered_vector refused, {} orders or selects by order",
                n.text
            ));
        }
        for ch in &n.children {
            walk(id, ch)?;
        }
        for opt in [&n.range_expr, &n.step_expr, &n.offset_expr] {
            if let Some(ch) = opt.as_deref() {
                walk(id, ch)?;
            }
        }
        Ok(())
    }
    walk(&case.id, &ast)
}

fn project_series(in_series: Option<&[EvaluationSeries]>) -> Vec<EvaluationSeries> {
    let Some(list) = in_series else {
        return Vec::new();
    };
    list.iter()
        .map(|s| {
            let labels = s.labels.as_deref().unwrap_or(&[]);
            let labels_opt = if labels.is_empty() {
                None
            } else {
                Some(labels.to_vec())
            };
            let samples: Vec<EvaluationSample> = s
                .samples
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .map(|p| EvaluationSample {
                    time: p.time.clone(),
                    float_bits: p.float_bits.clone(),
                    histogram: p.histogram.as_ref().map(NativeHistogramJson::normalized),
                    start_timestamp_ns: None,
                })
                .collect();
            EvaluationSeries {
                project: None,
                labels: labels_opt,
                samples: Some(samples),
            }
        })
        .collect()
}

fn annotation_keys(anns: Option<&[EvaluationAnnotation]>) -> Vec<String> {
    let Some(list) = anns else {
        return Vec::new();
    };
    let mut keys: Vec<String> = list
        .iter()
        .map(|a| {
            let id = if a.id.is_empty() {
                format!("unclassified:{}", a.message)
            } else {
                a.id.clone()
            };
            format!("{id}\x00{}\x00{}\x00{}", a.severity, a.start, a.end)
        })
        .collect();
    keys.sort();
    keys
}

/// Compares two PromQL [`EvaluationObservation`] results with exact series order (`C06-4`, `D8-9`).
pub fn compare_evaluation(
    want: &EvaluationObservation,
    got: &EvaluationObservation,
) -> Vec<Mismatch> {
    compare_evaluation_inner(want, got, false)
}

/// Compares two PromQL [`EvaluationObservation`] results respecting `case.unordered_vector`
/// for instant `count_values` vectors (`O71-1`, `C06-4`, `D8-9`).
pub fn compare_evaluation_case(
    case: &EvaluationCase,
    want: &EvaluationObservation,
    got: &EvaluationObservation,
) -> Vec<Mismatch> {
    compare_evaluation_inner(want, got, case.unordered_vector && case.kind == "instant")
}

fn compare_evaluation_inner(
    want: &EvaluationObservation,
    got: &EvaluationObservation,
    unordered_vector: bool,
) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if want.id != got.id {
        out.push(Mismatch::new("id", &want.id, &got.id));
    }
    if want.result_type != got.result_type {
        out.push(Mismatch::new("type", &want.result_type, &got.result_type));
    }
    if want.string != got.string {
        out.push(Mismatch::new("string", &want.string, &got.string));
    }
    let mut ws = project_series(want.series.as_deref());
    let mut gs = project_series(got.series.as_deref());
    if unordered_vector && want.result_type == "vector" && got.result_type == "vector" {
        ws.sort_by_key(|s| serde_json::to_string(s).unwrap_or_default());
        gs.sort_by_key(|s| serde_json::to_string(s).unwrap_or_default());
    }
    if ws != gs {
        out.push(Mismatch::new(
            "series",
            serde_json::to_string(&ws).unwrap_or_default(),
            serde_json::to_string(&gs).unwrap_or_default(),
        ));
    }
    if want.complete != got.complete {
        out.push(Mismatch::new(
            "complete",
            want.complete.to_string(),
            got.complete.to_string(),
        ));
    }
    if want.partial != got.partial {
        out.push(Mismatch::new(
            "partial",
            want.partial.to_string(),
            got.partial.to_string(),
        ));
    }
    let wa = annotation_keys(want.annotations.as_deref());
    let ga = annotation_keys(got.annotations.as_deref());
    if wa != ga {
        out.push(Mismatch::new(
            "annotations",
            format!("{wa:?}"),
            format!("{ga:?}"),
        ));
    }
    match (&want.error, &got.error) {
        (None, None) => {}
        (Some(w), Some(g)) => {
            if w.category_exposed && w.category != g.category {
                out.push(Mismatch::new("error.category", &w.category, &g.category));
            }
            if w.id.is_empty() || g.id.is_empty() {
                out.push(Mismatch::new(
                    "error.unclassified",
                    format!("{w:?}"),
                    format!("{g:?}"),
                ));
            } else if w.id != g.id {
                out.push(Mismatch::new("error.id", &w.id, &g.id));
            }
            if w.range_exposed {
                if w.start != g.start {
                    out.push(Mismatch::new(
                        "error.start",
                        w.start.to_string(),
                        g.start.to_string(),
                    ));
                }
                if w.end != g.end {
                    out.push(Mismatch::new(
                        "error.end",
                        w.end.to_string(),
                        g.end.to_string(),
                    ));
                }
            }
        }
        (w, g) => {
            out.push(Mismatch::new("error", format!("{w:?}"), format!("{g:?}")));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// LogQLCase & LogQLObservation comparator
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLEntry {
    #[serde(default)]
    pub timestamp_ns: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub multiplicity: String,
    #[serde(default)]
    pub line: String,
    #[serde(default)]
    pub stream_labels: Option<Vec<WireLabel>>,
    #[serde(default)]
    pub structured_metadata: Option<Vec<WireLabel>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLCaseInput {
    #[serde(default)]
    pub expression: String,
    #[serde(default)]
    pub entry: Option<LogQLEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLClock {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub layout: String,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub precision: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLCaseExpected {
    #[serde(default)]
    pub accepted: Option<bool>,
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub retained: Option<bool>,
    #[serde(default)]
    pub line: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub labels_subset: Vec<WireLabel>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub absent_labels: Vec<String>,
    #[serde(default)]
    pub unwrapped_bits: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLCase {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub phase: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub profiles: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub enabled_features: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub configuration: BTreeMap<String, String>,
    #[serde(default)]
    pub input: LogQLCaseInput,
    #[serde(default)]
    pub expected: LogQLCaseExpected,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub pipeline_query: String,
    #[serde(default)]
    pub line: String,
    #[serde(default)]
    pub timestamp_ns: String,
    #[serde(default)]
    pub labels: Option<Vec<WireLabel>>,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub clock_observation: Option<LogQLClock>,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub time_ns: String,
    #[serde(default)]
    pub start_ns: String,
    #[serde(default)]
    pub end_ns: String,
    #[serde(default)]
    pub step_ns: String,
    #[serde(default)]
    pub interval_ns: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub limit: String,
    #[serde(default)]
    pub entries: Option<Vec<LogQLEntry>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLError {
    #[serde(default)]
    pub semantic: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub category_exposed: bool,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub language_detail: String,
    #[serde(default)]
    pub start_byte: Option<usize>,
    #[serde(default)]
    pub end_byte: Option<usize>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLPipeline {
    #[serde(default)]
    pub retained: bool,
    #[serde(default)]
    pub line: String,
    #[serde(default)]
    pub labels: Option<Vec<WireLabel>>,
    #[serde(default)]
    pub unwrapped_bits: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLValue {
    #[serde(default)]
    pub timestamp_ns: String,
    #[serde(default)]
    pub float_bits: String,
    #[serde(default)]
    pub labels: Option<Vec<WireLabel>>,
    #[serde(default)]
    pub line: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub multiplicity: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQLObservation {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub accepted: bool,
    #[serde(rename = "type", default)]
    pub result_type: String,
    #[serde(default)]
    pub output: String,
    #[serde(default)]
    pub pipeline: Option<LogQLPipeline>,
    #[serde(default)]
    pub values: Option<Vec<LogQLValue>>,
    #[serde(default)]
    pub error: Option<LogQLError>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub clock_start_ns: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub clock_end_ns: String,
}

fn norm_logql_values(vals: Option<&[LogQLValue]>) -> Vec<LogQLValue> {
    vals.unwrap_or(&[])
        .iter()
        .map(|v| {
            let labels = v.labels.as_deref().unwrap_or(&[]);
            LogQLValue {
                timestamp_ns: v.timestamp_ns.clone(),
                float_bits: v.float_bits.clone(),
                labels: if labels.is_empty() {
                    None
                } else {
                    Some(labels.to_vec())
                },
                line: v.line.clone(),
                id: v.id.clone(),
                multiplicity: v.multiplicity.clone(),
            }
        })
        .collect()
}

fn norm_logql_pipeline(p: Option<&LogQLPipeline>) -> Option<LogQLPipeline> {
    p.map(|p| {
        let labels = p.labels.as_deref().unwrap_or(&[]);
        LogQLPipeline {
            retained: p.retained,
            line: p.line.clone(),
            labels: if labels.is_empty() {
                None
            } else {
                Some(labels.to_vec())
            },
            unwrapped_bits: p.unwrapped_bits.clone(),
        }
    })
}

/// Compares two LogQL observations with exact values/order and error-family semantics (`C06-4`, `D8-9`).
pub fn compare_logql(want: &LogQLObservation, got: &LogQLObservation) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if want.accepted != got.accepted {
        out.push(Mismatch::new(
            "accepted",
            want.accepted.to_string(),
            got.accepted.to_string(),
        ));
    }
    if want.result_type != got.result_type {
        out.push(Mismatch::new("type", &want.result_type, &got.result_type));
    }
    if want.error.is_some() || got.error.is_some() {
        match (&want.error, &got.error) {
            (Some(w), Some(g)) => {
                if w.semantic.is_empty() || g.semantic.is_empty() {
                    out.push(Mismatch::new(
                        "error.unclassified",
                        format!("{w:?}"),
                        format!("{g:?}"),
                    ));
                } else if w.semantic != g.semantic {
                    out.push(Mismatch::new("error.semantic", &w.semantic, &g.semantic));
                }
                if w.category_exposed && w.category != g.category {
                    out.push(Mismatch::new("error.category", &w.category, &g.category));
                }
                if let Some(ws) = w.start_byte
                    && g.start_byte != Some(ws)
                {
                    out.push(Mismatch::new(
                        "error.start_byte",
                        ws.to_string(),
                        format!("{:?}", g.start_byte),
                    ));
                }
                if let Some(we) = w.end_byte
                    && g.end_byte != Some(we)
                {
                    out.push(Mismatch::new(
                        "error.end_byte",
                        we.to_string(),
                        format!("{:?}", g.end_byte),
                    ));
                }
            }
            (w, g) => {
                out.push(Mismatch::new("error", format!("{w:?}"), format!("{g:?}")));
            }
        }
        return out;
    }
    if want.output != got.output {
        out.push(Mismatch::new("output", &want.output, &got.output));
    }
    let wp = norm_logql_pipeline(want.pipeline.as_ref());
    let gp = norm_logql_pipeline(got.pipeline.as_ref());
    if wp != gp {
        out.push(Mismatch::new(
            "pipeline",
            format!("{:?}", want.pipeline),
            format!("{:?}", got.pipeline),
        ));
    }
    let wv = norm_logql_values(want.values.as_deref());
    let gv = norm_logql_values(got.values.as_deref());
    if wv != gv {
        out.push(Mismatch::new(
            "values",
            serde_json::to_string(&wv).unwrap_or_default(),
            serde_json::to_string(&gv).unwrap_or_default(),
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// ConfigurationScenario & ConfigurationObservation (`O29-1`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationScenario {
    #[serde(default)]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub features: Vec<String>,
    #[serde(default)]
    pub config: String,
    #[serde(default)]
    pub accepted: bool,
    #[serde(default, alias = "reason")]
    pub error_family: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationObservation {
    #[serde(default)]
    pub accepted: bool,
    #[serde(default, alias = "reason")]
    pub error_family: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub values: BTreeMap<String, String>,
}

/// Compares a Prometheus configuration-phase observation against the recorded reference (`O29-1`, `D8-9`).
pub fn compare_configuration(
    scenario: &ConfigurationScenario,
    want: &ConfigurationObservation,
    got: &ConfigurationObservation,
) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if want.accepted != got.accepted {
        out.push(Mismatch::new(
            "accepted",
            want.accepted.to_string(),
            got.accepted.to_string(),
        ));
        return out;
    }
    if !want.accepted {
        if !want.error_family.is_empty() && got.error_family != want.error_family {
            out.push(Mismatch::new(
                "error_family.ref",
                &want.error_family,
                &got.error_family,
            ));
        }
        if !scenario.error_family.is_empty() && got.error_family != scenario.error_family {
            out.push(Mismatch::new(
                "error_family",
                &scenario.error_family,
                &got.error_family,
            ));
        }
        return out;
    }
    if want.values != got.values {
        for (k, wv) in &want.values {
            let gv = got.values.get(k).map(String::as_str).unwrap_or("<missing>");
            if gv != wv {
                out.push(Mismatch::new(format!("values.{k}"), wv, gv));
            }
        }
        for (k, gv) in &got.values {
            if !want.values.contains_key(k) {
                out.push(Mismatch::new(format!("values.{k}"), "<missing>", gv));
            }
        }
    }
    out
}
