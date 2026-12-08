// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Project-local lossless query execution values, exact nanosecond timestamps,
//! architecture-independent NaN-payload arithmetic, classic/native histograms with
//! the approved bounds table (`third_party/promhistbounds`), and watermark merging
//! (`plan4` Task 4.4, obligations `O6-2`, `C06-1`).

use std::collections::BTreeMap;
use std::sync::Mutex;

use sp_model::{
    Cause, CounterResetHint, Cursor, Fault, HistogramFlavor, HistogramSpan, Id, IntegerBuckets,
    Label, NativeHistogram, STALE_NAN_BITS,
};

/// Prometheus stale marker NaN bit pattern (`0x7ff0_0000_0000_0002`).
pub const STALE_BITS: u64 = STALE_NAN_BITS;

/// Default quiet NaN produced by x86-64 hardware for invalid operations (`0xfff8_0000_0000_0000`).
pub const DEFAULT_NAN_BITS: u64 = 0xfff8_0000_0000_0000;

/// Go `math.NaN()` bit pattern (`0x7ff8_0000_0000_0001`).
pub const GO_NAN_BITS: u64 = 0x7ff8_0000_0000_0001;

/// Returns Go's canonical `math.NaN()` value (`0x7ff8_0000_0000_0001`).
#[inline]
pub fn go_nan() -> f64 {
    f64::from_bits(GO_NAN_BITS)
}

/// Quiets a NaN operand by setting bit 51 (matching x86-64 SSE / Go behavior).
#[inline]
pub fn quiet_nan(x: f64) -> f64 {
    f64::from_bits(x.to_bits() | 0x0008_0000_0000_0000)
}

#[inline]
fn arith_nan(r: f64, a: f64, b: f64) -> f64 {
    if !r.is_nan() {
        return r;
    }
    if a.is_nan() {
        return quiet_nan(a);
    }
    if b.is_nan() {
        return quiet_nan(b);
    }
    f64::from_bits(DEFAULT_NAN_BITS)
}

#[inline]
fn arith_nan_second(r: f64, a: f64, b: f64) -> f64 {
    if !r.is_nan() {
        return r;
    }
    if a.is_nan() && b.is_nan() {
        return quiet_nan(b);
    }
    arith_nan(r, a, b)
}

/// Architecture-independent `a + b` preserving first-operand NaN payload and `DEFAULT_NAN_BITS`.
#[inline]
pub fn add(a: f64, b: f64) -> f64 {
    arith_nan(a + b, a, b)
}

/// Architecture-independent `a + b` where second operand's NaN payload wins if both are NaN.
#[inline]
pub fn add_second(a: f64, b: f64) -> f64 {
    arith_nan_second(a + b, a, b)
}

/// Architecture-independent `a - b`.
#[inline]
pub fn sub(a: f64, b: f64) -> f64 {
    arith_nan(a - b, a, b)
}

/// Architecture-independent `a * b` (unfused).
#[inline]
pub fn mul(a: f64, b: f64) -> f64 {
    arith_nan(a * b, a, b)
}

/// Architecture-independent `a * b` where second operand's NaN payload wins (Prometheus 3.1.0 vector `*`).
#[inline]
pub fn mul_second(a: f64, b: f64) -> f64 {
    arith_nan_second(a * b, a, b)
}

/// Architecture-independent `a / b`.
#[inline]
pub fn div(a: f64, b: f64) -> f64 {
    arith_nan(a / b, a, b)
}

/// Portable `exp2`, `log2`, `ln`, `log10` delegating to `sp_gofmt::portablemath`.
#[inline]
pub fn exp2(x: f64) -> f64 {
    sp_gofmt::exp2(x)
}

#[inline]
pub fn log2(x: f64) -> f64 {
    sp_gofmt::log2(x)
}

/// Go amd64 `math.Log` (`src/math/log_amd64.s`) implementation for positive subnormals.
/// On amd64, Go's assembly `archLog` extracts the raw 52-bit mantissa and raw exponent `0`
/// (`k = -1022`) without subnormal renormalization, matching Prometheus 3.1.0 & 3.13.5 on linux/amd64.
fn go_amd64_log_subnormal(bits: u64) -> f64 {
    const H_SQRT2: f64 = core::f64::consts::FRAC_1_SQRT_2;
    const LN2_HI: f64 = f64::from_bits(0x3fe6_2e42_fee0_0000);
    const LN2_LO: f64 = f64::from_bits(0x3dea_39ef_3579_3c76);
    const L1: f64 = f64::from_bits(0x3fe5_5555_5555_5593);
    const L2: f64 = f64::from_bits(0x3fd9_9999_9997_fa04);
    const L3: f64 = f64::from_bits(0x3fd2_4924_9422_9359);
    const L4: f64 = f64::from_bits(0x3fcc_71c5_1d8e_78af);
    const L5: f64 = f64::from_bits(0x3fc7_4664_96cb_03de);
    const L6: f64 = f64::from_bits(0x3fc3_9a09_d078_c69f);
    const L7: f64 = f64::from_bits(0x3fc2_f112_df3e_5244);

    let mut f1 = f64::from_bits((bits & 0x000F_FFFF_FFFF_FFFF) | 0x3FE0_0000_0000_0000);
    let mut k = -1022.0f64;
    if f1 < H_SQRT2 {
        k -= 1.0;
        f1 *= 2.0;
    }
    let f = f1 - 1.0;
    let s = f / (2.0 + f);
    let s2 = s * s;
    let s4 = s2 * s2;
    let t1 = s2 * (L1 + s4 * (L3 + s4 * (L5 + s4 * L7)));
    let t2 = s4 * (L2 + s4 * (L4 + s4 * L6));
    let r = t1 + t2;
    let hfsq = 0.5 * f * f;
    k * LN2_HI - ((hfsq - (s * (hfsq + r) + k * LN2_LO)) - f)
}

#[inline]
pub fn ln(x: f64) -> f64 {
    let bits = x.to_bits();
    if bits > 0 && bits < 0x0010_0000_0000_0000 {
        return go_amd64_log_subnormal(bits);
    }
    sp_gofmt::log(x)
}

#[inline]
pub fn log10(x: f64) -> f64 {
    let bits = x.to_bits();
    if bits > 0 && bits < 0x0010_0000_0000_0000 {
        return go_amd64_log_subnormal(bits) * core::f64::consts::LOG10_E;
    }
    sp_gofmt::log10(x)
}

/// Evaluation time specification in exact nanoseconds (`O6-2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evaluation {
    pub instant: bool,
    pub time_ns: i64,
    pub start_ns: i64,
    pub end_ns: i64,
    pub step_ns: i64,
}

/// One metric sample (either float or native histogram) with exact nanosecond timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    pub time_ns: i64,
    pub float_bits: u64,
    pub histogram: Option<NativeHistogram>,
    pub start_timestamp_ns: Option<i64>,
}

impl Sample {
    pub const fn float(time_ns: i64, float_bits: u64) -> Self {
        Self {
            time_ns,
            float_bits,
            histogram: None,
            start_timestamp_ns: None,
        }
    }

    pub fn from_f64(time_ns: i64, value: f64) -> Self {
        Self::float(time_ns, value.to_bits())
    }

    pub fn histogram(time_ns: i64, h: NativeHistogram) -> Self {
        Self {
            time_ns,
            float_bits: 0,
            histogram: Some(h),
            start_timestamp_ns: None,
        }
    }

    #[inline]
    pub fn as_f64(&self) -> f64 {
        f64::from_bits(self.float_bits)
    }

    /// Reports whether this sample is a Prometheus stale marker (`STALE_BITS`).
    /// Ordinary NaN payloads remain distinct from `STALE_BITS`.
    pub fn is_stale(&self) -> bool {
        match &self.histogram {
            None => self.float_bits == STALE_BITS,
            Some(h) => h.is_stale(),
        }
    }
}

/// One metric series within a single project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Series {
    pub project: Id,
    pub labels: Vec<Label>,
    pub samples: Vec<Sample>,
    pub drop_name: bool,
}

/// One log row preserving record identity, multiplicity, and immutable admission-rendered text (`D8-5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub project: Id,
    pub id: Id,
    pub source: Id,
    pub timestamp_ns: i64,
    pub multiplicity: u64,
    pub line: String,
    pub labels: Vec<Label>,
    pub stream_labels: Vec<Label>,
    pub structured_metadata: Vec<Label>,
}

/// Query result kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResultKind {
    #[default]
    Empty,
    Scalar,
    String,
    Vector,
    Matrix,
    Streams,
}

impl ResultKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "",
            Self::Scalar => "scalar",
            Self::String => "string",
            Self::Vector => "vector",
            Self::Matrix => "matrix",
            Self::Streams => "streams",
        }
    }
}

/// Project-local evaluation result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvalResult {
    pub kind: ResultKind,
    pub scalar: Option<Sample>,
    pub string: String,
    pub vector: Vec<Series>,
    pub matrix: Vec<Series>,
    pub logs: Vec<LogEntry>,
    pub partial: bool,
    pub watermarks: Vec<Cursor>,
}

impl EvalResult {
    pub fn scalar(sample: Sample) -> Self {
        Self {
            kind: ResultKind::Scalar,
            scalar: Some(sample),
            ..Self::default()
        }
    }

    pub fn string(s: String, time_ns: i64) -> Self {
        Self {
            kind: ResultKind::String,
            scalar: Some(Sample::float(time_ns, 0)),
            string: s,
            ..Self::default()
        }
    }

    pub fn vector(series: Vec<Series>) -> Self {
        Self {
            kind: ResultKind::Vector,
            vector: series,
            ..Self::default()
        }
    }

    pub fn matrix(series: Vec<Series>) -> Self {
        Self {
            kind: ResultKind::Matrix,
            matrix: series,
            ..Self::default()
        }
    }

    pub fn streams(logs: Vec<LogEntry>) -> Self {
        Self {
            kind: ResultKind::Streams,
            logs,
            ..Self::default()
        }
    }
}

/// Memory and cancellation accounting seam passed through every query operator.
pub trait Account: Send + Sync {
    fn reserve(&self, bytes: i64) -> Result<(), Fault>;
    fn release(&self, bytes: i64);
    fn check(&self) -> Result<(), Fault>;
}

/// Simple bounded in-memory account for embedded evaluation and tests.
pub struct BoundedAccount {
    limit: i64,
    state: Mutex<BoundedState>,
}

struct BoundedState {
    used: i64,
    peak: i64,
    cancelled: bool,
}

impl BoundedAccount {
    pub fn new(limit: i64) -> Self {
        Self {
            limit,
            state: Mutex::new(BoundedState {
                used: 0,
                peak: 0,
                cancelled: false,
            }),
        }
    }

    pub fn cancel(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.cancelled = true;
        }
    }

    pub fn used(&self) -> i64 {
        self.state.lock().map(|s| s.used).unwrap_or(0)
    }

    pub fn peak(&self) -> i64 {
        self.state.lock().map(|s| s.peak).unwrap_or(0)
    }
}

impl Account for BoundedAccount {
    fn reserve(&self, n: i64) -> Result<(), Fault> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| Fault::from(Cause::FailedClosed))?;
        if st.cancelled {
            return Err(Fault::from(Cause::Cancelled));
        }
        if n < 0 || self.limit < 0 || n > self.limit - st.used {
            return Err(Fault::from(Cause::QuotaExceeded));
        }
        st.used += n;
        if st.used > st.peak {
            st.peak = st.used;
        }
        Ok(())
    }

    fn release(&self, n: i64) {
        if n <= 0 {
            return;
        }
        if let Ok(mut st) = self.state.lock() {
            st.used = (st.used - n).max(0);
        }
    }

    fn check(&self) -> Result<(), Fault> {
        let st = self
            .state
            .lock()
            .map_err(|_| Fault::from(Cause::FailedClosed))?;
        if st.cancelled {
            return Err(Fault::from(Cause::Cancelled));
        }
        Ok(())
    }
}

/// Memory accounting helpers matching the C06 budget formulas.
pub fn histogram_bytes(h: &NativeHistogram) -> i64 {
    match &h.flavor {
        HistogramFlavor::Integer {
            positive_buckets,
            negative_buckets,
            ..
        } => {
            192 + 8
                * (h.positive_spans.len()
                    + h.negative_spans.len()
                    + positive_buckets.len()
                    + negative_buckets.len()
                    + h.custom_bounds_bits.len()) as i64
        }
        HistogramFlavor::Float {
            positive_buckets,
            negative_buckets,
            ..
        } => {
            160 + 8
                * (h.positive_spans.len()
                    + h.negative_spans.len()
                    + positive_buckets.len()
                    + negative_buckets.len()
                    + h.custom_bounds_bits.len()) as i64
        }
    }
}

pub fn sample_bytes(s: &Sample) -> i64 {
    let mut n = 48i64;
    if s.start_timestamp_ns.is_some() {
        n += 8;
    }
    if let Some(h) = &s.histogram {
        n += histogram_bytes(h);
    }
    n
}

pub fn series_bytes(s: &Series) -> i64 {
    let mut n = 80 + (s.labels.len() as i64) * 32;
    for l in &s.labels {
        n += (l.name.len() + l.value.len()) as i64;
    }
    for p in &s.samples {
        n += sample_bytes(p);
    }
    n
}

pub fn log_bytes(l: &LogEntry) -> i64 {
    let mut n = 160 + l.line.len() as i64;
    for ls in [&l.labels, &l.stream_labels, &l.structured_metadata] {
        for v in ls {
            n += 32 + (v.name.len() + v.value.len()) as i64;
        }
    }
    n
}

pub fn result_bytes(r: &EvalResult) -> i64 {
    let mut n = 96 + r.string.len() as i64 + (r.watermarks.len() as i64) * 24;
    if r.kind == ResultKind::Scalar
        && let Some(s) = &r.scalar
    {
        n += sample_bytes(s);
    }
    for s in &r.vector {
        n += series_bytes(s);
    }
    for s in &r.matrix {
        n += series_bytes(s);
    }
    for l in &r.logs {
        n += log_bytes(l);
    }
    n
}

/// Merges `partial` and minimum safe watermarks from `inputs` into `result`.
/// Same-group watermarks take their minimum index, ordered by ascending group ID bytes.
pub fn inherit_metadata(result: &mut EvalResult, inputs: &[&EvalResult]) {
    let mut has_cursors = !result.watermarks.is_empty();
    for input in inputs {
        result.partial = result.partial || input.partial;
        has_cursors = has_cursors || !input.watermarks.is_empty();
    }
    if !has_cursors {
        result.watermarks.clear();
        return;
    }
    let mut groups: BTreeMap<[u8; 16], (Id, u64)> = BTreeMap::new();
    let mut merge = |cursors: &[Cursor]| {
        for c in cursors {
            let key = *c.group.as_bytes();
            groups
                .entry(key)
                .and_modify(|(_, idx)| {
                    if c.index < *idx {
                        *idx = c.index;
                    }
                })
                .or_insert((c.group, c.index));
        }
    };
    merge(&result.watermarks);
    for input in inputs {
        merge(&input.watermarks);
    }
    result.watermarks = groups
        .into_values()
        .map(|(group, index)| Cursor { group, index })
        .collect();
}

// ----- Label helpers ---------------------------------------------------------

pub fn get_label<'a>(labels: &'a [Label], name: &str) -> &'a str {
    for l in labels {
        if l.name == name {
            return &l.value;
        }
    }
    ""
}

pub fn without_name(labels: &[Label]) -> Vec<Label> {
    labels
        .iter()
        .filter(|l| l.name != "__name__")
        .cloned()
        .collect()
}

pub fn set_label(labels: &[Label], name: &str, value: &str) -> Vec<Label> {
    let mut out: Vec<Label> = labels.iter().filter(|l| l.name != name).cloned().collect();
    if !value.is_empty() {
        out.push(Label {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn sort_labels(labels: &mut [Label]) {
    labels.sort_by(|a, b| a.name.cmp(&b.name));
}

/// Length-delimited collision-free label-set identity key.
pub fn label_key(labels: &[Label]) -> Vec<u8> {
    let mut out = Vec::with_capacity(labels.len() * 24);
    for l in labels {
        out.extend_from_slice(&(l.name.len() as u64).to_be_bytes());
        out.extend_from_slice(l.name.as_bytes());
        out.extend_from_slice(&(l.value.len() as u64).to_be_bytes());
        out.extend_from_slice(l.value.as_bytes());
    }
    out
}

/// Lexical label-set ordering (distinct from `label_key`).
pub fn compare_labels(a: &[Label], b: &[Label]) -> core::cmp::Ordering {
    for (x, y) in a.iter().zip(b.iter()) {
        match x.name.cmp(&y.name) {
            core::cmp::Ordering::Equal => match x.value.cmp(&y.value) {
                core::cmp::Ordering::Equal => {}
                ord => return ord,
            },
            ord => return ord,
        }
    }
    a.len().cmp(&b.len())
}

// ----- Approved Native Histogram Bounds Table (`O6-2`) -----------------------
//
// Data from the Prometheus project (Copyright The Prometheus Authors), Apache-2.0,
// matching `third_party/promhistbounds/v1/bounds.go` verbatim.

pub const MAX_BOUNDS_SCHEMA: i32 = 8;

/// Returns the precalculated mantissa in `[0.5, 1)` for exponential schema `0..=8`
/// and fractional index `0..2^schema`.
pub fn prom_hist_mantissa(schema: i32, index: usize) -> Option<f64> {
    if !(0..=MAX_BOUNDS_SCHEMA).contains(&schema) {
        return None;
    }
    BOUNDS_TABLE[schema as usize].get(index).copied()
}

const BOUNDS_S0: &[f64] = &[0.5];
const BOUNDS_S1: &[f64] = &[0.5, 0.7071067811865475];
const BOUNDS_S2: &[f64] = &[
    0.5,
    0.5946035575013605,
    0.7071067811865475,
    0.8408964152537144,
];
const BOUNDS_S3: &[f64] = &[
    0.5,
    0.5452538663326288,
    0.5946035575013605,
    0.6484197773255048,
    0.7071067811865475,
    0.7711054127039704,
    0.8408964152537144,
    0.9170040432046711,
];
const BOUNDS_S4: &[f64] = &[
    0.5,
    0.5221368912137069,
    0.5452538663326288,
    0.5693943173783458,
    0.5946035575013605,
    0.620928906036742,
    0.6484197773255048,
    0.6771277734684463,
    0.7071067811865475,
    0.7384130729697496,
    0.7711054127039704,
    0.805245165974627,
    0.8408964152537144,
    0.8781260801866495,
    0.9170040432046711,
    0.9576032806985735,
];
const BOUNDS_S5: &[f64] = &[
    0.5,
    0.5109485743270583,
    0.5221368912137069,
    0.5335702003384117,
    0.5452538663326288,
    0.5571933712979462,
    0.5693943173783458,
    0.5818624293887887,
    0.5946035575013605,
    0.6076236799902344,
    0.620928906036742,
    0.6345254785958666,
    0.6484197773255048,
    0.6626183215798706,
    0.6771277734684463,
    0.6919549409819159,
    0.7071067811865475,
    0.7225904034885232,
    0.7384130729697496,
    0.7545822137967112,
    0.7711054127039704,
    0.7879904225539431,
    0.805245165974627,
    0.8228777390769823,
    0.8408964152537144,
    0.8593096490612387,
    0.8781260801866495,
    0.8973545375015533,
    0.9170040432046711,
    0.9370838170551498,
    0.9576032806985735,
    0.9785720620876999,
];
const BOUNDS_S6: &[f64] = &[
    0.5,
    0.5054446430258502,
    0.5109485743270583,
    0.5165124395106142,
    0.5221368912137069,
    0.5278225891802786,
    0.5335702003384117,
    0.5393803988785598,
    0.5452538663326288,
    0.5511912916539204,
    0.5571933712979462,
    0.5632608093041209,
    0.5693943173783458,
    0.5755946149764913,
    0.5818624293887887,
    0.5881984958251406,
    0.5946035575013605,
    0.6010783657263515,
    0.6076236799902344,
    0.6142402680534349,
    0.620928906036742,
    0.6276903785123455,
    0.6345254785958666,
    0.6414350080393891,
    0.6484197773255048,
    0.6554806057623822,
    0.6626183215798706,
    0.6698337620266515,
    0.6771277734684463,
    0.6845012114872953,
    0.6919549409819159,
    0.6994898362691555,
    0.7071067811865475,
    0.7148066691959849,
    0.7225904034885232,
    0.7304588970903234,
    0.7384130729697496,
    0.7464538641456323,
    0.7545822137967112,
    0.762799075372269,
    0.7711054127039704,
    0.7795022001189185,
    0.7879904225539431,
    0.7965710756711334,
    0.805245165974627,
    0.8140137109286738,
    0.8228777390769823,
    0.8318382901633681,
    0.8408964152537144,
    0.8500531768592616,
    0.8593096490612387,
    0.8686669176368529,
    0.8781260801866495,
    0.8876882462632604,
    0.8973545375015533,
    0.9071260877501991,
    0.9170040432046711,
    0.9269895625416926,
    0.9370838170551498,
    0.9472879907934827,
    0.9576032806985735,
    0.9680308967461471,
    0.9785720620876999,
    0.9892280131939752,
];
const BOUNDS_S7: &[f64] = &[
    0.5,
    0.5027149505564014,
    0.5054446430258502,
    0.5081891574554764,
    0.5109485743270583,
    0.5137229745593818,
    0.5165124395106142,
    0.5193170509806894,
    0.5221368912137069,
    0.5249720429003435,
    0.5278225891802786,
    0.5306886136446309,
    0.5335702003384117,
    0.5364674337629877,
    0.5393803988785598,
    0.5423091811066545,
    0.5452538663326288,
    0.5482145409081883,
    0.5511912916539204,
    0.5541842058618393,
    0.5571933712979462,
    0.5602188762048033,
    0.5632608093041209,
    0.5663192597993595,
    0.5693943173783458,
    0.572486072215902,
    0.5755946149764913,
    0.5787200368168754,
    0.5818624293887887,
    0.585021884841625,
    0.5881984958251406,
    0.5913923554921704,
    0.5946035575013605,
    0.5978321960199137,
    0.6010783657263515,
    0.6043421618132907,
    0.6076236799902344,
    0.6109230164863786,
    0.6142402680534349,
    0.6175755319684665,
    0.620928906036742,
    0.6243004885946023,
    0.6276903785123455,
    0.6310986751971253,
    0.6345254785958666,
    0.637970889198196,
    0.6414350080393891,
    0.6449179367033329,
    0.6484197773255048,
    0.6519406325959679,
    0.6554806057623822,
    0.659039800633032,
    0.6626183215798706,
    0.6662162735415805,
    0.6698337620266515,
    0.6734708931164728,
    0.6771277734684463,
    0.6808045103191123,
    0.6845012114872953,
    0.688217985377265,
    0.6919549409819159,
    0.6957121878859629,
    0.6994898362691555,
    0.7032879969095076,
    0.7071067811865475,
    0.7109463010845827,
    0.7148066691959849,
    0.718687998724491,
    0.7225904034885232,
    0.7265139979245261,
    0.7304588970903234,
    0.7344252166684908,
    0.7384130729697496,
    0.7424225829363761,
    0.7464538641456323,
    0.7505070348132126,
    0.7545822137967112,
    0.7586795205991071,
    0.762799075372269,
    0.7669409989204777,
    0.7711054127039704,
    0.7752924388424999,
    0.7795022001189185,
    0.7837348199827764,
    0.7879904225539431,
    0.7922691326262467,
    0.7965710756711334,
    0.8008963778413465,
    0.805245165974627,
    0.8096175675974316,
    0.8140137109286738,
    0.8184337248834821,
    0.8228777390769823,
    0.8273458838280969,
    0.8318382901633681,
    0.8363550898207981,
    0.8408964152537144,
    0.8454623996346523,
    0.8500531768592616,
    0.8546688815502312,
    0.8593096490612387,
    0.8639756154809185,
    0.8686669176368529,
    0.8733836930995842,
    0.8781260801866495,
    0.8828942179666361,
    0.8876882462632604,
    0.8925083056594671,
    0.8973545375015533,
    0.9022270839033115,
    0.9071260877501991,
    0.9120516927035263,
    0.9170040432046711,
    0.9219832844793128,
    0.9269895625416926,
    0.9320230241988943,
    0.9370838170551498,
    0.9421720895161669,
    0.9472879907934827,
    0.9524316709088368,
    0.9576032806985735,
    0.9628029718180622,
    0.9680308967461471,
    0.9732872087896164,
    0.9785720620876999,
    0.9838856116165875,
    0.9892280131939752,
    0.9945994234836328,
];
const BOUNDS_S8: &[f64] = &[
    0.5,
    0.5013556375251013,
    0.5027149505564014,
    0.5040779490592088,
    0.5054446430258502,
    0.5068150424757447,
    0.5081891574554764,
    0.509566998038869,
    0.5109485743270583,
    0.5123338964485679,
    0.5137229745593818,
    0.5151158188430205,
    0.5165124395106142,
    0.5179128468009786,
    0.5193170509806894,
    0.520725062344158,
    0.5221368912137069,
    0.5235525479396449,
    0.5249720429003435,
    0.526395386502313,
    0.5278225891802786,
    0.5292536613972564,
    0.5306886136446309,
    0.5321274564422321,
    0.5335702003384117,
    0.5350168559101208,
    0.5364674337629877,
    0.5379219445313954,
    0.5393803988785598,
    0.5408428074966075,
    0.5423091811066545,
    0.5437795304588847,
    0.5452538663326288,
    0.5467321995364429,
    0.5482145409081883,
    0.549700901315111,
    0.5511912916539204,
    0.5526857228508706,
    0.5541842058618393,
    0.5556867516724088,
    0.5571933712979462,
    0.5587040757836845,
    0.5602188762048033,
    0.5617377836665098,
    0.5632608093041209,
    0.564787964283144,
    0.5663192597993595,
    0.5678547070789026,
    0.5693943173783458,
    0.5709381019847808,
    0.572486072215902,
    0.5740382394200894,
    0.5755946149764913,
    0.5771552102951081,
    0.5787200368168754,
    0.5802891060137493,
    0.5818624293887887,
    0.5834400184762408,
    0.585021884841625,
    0.5866080400818185,
    0.5881984958251406,
    0.5897932637314379,
    0.5913923554921704,
    0.5929957828304968,
    0.5946035575013605,
    0.5962156912915756,
    0.5978321960199137,
    0.5994530835371903,
    0.6010783657263515,
    0.6027080545025619,
    0.6043421618132907,
    0.6059806996384005,
    0.6076236799902344,
    0.6092711149137041,
    0.6109230164863786,
    0.6125793968185725,
    0.6142402680534349,
    0.6159056423670379,
    0.6175755319684665,
    0.6192499490999082,
    0.620928906036742,
    0.622612415087629,
    0.6243004885946023,
    0.6259931389331581,
    0.6276903785123455,
    0.6293922197748583,
    0.6310986751971253,
    0.6328097572894031,
    0.6345254785958666,
    0.6362458516947014,
    0.637970889198196,
    0.6397006037528346,
    0.6414350080393891,
    0.6431741147730128,
    0.6449179367033329,
    0.6466664866145447,
    0.6484197773255048,
    0.6501778216898253,
    0.6519406325959679,
    0.6537082229673385,
    0.6554806057623822,
    0.6572577939746774,
    0.659039800633032,
    0.6608266388015788,
    0.6626183215798706,
    0.6644148621029772,
    0.6662162735415805,
    0.6680225691020727,
    0.6698337620266515,
    0.6716498655934177,
    0.6734708931164728,
    0.6752968579460171,
    0.6771277734684463,
    0.6789636531064505,
    0.6808045103191123,
    0.6826503586020058,
    0.6845012114872953,
    0.6863570825438342,
    0.688217985377265,
    0.690083933630119,
    0.6919549409819159,
    0.6938310211492645,
    0.6957121878859629,
    0.6975984549830999,
    0.6994898362691555,
    0.7013863456101023,
    0.7032879969095076,
    0.7051948041086352,
    0.7071067811865475,
    0.7090239421602076,
    0.7109463010845827,
    0.7128738720527471,
    0.7148066691959849,
    0.7167447066838943,
    0.718687998724491,
    0.7206365595643126,
    0.7225904034885232,
    0.7245495448210174,
    0.7265139979245261,
    0.7284837772007218,
    0.7304588970903234,
    0.7324393720732029,
    0.7344252166684908,
    0.7364164454346837,
    0.7384130729697496,
    0.7404151139112358,
    0.7424225829363761,
    0.7444354947621984,
    0.7464538641456323,
    0.7484777058836176,
    0.7505070348132126,
    0.7525418658117031,
    0.7545822137967112,
    0.7566280937263048,
    0.7586795205991071,
    0.7607365094544071,
    0.762799075372269,
    0.7648672334736434,
    0.7669409989204777,
    0.7690203869158282,
    0.7711054127039704,
    0.7731960915705107,
    0.7752924388424999,
    0.7773944698885442,
    0.7795022001189185,
    0.7816156449856788,
    0.7837348199827764,
    0.7858597406461707,
    0.7879904225539431,
    0.7901268813264122,
    0.7922691326262467,
    0.7944171921585818,
    0.7965710756711334,
    0.7987307989543135,
    0.8008963778413465,
    0.8030678282083853,
    0.805245165974627,
    0.8074284071024302,
    0.8096175675974316,
    0.8118126635086642,
    0.8140137109286738,
    0.8162207259936375,
    0.8184337248834821,
    0.820652723822003,
    0.8228777390769823,
    0.8251087869603088,
    0.8273458838280969,
    0.8295890460808079,
    0.8318382901633681,
    0.8340936325652911,
    0.8363550898207981,
    0.8386226785089391,
    0.8408964152537144,
    0.8431763167241966,
    0.8454623996346523,
    0.8477546807446661,
    0.8500531768592616,
    0.8523579048290255,
    0.8546688815502312,
    0.8569861239649629,
    0.8593096490612387,
    0.8616394738731368,
    0.8639756154809185,
    0.8663180910111553,
    0.8686669176368529,
    0.871022112577578,
    0.8733836930995842,
    0.8757516765159389,
    0.8781260801866495,
    0.8805069215187917,
    0.8828942179666361,
    0.8852879870317771,
    0.8876882462632604,
    0.890095013257712,
    0.8925083056594671,
    0.8949281411607002,
    0.8973545375015533,
    0.8997875124702672,
    0.9022270839033115,
    0.9046732696855155,
    0.9071260877501991,
    0.909585556079304,
    0.9120516927035263,
    0.9145245157024483,
    0.9170040432046711,
    0.9194902933879467,
    0.9219832844793128,
    0.9244830347552253,
    0.9269895625416926,
    0.92950288621441,
    0.9320230241988943,
    0.9345499949706191,
    0.9370838170551498,
    0.93962450902828,
    0.9421720895161669,
    0.9447265771954693,
    0.9472879907934827,
    0.9498563490882775,
    0.9524316709088368,
    0.9550139751351947,
    0.9576032806985735,
    0.9601996065815236,
    0.9628029718180622,
    0.9654133954938133,
    0.9680308967461471,
    0.9706554947643201,
    0.9732872087896164,
    0.9759260581154889,
    0.9785720620876999,
    0.9812252401044634,
    0.9838856116165875,
    0.9865531961276168,
    0.9892280131939752,
    0.9919100824251095,
    0.9945994234836328,
    0.9972960560854698,
];

const BOUNDS_TABLE: &[&[f64]] = &[
    BOUNDS_S0, BOUNDS_S1, BOUNDS_S2, BOUNDS_S3, BOUNDS_S4, BOUNDS_S5, BOUNDS_S6, BOUNDS_S7,
    BOUNDS_S8,
];

// ----- Native Histogram Layout & Arithmetic ----------------------------------

/// Validates that a stored native histogram's spans cover exactly its bucket counts
/// and stay within valid index bounds.
pub fn check_histogram_layout(h: &NativeHistogram) -> Result<(), Fault> {
    let (pos_len, neg_len) = match &h.flavor {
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
    let (low, high) = if h.schema == -53 {
        if !h.negative_spans.is_empty() || neg_len > 0 {
            return Err(Fault::from(Cause::Corrupt));
        }
        (0i64, h.custom_bounds_bits.len() as i64)
    } else {
        (i32::MIN as i64, i32::MAX as i64)
    };
    if !spans_cover(&h.positive_spans, pos_len, low, high)
        || !spans_cover(&h.negative_spans, neg_len, low, high)
    {
        return Err(Fault::from(Cause::Corrupt));
    }
    Ok(())
}

fn spans_cover(spans: &[HistogramSpan], buckets: usize, low: i64, high: i64) -> bool {
    let mut index = 0i64;
    let mut total = 0u64;
    for s in spans {
        index += s.offset as i64;
        if s.length > 0 && (index < low || index + (s.length as i64) - 1 > high) {
            return false;
        }
        total = total.saturating_add(s.length as u64);
        if total > buckets as u64 {
            return false;
        }
        index += s.length as i64;
    }
    total == buckets as u64
}

/// Decoded float view of a native histogram.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloatHistogramView {
    pub schema: i32,
    pub zero_threshold_bits: u64,
    pub sum_bits: u64,
    pub count_bits: u64,
    pub zero_count_bits: u64,
    pub reset_hint: CounterResetHint,
    pub custom_bounds_bits: Vec<u64>,
    pub positive_spans: Vec<HistogramSpan>,
    pub negative_spans: Vec<HistogramSpan>,
    pub positive_buckets: Vec<u64>,
    pub negative_buckets: Vec<u64>,
}

impl FloatHistogramView {
    pub fn into_native(self) -> NativeHistogram {
        let stale = self.sum_bits == STALE_BITS;
        NativeHistogram {
            schema: self.schema,
            zero_threshold_bits: self.zero_threshold_bits,
            sum_bits: self.sum_bits,
            reset_hint: self.reset_hint,
            positive_spans: self.positive_spans,
            negative_spans: self.negative_spans,
            custom_bounds_bits: self.custom_bounds_bits,
            stale,
            flavor: HistogramFlavor::Float {
                count_bits: self.count_bits,
                zero_count_bits: self.zero_count_bits,
                positive_buckets: self.positive_buckets,
                negative_buckets: self.negative_buckets,
            },
        }
    }

    pub fn is_gauge(&self) -> bool {
        self.reset_hint == CounterResetHint::Gauge
    }
}

pub fn histogram_integer_buckets(
    spans: &[HistogramSpan],
    buckets: &IntegerBuckets,
) -> BTreeMap<i32, u64> {
    let mut out = BTreeMap::new();
    let mut index = 0i32;
    let mut pos = 0usize;
    let mut count = 0u64;
    for s in spans {
        index = index.wrapping_add(s.offset);
        for _ in 0..s.length {
            match buckets {
                IntegerBuckets::Absolute(abs) => {
                    count = abs[pos];
                }
                IntegerBuckets::Delta(deltas) => {
                    let d = deltas[pos];
                    if d < 0 {
                        count = count.wrapping_sub(d.unsigned_abs());
                    } else {
                        count = count.wrapping_add(d as u64);
                    }
                }
            }
            out.insert(index, count);
            index = index.wrapping_add(1);
            pos += 1;
        }
    }
    out
}

pub fn histogram_float_buckets(spans: &[HistogramSpan], counts: &[u64]) -> BTreeMap<i32, f64> {
    let mut out = BTreeMap::new();
    let mut index = 0i32;
    let mut pos = 0usize;
    for s in spans {
        index = index.wrapping_add(s.offset);
        for _ in 0..s.length {
            out.insert(index, f64::from_bits(counts[pos]));
            index = index.wrapping_add(1);
            pos += 1;
        }
    }
    out
}

pub fn histogram_encode_float(counts: &BTreeMap<i32, f64>) -> (Vec<HistogramSpan>, Vec<u64>) {
    let mut spans: Vec<HistogramSpan> = Vec::new();
    let mut values: Vec<u64> = Vec::new();
    let mut next = 0i32;
    for (&k, &v) in counts {
        if v == 0.0 {
            continue;
        }
        if spans.is_empty() || k != next {
            spans.push(HistogramSpan {
                offset: k.wrapping_sub(next),
                length: 1,
            });
        } else if let Some(last) = spans.last_mut() {
            last.length += 1;
        }
        values.push(v.to_bits());
        next = k.wrapping_add(1);
    }
    (spans, values)
}

/// Converts a `NativeHistogram` into a `FloatHistogramView` (explicit semantic conversion point).
pub fn float_histogram(h: &NativeHistogram) -> FloatHistogramView {
    match &h.flavor {
        HistogramFlavor::Float {
            count_bits,
            zero_count_bits,
            positive_buckets,
            negative_buckets,
        } => FloatHistogramView {
            schema: h.schema,
            zero_threshold_bits: h.zero_threshold_bits,
            sum_bits: h.sum_bits,
            count_bits: *count_bits,
            zero_count_bits: *zero_count_bits,
            reset_hint: h.reset_hint,
            custom_bounds_bits: h.custom_bounds_bits.clone(),
            positive_spans: h.positive_spans.clone(),
            negative_spans: h.negative_spans.clone(),
            positive_buckets: positive_buckets.clone(),
            negative_buckets: negative_buckets.clone(),
        },
        HistogramFlavor::Integer {
            count,
            zero_count,
            positive_buckets,
            negative_buckets,
        } => {
            let convert = |b: &IntegerBuckets| -> Vec<u64> {
                match b {
                    IntegerBuckets::Absolute(abs) => {
                        abs.iter().map(|&v| (v as f64).to_bits()).collect()
                    }
                    IntegerBuckets::Delta(deltas) => {
                        let mut out = Vec::with_capacity(deltas.len());
                        let mut pop = 0u64;
                        for &d in deltas {
                            if d < 0 {
                                pop = pop.wrapping_sub(d.unsigned_abs());
                            } else {
                                pop = pop.wrapping_add(d as u64);
                            }
                            out.push((pop as f64).to_bits());
                        }
                        out
                    }
                }
            };
            FloatHistogramView {
                schema: h.schema,
                zero_threshold_bits: h.zero_threshold_bits,
                sum_bits: h.sum_bits,
                count_bits: (*count as f64).to_bits(),
                zero_count_bits: (*zero_count as f64).to_bits(),
                reset_hint: h.reset_hint,
                custom_bounds_bits: h.custom_bounds_bits.clone(),
                positive_spans: h.positive_spans.clone(),
                negative_spans: h.negative_spans.clone(),
                positive_buckets: convert(positive_buckets),
                negative_buckets: convert(negative_buckets),
            }
        }
    }
}

pub fn scale_histogram(h: &NativeHistogram, factor: f64) -> NativeHistogram {
    let mut f = float_histogram(h);
    f.count_bits = (f64::from_bits(f.count_bits) * factor).to_bits();
    f.zero_count_bits = (f64::from_bits(f.zero_count_bits) * factor).to_bits();
    f.sum_bits = (f64::from_bits(f.sum_bits) * factor).to_bits();
    for b in &mut f.positive_buckets {
        *b = (f64::from_bits(*b) * factor).to_bits();
    }
    for b in &mut f.negative_buckets {
        *b = (f64::from_bits(*b) * factor).to_bits();
    }
    if factor < 0.0 {
        f.reset_hint = CounterResetHint::Gauge;
    }
    f.into_native()
}

pub fn compact_histogram_buckets(h: NativeHistogram) -> NativeHistogram {
    if !h.is_float() {
        return h;
    }
    let mut f = float_histogram(&h);
    let pos = histogram_float_buckets(&f.positive_spans, &f.positive_buckets);
    let neg = histogram_float_buckets(&f.negative_spans, &f.negative_buckets);
    let (ps, pb) = histogram_encode_float(&pos);
    let (ns, nb) = histogram_encode_float(&neg);
    f.positive_spans = ps;
    f.positive_buckets = pb;
    f.negative_spans = ns;
    f.negative_buckets = nb;
    f.into_native()
}

pub fn divide_histogram(h: &NativeHistogram, divisor: f64) -> NativeHistogram {
    let mut f = float_histogram(h);
    f.count_bits = (f64::from_bits(f.count_bits) / divisor).to_bits();
    f.zero_count_bits = (f64::from_bits(f.zero_count_bits) / divisor).to_bits();
    f.sum_bits = (f64::from_bits(f.sum_bits) / divisor).to_bits();
    if divisor == 0.0 {
        f.positive_spans.clear();
        f.positive_buckets.clear();
        f.negative_spans.clear();
        f.negative_buckets.clear();
    } else {
        for b in &mut f.positive_buckets {
            *b = (f64::from_bits(*b) / divisor).to_bits();
        }
        for b in &mut f.negative_buckets {
            *b = (f64::from_bits(*b) / divisor).to_bits();
        }
    }
    if divisor < 0.0 {
        f.reset_hint = CounterResetHint::Gauge;
    }
    f.into_native()
}

pub fn reduce_histogram_schema(mut f: FloatHistogramView, schema: i32) -> FloatHistogramView {
    if f.schema <= schema || f.schema == -53 {
        return f;
    }
    let shift = (f.schema - schema) as u32;
    let reduce = |sp: &[HistogramSpan], bs: &[u64]| -> (Vec<HistogramSpan>, Vec<u64>) {
        let mut out: BTreeMap<i32, f64> = BTreeMap::new();
        for (index, count) in histogram_float_buckets(sp, bs) {
            let target = ((index - 1) >> shift) + 1;
            *out.entry(target).or_insert(0.0) += count;
        }
        histogram_encode_float(&out)
    };
    let (ps, pb) = reduce(&f.positive_spans, &f.positive_buckets);
    let (ns, nb) = reduce(&f.negative_spans, &f.negative_buckets);
    f.positive_spans = ps;
    f.positive_buckets = pb;
    f.negative_spans = ns;
    f.negative_buckets = nb;
    f.schema = schema;
    f
}

fn histogram_custom_common(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let x = f64::from_bits(a[i]);
        let y = f64::from_bits(b[j]);
        if x == y {
            out.push(a[i]);
            i += 1;
            j += 1;
        } else if x < y {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

fn histogram_custom_rollup(mut f: FloatHistogramView, bounds: &[u64]) -> FloatHistogramView {
    let mut out: BTreeMap<i32, f64> = BTreeMap::new();
    for (index, count) in histogram_float_buckets(&f.positive_spans, &f.positive_buckets) {
        let upper = if (index as usize) < f.custom_bounds_bits.len() {
            f64::from_bits(f.custom_bounds_bits[index as usize])
        } else {
            f64::INFINITY
        };
        let target = bounds.partition_point(|&b| f64::from_bits(b) < upper);
        *out.entry(target as i32).or_insert(0.0) += count;
    }
    f.custom_bounds_bits = bounds.to_vec();
    let (ps, pb) = histogram_encode_float(&out);
    f.positive_spans = ps;
    f.positive_buckets = pb;
    f
}

fn histogram_grow_zero(mut f: FloatHistogramView, threshold: f64) -> FloatHistogramView {
    if f.schema == -53 {
        return f;
    }
    let mut zero = f64::from_bits(f.zero_count_bits);
    let schema = f.schema;
    let mut grow = |sp: &[HistogramSpan], bs: &[u64]| -> (Vec<HistogramSpan>, Vec<u64>) {
        let mut m = histogram_float_buckets(sp, bs);
        let keys: Vec<i32> = m.keys().copied().collect();
        for k in keys {
            let upper = exp2((k as f64) * exp2(-(schema as f64)));
            if upper <= threshold
                && let Some(v) = m.remove(&k)
            {
                zero += v;
            }
        }
        histogram_encode_float(&m)
    };
    let (ps, pb) = grow(&f.positive_spans, &f.positive_buckets);
    let (ns, nb) = grow(&f.negative_spans, &f.negative_buckets);
    f.positive_spans = ps;
    f.positive_buckets = pb;
    f.negative_spans = ns;
    f.negative_buckets = nb;
    f.zero_threshold_bits = threshold.to_bits();
    f.zero_count_bits = zero.to_bits();
    f
}

/// Reconciles exponential resolution or custom bounds and adds/subtracts two histograms.
/// Returns `(Option<NativeHistogram>, reason)`.
pub fn combine_histograms(
    a: &NativeHistogram,
    b: &NativeHistogram,
    subtract: bool,
) -> (Option<NativeHistogram>, &'static str) {
    let mut x = float_histogram(a);
    let mut y = float_histogram(b);
    if (x.schema == -53) != (y.schema == -53) {
        return (None, "MixedExponentialCustomHistogramsWarning");
    }
    let mut reason = "";
    if x.schema == -53 {
        if x.custom_bounds_bits != y.custom_bounds_bits {
            reason = "MismatchedCustomBucketsHistogramsInfo";
            let bounds = histogram_custom_common(&x.custom_bounds_bits, &y.custom_bounds_bits);
            x = histogram_custom_rollup(x, &bounds);
            y = histogram_custom_rollup(y, &bounds);
        }
    } else {
        let schema = x.schema.min(y.schema);
        x = reduce_histogram_schema(x, schema);
        y = reduce_histogram_schema(y, schema);
        let mut threshold =
            f64::from_bits(x.zero_threshold_bits).max(f64::from_bits(y.zero_threshold_bits));
        loop {
            let mut larger = threshold;
            for f in [&x, &y] {
                for side in [
                    histogram_float_buckets(&f.positive_spans, &f.positive_buckets),
                    histogram_float_buckets(&f.negative_spans, &f.negative_buckets),
                ] {
                    for (k, n) in side {
                        let lower = exp2(((k - 1) as f64) * exp2(-(f.schema as f64)));
                        let upper = exp2((k as f64) * exp2(-(f.schema as f64)));
                        if n != 0.0 && lower < threshold && upper > larger {
                            larger = upper;
                        }
                    }
                }
            }
            if larger == threshold {
                break;
            }
            threshold = larger;
        }
        x = histogram_grow_zero(x, threshold);
        y = histogram_grow_zero(y, threshold);
    }
    let factor = if subtract { -1.0 } else { 1.0 };
    let merge = |as_: &[HistogramSpan],
                 ab: &[u64],
                 bs_: &[HistogramSpan],
                 bb: &[u64]|
     -> (Vec<HistogramSpan>, Vec<u64>) {
        let mut m = histogram_float_buckets(as_, ab);
        for (k, v) in histogram_float_buckets(bs_, bb) {
            *m.entry(k).or_insert(0.0) += factor * v;
        }
        histogram_encode_float(&m)
    };
    let (ps, pb) = merge(
        &x.positive_spans,
        &x.positive_buckets,
        &y.positive_spans,
        &y.positive_buckets,
    );
    let (ns, nb) = merge(
        &x.negative_spans,
        &x.negative_buckets,
        &y.negative_spans,
        &y.negative_buckets,
    );
    x.positive_spans = ps;
    x.positive_buckets = pb;
    x.negative_spans = ns;
    x.negative_buckets = nb;
    x.count_bits = (f64::from_bits(x.count_bits) + factor * f64::from_bits(y.count_bits)).to_bits();
    x.zero_count_bits =
        (f64::from_bits(x.zero_count_bits) + factor * f64::from_bits(y.zero_count_bits)).to_bits();
    x.sum_bits = (f64::from_bits(x.sum_bits) + factor * f64::from_bits(y.sum_bits)).to_bits();
    if subtract || x.is_gauge() || y.is_gauge() {
        x.reset_hint = CounterResetHint::Gauge;
    } else if x.reset_hint != y.reset_hint {
        if (x.reset_hint == CounterResetHint::Reset && y.reset_hint == CounterResetHint::NotReset)
            || (x.reset_hint == CounterResetHint::NotReset
                && y.reset_hint == CounterResetHint::Reset)
        {
            reason = "HistogramCounterResetCollisionWarning";
        }
        x.reset_hint = CounterResetHint::Unknown;
    }
    (Some(x.into_native()), reason)
}

fn histogram_uint_equal(a: &BTreeMap<i32, u64>, b: &BTreeMap<i32, u64>) -> bool {
    a.iter().all(|(k, &v)| b.get(k).copied().unwrap_or(0) == v)
        && b.iter().all(|(k, &v)| a.get(k).copied().unwrap_or(0) == v)
}

fn histogram_float_equal(a: &BTreeMap<i32, f64>, b: &BTreeMap<i32, f64>) -> bool {
    a.iter()
        .all(|(k, &v)| b.get(k).copied().unwrap_or(0.0) == v)
        && b.iter()
            .all(|(k, &v)| a.get(k).copied().unwrap_or(0.0) == v)
}

/// Ignores flavor/reset metadata while keeping integer populations exact when both are integer.
pub fn equivalent_histogram(a: &NativeHistogram, b: &NativeHistogram) -> bool {
    if let (
        HistogramFlavor::Integer {
            count: ac,
            zero_count: azc,
            positive_buckets: apb,
            negative_buckets: anb,
        },
        HistogramFlavor::Integer {
            count: bc,
            zero_count: bzc,
            positive_buckets: bpb,
            negative_buckets: bnb,
        },
    ) = (&a.flavor, &b.flavor)
    {
        if a.schema != b.schema
            || a.zero_threshold_bits != b.zero_threshold_bits
            || a.sum_bits != b.sum_bits
            || ac != bc
            || azc != bzc
            || a.custom_bounds_bits != b.custom_bounds_bits
        {
            return false;
        }
        return histogram_uint_equal(
            &histogram_integer_buckets(&a.positive_spans, apb),
            &histogram_integer_buckets(&b.positive_spans, bpb),
        ) && histogram_uint_equal(
            &histogram_integer_buckets(&a.negative_spans, anb),
            &histogram_integer_buckets(&b.negative_spans, bnb),
        );
    }
    let x = float_histogram(a);
    let y = float_histogram(b);
    if x.schema != y.schema
        || x.zero_threshold_bits != y.zero_threshold_bits
        || x.sum_bits != y.sum_bits
        || x.count_bits != y.count_bits
        || x.zero_count_bits != y.zero_count_bits
        || x.custom_bounds_bits != y.custom_bounds_bits
    {
        return false;
    }
    histogram_float_equal(
        &histogram_float_buckets(&x.positive_spans, &x.positive_buckets),
        &histogram_float_buckets(&y.positive_spans, &y.positive_buckets),
    ) && histogram_float_equal(
        &histogram_float_buckets(&x.negative_spans, &x.negative_buckets),
        &histogram_float_buckets(&y.negative_spans, &y.negative_buckets),
    )
}

fn histogram_uint_decreased(a: &BTreeMap<i32, u64>, b: &BTreeMap<i32, u64>) -> bool {
    a.iter().any(|(k, &v)| b.get(k).copied().unwrap_or(0) < v)
}

fn histogram_custom_rollup_uint(
    spans: &[HistogramSpan],
    buckets: &IntegerBuckets,
    old_bounds: &[u64],
    new_bounds: &[u64],
) -> BTreeMap<i32, u64> {
    let mut result = BTreeMap::new();
    for (index, count) in histogram_integer_buckets(spans, buckets) {
        let target = if (index as usize) >= old_bounds.len() {
            new_bounds.len()
        } else {
            let upper = f64::from_bits(old_bounds[index as usize]);
            new_bounds.partition_point(|&b| f64::from_bits(b) < upper)
        };
        *result.entry(target as i32).or_insert(0) += count;
    }
    result
}

pub fn histogram_custom_reset(a: &NativeHistogram, b: &NativeHistogram) -> bool {
    if b.reset_hint == CounterResetHint::Reset {
        return true;
    }
    if b.reset_hint == CounterResetHint::NotReset {
        return false;
    }
    if let (
        HistogramFlavor::Integer {
            count: ac,
            positive_buckets: apb,
            ..
        },
        HistogramFlavor::Integer {
            count: bc,
            positive_buckets: bpb,
            ..
        },
    ) = (&a.flavor, &b.flavor)
    {
        let common = histogram_custom_common(&a.custom_bounds_bits, &b.custom_bounds_bits);
        return bc < ac
            || histogram_uint_decreased(
                &histogram_custom_rollup_uint(
                    &a.positive_spans,
                    apb,
                    &a.custom_bounds_bits,
                    &common,
                ),
                &histogram_custom_rollup_uint(
                    &b.positive_spans,
                    bpb,
                    &b.custom_bounds_bits,
                    &common,
                ),
            );
    }
    let mut x = float_histogram(a);
    let mut y = float_histogram(b);
    let common = histogram_custom_common(&x.custom_bounds_bits, &y.custom_bounds_bits);
    x = histogram_custom_rollup(x, &common);
    y = histogram_custom_rollup(y, &common);
    if f64::from_bits(y.count_bits) < f64::from_bits(x.count_bits) {
        return true;
    }
    let before = histogram_float_buckets(&x.positive_spans, &x.positive_buckets);
    let after = histogram_float_buckets(&y.positive_spans, &y.positive_buckets);
    before
        .iter()
        .any(|(k, &v)| after.get(k).copied().unwrap_or(0.0) < v)
}

pub fn histogram_reset(previous: &NativeHistogram, current: &NativeHistogram) -> bool {
    if current.reset_hint == CounterResetHint::Reset {
        return true;
    }
    if current.reset_hint == CounterResetHint::NotReset {
        return false;
    }
    if let (
        HistogramFlavor::Integer {
            count: ac,
            zero_count: azc,
            positive_buckets: apb,
            negative_buckets: anb,
        },
        HistogramFlavor::Integer {
            count: bc,
            zero_count: bzc,
            positive_buckets: bpb,
            negative_buckets: bnb,
        },
    ) = (&previous.flavor, &current.flavor)
    {
        if previous.schema == -53 && current.schema == -53 {
            return histogram_custom_reset(previous, current);
        }
        if (previous.schema == -53) != (current.schema == -53)
            || current.schema > previous.schema
            || f64::from_bits(current.zero_threshold_bits)
                < f64::from_bits(previous.zero_threshold_bits)
            || bc < ac
        {
            return true;
        }
        let mut zero = *azc;
        let shift = (previous.schema - current.schema) as u32;
        let threshold = f64::from_bits(current.zero_threshold_bits);
        let unit = exp2(-(current.schema as f64));
        let mut reduce = |sp: &[HistogramSpan], b: &IntegerBuckets| -> Option<BTreeMap<i32, u64>> {
            let mut merged: BTreeMap<i32, u64> = BTreeMap::new();
            for (index, count) in histogram_integer_buckets(sp, b) {
                let target = ((index - 1) >> shift) + 1;
                *merged.entry(target).or_insert(0) += count;
            }
            let keys: Vec<i32> = merged.keys().copied().collect();
            for index in keys {
                let count = merged[&index];
                let lower = exp2(((index - 1) as f64) * unit);
                let upper = exp2((index as f64) * unit);
                if count != 0 && lower < threshold && upper > threshold {
                    return None;
                }
                if upper <= threshold {
                    zero = zero.saturating_add(count);
                    merged.remove(&index);
                }
            }
            Some(merged)
        };
        let Some(pos) = reduce(&previous.positive_spans, apb) else {
            return true;
        };
        let Some(neg) = reduce(&previous.negative_spans, anb) else {
            return true;
        };
        return *bzc < zero
            || histogram_uint_decreased(
                &pos,
                &histogram_integer_buckets(&current.positive_spans, bpb),
            )
            || histogram_uint_decreased(
                &neg,
                &histogram_integer_buckets(&current.negative_spans, bnb),
            );
    }

    let mut a = float_histogram(previous);
    let b = float_histogram(current);
    if a.schema == -53 && b.schema == -53 {
        return histogram_custom_reset(previous, current);
    }
    if (a.schema == -53) != (b.schema == -53)
        || b.schema > a.schema
        || f64::from_bits(b.zero_threshold_bits) < f64::from_bits(a.zero_threshold_bits)
    {
        return true;
    }
    a = reduce_histogram_schema(a, b.schema);
    let threshold = f64::from_bits(b.zero_threshold_bits);
    for side in [
        histogram_float_buckets(&a.positive_spans, &a.positive_buckets),
        histogram_float_buckets(&a.negative_spans, &a.negative_buckets),
    ] {
        for (k, n) in side {
            let lower = exp2(((k - 1) as f64) * exp2(-(a.schema as f64)));
            let upper = exp2((k as f64) * exp2(-(a.schema as f64)));
            if n != 0.0 && lower < threshold && upper > threshold {
                return true;
            }
        }
    }
    a = histogram_grow_zero(a, threshold);
    if f64::from_bits(b.count_bits) < f64::from_bits(a.count_bits)
        || f64::from_bits(b.zero_count_bits) < f64::from_bits(a.zero_count_bits)
    {
        return true;
    }
    let pairs = [
        (
            histogram_float_buckets(&a.positive_spans, &a.positive_buckets),
            histogram_float_buckets(&b.positive_spans, &b.positive_buckets),
        ),
        (
            histogram_float_buckets(&a.negative_spans, &a.negative_buckets),
            histogram_float_buckets(&b.negative_spans, &b.negative_buckets),
        ),
    ];
    for (prev_m, curr_m) in pairs {
        for (k, v) in prev_m {
            if curr_m.get(&k).copied().unwrap_or(0.0) < v {
                return true;
            }
        }
    }
    false
}
