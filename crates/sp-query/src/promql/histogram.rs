// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Native and classic histogram geometry, quantile/fraction/stats evaluation,
//! trimming (`</`, `>/`), and statistics-only decoding (`plan4` Task 4.4, `O6-2`, `D8-3`).

use std::collections::{BTreeMap, HashSet};

use sp_model::{CounterResetHint, HistogramFlavor, HistogramSpan, NativeHistogram};

use crate::profile::{PROFILE_PROMQL_3_1_0, PROFILE_PROMQL_3_13_5, Profile};
use crate::promql::ast::{Node, NodeKind, TypedExpr};
use crate::promql::eval::{
    binary_histogram_operation, binary_operand_type, binary_reason_key, function_diagnostic,
    histogram_reason_key, keyed,
};
use crate::syntax::Diagnostic;
use crate::value::{
    FloatHistogramView, STALE_BITS, Sample, add, combine_histograms, compact_histogram_buckets,
    div, divide_histogram, equivalent_histogram, exp2, float_histogram, go_nan,
    histogram_encode_float, histogram_float_buckets, histogram_reset, log2, mul,
    prom_hist_mantissa, scale_histogram, sub,
};

#[derive(Clone, Copy, Debug)]
pub struct HistogramObservationBucket {
    pub lower: f64,
    pub upper: f64,
    pub count: f64,
    pub exponential: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct NativeBucket {
    pub lower: f64,
    pub upper: f64,
    pub count: f64,
    pub zero: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ClassicBucket {
    pub upper: f64,
    pub count: f64,
}

/// Upper bound of bucket `index` in exponential schema `schema` using the approved
/// `third_party/promhistbounds` mantissa table (`O6-2`).
pub fn exponential_bound(schema: i32, index: i32) -> f64 {
    if schema < 0 {
        let mut exponent = (index as i64) << ((-schema) as u32);
        if exponent == 1024 {
            return f64::MAX;
        }
        exponent = exponent.clamp(-4096, 4096);
        return sp_gofmt::ldexp(1.0, exponent as i32);
    }
    let mask = (1i32 << schema) - 1;
    let frac_idx = (index & mask) as usize;
    let Some(fraction) = prom_hist_mantissa(schema, frac_idx) else {
        return go_nan();
    };
    let exponent = (index >> schema) + 1;
    if fraction == 0.5 && exponent == 1025 {
        return f64::MAX;
    }
    sp_gofmt::ldexp(fraction, exponent)
}

pub fn native_buckets(view: &FloatHistogramView, reverse: bool) -> Vec<NativeBucket> {
    let side = |spans: &[HistogramSpan],
                pops: &[u64],
                bounds: &dyn Fn(i32) -> (f64, f64)|
     -> Vec<NativeBucket> {
        let mut out = Vec::with_capacity(pops.len());
        let mut index = 0i32;
        let mut pos = 0usize;
        for span in spans {
            index = index.wrapping_add(span.offset);
            for _ in 0..span.length {
                let (lower, upper) = bounds(index);
                out.push(NativeBucket {
                    lower,
                    upper,
                    count: f64::from_bits(pops[pos]),
                    zero: false,
                });
                index = index.wrapping_add(1);
                pos += 1;
            }
        }
        out
    };
    let threshold = f64::from_bits(view.zero_threshold_bits);
    let schema = view.schema;
    let positive = side(&view.positive_spans, &view.positive_buckets, &|i| {
        let mut lower = exponential_bound(schema, i - 1);
        if lower < threshold {
            lower = threshold;
        }
        (lower, exponential_bound(schema, i))
    });
    let negative = side(&view.negative_spans, &view.negative_buckets, &|i| {
        let mut upper = -exponential_bound(schema, i - 1);
        if upper > -threshold {
            upper = -threshold;
        }
        (-exponential_bound(schema, i), upper)
    });
    let zero = NativeBucket {
        lower: -threshold,
        upper: threshold,
        count: f64::from_bits(view.zero_count_bits),
        zero: true,
    };
    let mut out = Vec::with_capacity(positive.len() + negative.len() + 1);
    if reverse {
        out.extend(positive.into_iter().rev());
        out.push(zero);
        out.extend(negative);
    } else {
        out.extend(negative.into_iter().rev());
        out.push(zero);
        out.extend(positive);
    }
    out
}

pub fn quantile_buckets(view: &FloatHistogramView, reverse: bool) -> Vec<NativeBucket> {
    if view.schema != -53 {
        return native_buckets(view, reverse)
            .into_iter()
            .filter(|b| !(b.zero && b.count == 0.0))
            .collect();
    }
    let mut out = Vec::with_capacity(view.positive_buckets.len());
    let mut index = 0i32;
    let mut pos = 0usize;
    for span in &view.positive_spans {
        index = index.wrapping_add(span.offset);
        for _ in 0..span.length {
            let lower = if index > 0 {
                f64::from_bits(view.custom_bounds_bits[(index - 1) as usize])
            } else {
                f64::NEG_INFINITY
            };
            let upper = if (index as usize) < view.custom_bounds_bits.len() {
                f64::from_bits(view.custom_bounds_bits[index as usize])
            } else {
                f64::INFINITY
            };
            out.push(NativeBucket {
                lower,
                upper,
                count: f64::from_bits(view.positive_buckets[pos]),
                zero: false,
            });
            index = index.wrapping_add(1);
            pos += 1;
        }
    }
    if reverse {
        out.reverse();
    }
    out
}

pub fn histogram_observation_buckets(h: &NativeHistogram) -> Vec<HistogramObservationBucket> {
    let view = float_histogram(h);
    let mut output =
        Vec::with_capacity(view.positive_buckets.len() + view.negative_buckets.len() + 1);
    let visit = |spans: &[HistogramSpan], pops: &[u64], cb: &mut dyn FnMut(i32, f64)| {
        let mut index = 0i32;
        let mut pos = 0usize;
        for span in spans {
            index = index.wrapping_add(span.offset);
            for _ in 0..span.length {
                cb(index, f64::from_bits(pops[pos]));
                index = index.wrapping_add(1);
                pos += 1;
            }
        }
    };
    if view.schema == -53 {
        visit(
            &view.positive_spans,
            &view.positive_buckets,
            &mut |index, count| {
                let lower = if index > 0 {
                    f64::from_bits(view.custom_bounds_bits[(index - 1) as usize])
                } else {
                    f64::NEG_INFINITY
                };
                let upper = if (index as usize) < view.custom_bounds_bits.len() {
                    f64::from_bits(view.custom_bounds_bits[index as usize])
                } else {
                    f64::INFINITY
                };
                output.push(HistogramObservationBucket {
                    lower,
                    upper,
                    count,
                    exponential: false,
                });
            },
        );
        return output;
    }
    let threshold = f64::from_bits(view.zero_threshold_bits);
    visit(
        &view.negative_spans,
        &view.negative_buckets,
        &mut |index, count| {
            let lower = -exponential_bound(view.schema, index);
            let upper = -exponential_bound(view.schema, index - 1);
            if lower >= -threshold {
                return;
            }
            output.push(HistogramObservationBucket {
                lower,
                upper: sp_gofmt::min_f64(upper, -threshold),
                count,
                exponential: true,
            });
        },
    );
    output.reverse();
    let zero = f64::from_bits(view.zero_count_bits);
    if zero != 0.0 {
        let lower = if view.negative_buckets.is_empty() {
            0.0
        } else {
            -threshold
        };
        let upper = if view.positive_buckets.is_empty() {
            0.0
        } else {
            threshold
        };
        output.push(HistogramObservationBucket {
            lower,
            upper,
            count: zero,
            exponential: false,
        });
    }
    visit(
        &view.positive_spans,
        &view.positive_buckets,
        &mut |index, count| {
            let lower = exponential_bound(view.schema, index - 1);
            let upper = exponential_bound(view.schema, index);
            if upper <= threshold {
                return;
            }
            output.push(HistogramObservationBucket {
                lower: sp_gofmt::max_f64(lower, threshold),
                upper,
                count,
                exponential: true,
            });
        },
    );
    output
}

pub fn histogram_native_quantile(
    q: f64,
    h: &NativeHistogram,
    profile_id: &str,
) -> (f64, &'static str) {
    let view = float_histogram(h);
    let total = f64::from_bits(view.count_bits);
    let sum = f64::from_bits(view.sum_bits);
    if q < 0.0 {
        return (f64::NEG_INFINITY, "");
    }
    if q > 1.0 {
        return (f64::INFINITY, "");
    }
    if total == 0.0 || q.is_nan() {
        return (go_nan(), "");
    }
    let modern = profile_id == PROFILE_PROMQL_3_13_5;
    let nan_obs = sum.is_nan();
    let forward = nan_obs || q < 0.5;
    let mut rank = if forward {
        q * total
    } else {
        (1.0 - q) * total
    };
    let buckets = quantile_buckets(&view, !forward);
    let mut bucket = NativeBucket {
        lower: 0.0,
        upper: 0.0,
        count: 0.0,
        zero: false,
    };
    let mut seen = 0.0;
    let mut next = 0usize;
    while next < buckets.len() {
        bucket = buckets[next];
        next += 1;
        if bucket.count == 0.0 {
            continue;
        }
        seen += bucket.count;
        if seen >= rank {
            break;
        }
    }
    if view.schema != -53 && bucket.lower < 0.0 && bucket.upper > 0.0 {
        if view.negative_buckets.is_empty() && !view.positive_buckets.is_empty() {
            bucket.lower = 0.0;
        } else if view.positive_buckets.is_empty() && !view.negative_buckets.is_empty() {
            bucket.upper = 0.0;
        }
    } else if view.schema == -53 {
        if bucket.lower.is_infinite() && bucket.lower.is_sign_negative() {
            if bucket.upper <= 0.0 {
                return (bucket.upper, "");
            }
            bucket.lower = 0.0;
        } else if bucket.upper.is_infinite() && bucket.upper.is_sign_positive() {
            return (bucket.lower, "");
        }
    }
    seen = sp_gofmt::min_f64(seen, total);
    if seen < rank {
        if modern && nan_obs {
            return (go_nan(), "NativeHistogramQuantileNaNResultInfo");
        }
        return (bucket.upper, "");
    }
    if forward {
        rank -= seen - bucket.count;
    } else {
        rank = seen - rank;
    }
    let mut annotation = "";
    if modern && nan_obs {
        while next < buckets.len() {
            bucket = buckets[next];
            seen += bucket.count;
            next += 1;
        }
        if seen < total {
            annotation = "NativeHistogramQuantileNaNSkewInfo";
        }
    }
    let fraction = div(rank, bucket.count);
    if view.schema == -53 || (bucket.lower <= 0.0 && bucket.upper >= 0.0) {
        return (
            add(bucket.lower, mul(sub(bucket.upper, bucket.lower), fraction)),
            annotation,
        );
    }
    let log_lower = log2(bucket.lower.abs());
    let log_upper = log2(bucket.upper.abs());
    if bucket.lower > 0.0 {
        (
            exp2(add(log_lower, mul(sub(log_upper, log_lower), fraction))),
            annotation,
        )
    } else {
        (
            -exp2(add(
                log_upper,
                mul(sub(log_lower, log_upper), 1.0 - fraction),
            )),
            annotation,
        )
    }
}

fn histogram_bucket_fraction(b: HistogramObservationBucket, bound: f64) -> f64 {
    if bound <= b.lower {
        return 0.0;
    }
    if bound >= b.upper {
        return 1.0;
    }
    if b.lower == b.upper {
        return 1.0;
    }
    if b.exponential {
        if b.upper < 0.0 {
            return (log2(-b.lower) - log2(-bound)) / (log2(-b.lower) - log2(-b.upper));
        }
        return (log2(bound) - log2(b.lower)) / (log2(b.upper) - log2(b.lower));
    }
    if b.lower.is_infinite() && b.lower.is_sign_negative() {
        if b.upper <= 0.0 {
            return 0.0;
        }
        return bound / b.upper;
    }
    if b.upper.is_infinite() && b.upper.is_sign_positive() {
        return 0.0;
    }
    (bound - b.lower) / (b.upper - b.lower)
}

pub fn histogram_native_fraction(
    lower: f64,
    upper: f64,
    h: &NativeHistogram,
    profile_id: &str,
) -> (f64, &'static str) {
    let f = float_histogram(h);
    let total = f64::from_bits(f.count_bits);
    if total == 0.0 || lower.is_nan() || upper.is_nan() {
        return (go_nan(), "");
    }
    if lower >= upper {
        return (0.0, "");
    }
    if f.schema != -53 {
        return histogram_exponential_fraction(lower, upper, &f, total, profile_id);
    }
    let mut lo = 0.0;
    let mut hi = 0.0;
    let mut pop = 0.0;
    for mut bucket in histogram_observation_buckets(h) {
        pop += bucket.count;
        if bucket.lower < 0.0 && bucket.upper > 0.0 {
            bucket.lower = 0.0;
        }
        lo += bucket.count * histogram_bucket_fraction(bucket, lower);
        hi += bucket.count * histogram_bucket_fraction(bucket, upper);
    }
    let reason = if pop < total && f64::from_bits(f.sum_bits).is_nan() {
        "NativeHistogramFractionNaNsInfo"
    } else {
        ""
    };
    (
        (sp_gofmt::min_f64(hi, pop) - sp_gofmt::min_f64(lo, pop)) / total,
        reason,
    )
}

fn histogram_exponential_fraction(
    lower: f64,
    upper: f64,
    f: &FloatHistogramView,
    total: f64,
    profile_id: &str,
) -> (f64, &'static str) {
    let mut rank = 0.0;
    let mut lower_rank = 0.0;
    let mut upper_rank = 0.0;
    let mut lower_set = false;
    let mut upper_set = false;
    let buckets = native_buckets(f, false);
    let population: f64 = buckets.iter().map(|b| b.count).sum();
    for mut b in buckets {
        let zero = b.lower <= 0.0 && b.upper >= 0.0;
        if zero {
            if f.negative_buckets.is_empty() && !f.positive_buckets.is_empty() {
                b.lower = 0.0;
            } else if f.positive_buckets.is_empty() && !f.negative_buckets.is_empty() {
                b.upper = 0.0;
            }
        }
        if !lower_set && b.lower >= lower {
            lower_rank = rank;
            lower_set = true;
        }
        if !upper_set && b.lower >= upper {
            upper_rank = rank;
            upper_set = true;
        }
        if lower_set && upper_set {
            break;
        }
        let share = |bound: f64| -> f64 {
            if zero {
                (bound - b.lower) / (b.upper - b.lower)
            } else {
                let ll = log2(b.lower.abs());
                let lu = log2(b.upper.abs());
                (log2(bound.abs()) - ll) / (lu - ll)
            }
        };
        if !lower_set && b.lower < lower && b.upper > lower {
            lower_rank = rank + b.count * share(lower);
            lower_set = true;
        }
        if !upper_set && b.lower < upper && b.upper > upper {
            upper_rank = rank + b.count * share(upper);
            upper_set = true;
        }
        rank += b.count;
    }
    let mut ceiling = total;
    let mut reason = "";
    if f64::from_bits(f.sum_bits).is_nan() {
        if population < total {
            reason = "NativeHistogramFractionNaNsInfo";
        }
        if profile_id == PROFILE_PROMQL_3_13_5 {
            ceiling = population;
        }
    }
    if !lower_set || lower_rank > ceiling {
        lower_rank = ceiling;
    }
    if !upper_set || upper_rank > ceiling {
        upper_rank = ceiling;
    }
    ((upper_rank - lower_rank) / total, reason)
}

pub fn kahan_add(sum: f64, comp: f64, x: f64) -> (f64, f64) {
    let next = add(sum, x);
    if next.is_infinite() {
        return (next, 0.0);
    }
    if sum.abs() >= x.abs() {
        (next, add(comp, add(sub(sum, next), x)))
    } else {
        (next, add(comp, add(sub(x, next), sum)))
    }
}

pub fn kahan_sum(xs: &[f64]) -> f64 {
    let (mut sum, mut comp) = (0.0, 0.0);
    for &x in xs {
        (sum, comp) = kahan_add(sum, comp, x);
    }
    add(sum, comp)
}

pub fn histogram_native_variance(h: &NativeHistogram, profile_id: &str) -> f64 {
    let f = float_histogram(h);
    let count = f64::from_bits(f.count_bits);
    let mean = div(f64::from_bits(f.sum_bits), count);
    if f.schema != -53 {
        let mut terms = Vec::with_capacity(f.positive_buckets.len() + f.negative_buckets.len() + 1);
        for b in native_buckets(&f, false) {
            if b.count == 0.0 {
                continue;
            }
            let mut rep = 0.0;
            if !(b.lower <= 0.0 && b.upper >= 0.0) {
                rep = sp_gofmt::sqrt(b.upper * b.lower);
                if b.upper < 0.0 {
                    rep = -rep;
                }
            }
            let delta = rep - mean;
            terms.push(b.count * delta * delta);
        }
        return div(kahan_sum(&terms), count);
    }
    let buckets = histogram_observation_buckets(h);
    let mut terms = Vec::with_capacity(buckets.len());
    for b in buckets {
        if b.count == 0.0 {
            continue;
        }
        let rep = if profile_id == PROFILE_PROMQL_3_1_0 {
            let mut r = 0.0;
            if !(b.lower <= 0.0 && b.upper >= 0.0) {
                r = sp_gofmt::sqrt(b.lower * b.upper);
                if b.upper < 0.0 {
                    r = -r;
                }
            }
            r
        } else {
            (b.lower + b.upper) / 2.0
        };
        let delta = rep - mean;
        terms.push(b.count * delta * delta);
    }
    div(kahan_sum(&terms), count)
}

fn histogram_almost_equal(a: f64, b: f64) -> bool {
    if a == b {
        return true;
    }
    if a.is_nan() && b.is_nan() {
        return (a.to_bits() == STALE_BITS) == (b.to_bits() == STALE_BITS);
    }
    let diff = (a - b).abs();
    let norm = a.abs() + b.abs();
    let minimum = f64::from_bits(0x0010_0000_0000_0000);
    if a == 0.0 || b == 0.0 || norm < minimum {
        return diff < 1e-12 * minimum;
    }
    diff / sp_gofmt::min_f64(norm, f64::MAX) < 1e-12
}

pub fn histogram_classic_coalesce(mut buckets: Vec<ClassicBucket>) -> (Vec<ClassicBucket>, bool) {
    buckets.sort_by(|a, b| a.upper.total_cmp(&b.upper));
    let mut out: Vec<ClassicBucket> = Vec::with_capacity(buckets.len());
    for b in buckets {
        if let Some(last) = out.last_mut()
            && last.upper == b.upper
        {
            last.count += b.count;
        } else {
            out.push(b);
        }
    }
    let mut forced = false;
    for i in 1..out.len() {
        let prev = out[i - 1].count;
        let curr = out[i].count;
        if histogram_almost_equal(curr, prev) {
            out[i].count = prev;
        } else if curr < prev {
            out[i].count = prev;
            forced = true;
        }
    }
    (out, forced)
}

pub fn histogram_classic_quantile(q: f64, buckets: Vec<ClassicBucket>) -> (f64, bool) {
    if q.is_nan() {
        return (go_nan(), false);
    }
    if q < 0.0 {
        return (f64::NEG_INFINITY, false);
    }
    if q > 1.0 {
        return (f64::INFINITY, false);
    }
    let (b, forced) = histogram_classic_coalesce(buckets);
    if b.len() < 2
        || !b[b.len() - 1].upper.is_infinite()
        || !b[b.len() - 1].upper.is_sign_positive()
        || b[b.len() - 1].count == 0.0
    {
        return (go_nan(), forced);
    }
    let rank = q * b[b.len() - 1].count;
    let index = b[..b.len() - 1].partition_point(|x| x.count < rank);
    if index == b.len() - 1 {
        return (b[b.len() - 2].upper, forced);
    }
    if index == 0 && b[0].upper <= 0.0 {
        return (b[0].upper, forced);
    }
    let (lower, previous) = if index > 0 {
        (b[index - 1].upper, b[index - 1].count)
    } else {
        (0.0, 0.0)
    };
    (
        lower + ((b[index].upper - lower) * (rank - previous)) / (b[index].count - previous),
        forced,
    )
}

pub fn histogram_classic_fraction(lower: f64, upper: f64, buckets: Vec<ClassicBucket>) -> f64 {
    let (b, _) = histogram_classic_coalesce(buckets);
    if b.len() < 2
        || !(b[b.len() - 1].upper.is_infinite() && b[b.len() - 1].upper.is_sign_positive())
        || b[b.len() - 1].count == 0.0
        || lower.is_nan()
        || upper.is_nan()
    {
        return go_nan();
    }
    if lower >= upper {
        return 0.0;
    }
    let rank = |bound: f64| -> f64 {
        let (mut prev, mut prev_count) = (0.0, 0.0);
        for bucket in &b {
            if bucket.upper >= bound {
                if bucket.upper.is_infinite() && bucket.upper.is_sign_positive() {
                    if bound.is_infinite() && bound.is_sign_positive() {
                        return bucket.count;
                    }
                    return prev_count;
                }
                if prev == bucket.upper {
                    return bucket.count;
                }
                let ratio = sp_gofmt::max_f64(0.0, (bound - prev) / (bucket.upper - prev));
                return prev_count + (bucket.count - prev_count) * ratio;
            }
            prev = bucket.upper;
            prev_count = bucket.count;
        }
        b[b.len() - 1].count
    };
    (rank(upper) - rank(lower)) / b[b.len() - 1].count
}

pub fn histogram_reset_for_profile(
    previous: &NativeHistogram,
    current: &NativeHistogram,
    profile_id: &str,
) -> bool {
    if profile_id == PROFILE_PROMQL_3_1_0 {
        if current.reset_hint == CounterResetHint::Reset {
            return true;
        }
        if current.reset_hint == CounterResetHint::NotReset {
            return false;
        }
        if previous.schema == -53
            && current.schema == -53
            && previous.custom_bounds_bits != current.custom_bounds_bits
        {
            return true;
        }
    }
    histogram_reset(previous, current)
}

pub fn histogram_combine_for_profile(
    a: &NativeHistogram,
    b: &NativeHistogram,
    subtract: bool,
    profile_id: &str,
) -> (Option<NativeHistogram>, &'static str) {
    let (mut h, mut reason) = combine_histograms(a, b, subtract);
    if profile_id == PROFILE_PROMQL_3_1_0 {
        if reason == "MismatchedCustomBucketsHistogramsInfo" {
            return (None, "IncompatibleCustomBucketsHistogramsWarning");
        }
        if reason == "HistogramCounterResetCollisionWarning" {
            reason = "";
        }
        if subtract && let Some(ref mut hist) = h {
            hist.reset_hint = a.reset_hint;
        }
    }
    (h, reason)
}

pub fn histogram_scale_for_profile(
    h: &NativeHistogram,
    factor: f64,
    profile_id: &str,
) -> NativeHistogram {
    let mut res = scale_histogram(h, factor);
    if profile_id == PROFILE_PROMQL_3_1_0 {
        res.reset_hint = h.reset_hint;
    }
    res
}

pub fn histogram_divide_for_profile(
    h: &NativeHistogram,
    divisor: f64,
    profile_id: &str,
) -> NativeHistogram {
    let mut res = divide_histogram(h, divisor);
    if profile_id == PROFILE_PROMQL_3_1_0 {
        res.reset_hint = h.reset_hint;
    }
    res
}

pub fn histogram_without_explicit_reset_hint(h: &NativeHistogram) -> NativeHistogram {
    let mut clone = h.clone();
    if matches!(
        clone.reset_hint,
        CounterResetHint::Reset | CounterResetHint::NotReset
    ) {
        clone.reset_hint = CounterResetHint::Unknown;
    }
    clone
}

pub fn histogram_empty_shape(h: &NativeHistogram) -> NativeHistogram {
    NativeHistogram {
        schema: h.schema,
        zero_threshold_bits: h.zero_threshold_bits,
        sum_bits: 0,
        reset_hint: CounterResetHint::Gauge,
        positive_spans: Vec::new(),
        negative_spans: Vec::new(),
        custom_bounds_bits: h.custom_bounds_bits.clone(),
        stale: false,
        flavor: HistogramFlavor::Float {
            count_bits: 0,
            zero_count_bits: 0,
            positive_buckets: Vec::new(),
            negative_buckets: Vec::new(),
        },
    }
}

pub fn histogram_trim(h: &NativeHistogram, bound: f64, upper: bool) -> NativeHistogram {
    let mut f = float_histogram(h);
    let mut positive = histogram_float_buckets(&f.positive_spans, &f.positive_buckets);
    let mut negative = histogram_float_buckets(&f.negative_spans, &f.negative_buckets);
    let mut changed = false;
    let mut count = 0.0;
    let mut sum = 0.0;

    let trim_one = |index: i32, n: f64, neg: bool| -> (f64, f64) {
        let b = if f.schema == -53 {
            let lower = if index > 0 {
                f64::from_bits(f.custom_bounds_bits[(index - 1) as usize])
            } else {
                f64::NEG_INFINITY
            };
            let upper_b = if (index as usize) < f.custom_bounds_bits.len() {
                f64::from_bits(f.custom_bounds_bits[index as usize])
            } else {
                f64::INFINITY
            };
            HistogramObservationBucket {
                lower,
                upper: upper_b,
                count: n,
                exponential: false,
            }
        } else {
            let mut lower = exponential_bound(f.schema, index - 1);
            let mut upper_b = exponential_bound(f.schema, index);
            if neg {
                let tmp = lower;
                lower = -upper_b;
                upper_b = -tmp;
            }
            HistogramObservationBucket {
                lower,
                upper: upper_b,
                count: n,
                exponential: true,
            }
        };
        histogram_trim_bucket(b, bound, upper, false)
    };

    let mut zero = f64::from_bits(f.zero_count_bits);
    if zero != 0.0 {
        let threshold = f64::from_bits(f.zero_threshold_bits);
        let lower = if negative.is_empty() { 0.0 } else { -threshold };
        let higher = if positive.is_empty() { 0.0 } else { threshold };
        let (n, s) = histogram_trim_bucket(
            HistogramObservationBucket {
                lower,
                upper: higher,
                count: zero,
                exponential: false,
            },
            bound,
            upper,
            true,
        );
        if n != zero {
            changed = true;
        }
        zero = n;
        count += n;
        sum += s;
    }

    let pos_keys: Vec<i32> = positive.keys().copied().collect();
    for k in pos_keys {
        let v = positive[&k];
        let (n, s) = trim_one(k, v, false);
        if n != v {
            changed = true;
        }
        positive.insert(k, n);
        count += n;
        sum += s;
    }

    let neg_keys: Vec<i32> = negative.keys().copied().collect();
    for k in neg_keys {
        let v = negative[&k];
        let (n, s) = trim_one(k, v, true);
        if n != v {
            changed = true;
        }
        negative.insert(k, n);
        count += n;
        sum += s;
    }

    if !changed {
        return h.clone();
    }
    f.count_bits = count.to_bits();
    f.sum_bits = sum.to_bits();
    f.zero_count_bits = zero.to_bits();
    let (ps, pb) = histogram_encode_float(&positive);
    let (ns, nb) = histogram_encode_float(&negative);
    f.positive_spans = ps;
    f.positive_buckets = pb;
    f.negative_spans = ns;
    f.negative_buckets = nb;
    f.into_native()
}

fn histogram_bucket_representative(b: HistogramObservationBucket) -> f64 {
    if b.lower.is_infinite() && b.lower.is_sign_negative() {
        if b.upper.is_infinite() && b.upper.is_sign_positive() {
            return 0.0;
        }
        if b.upper > 0.0 {
            return b.upper / 2.0;
        }
        return b.upper;
    }
    if b.upper.is_infinite() && b.upper.is_sign_positive() {
        return b.lower;
    }
    if b.exponential {
        let mid = sp_gofmt::sqrt(b.lower.abs() * b.upper.abs());
        if b.upper < 0.0 {
            return -mid;
        }
        return mid;
    }
    (b.lower + b.upper) / 2.0
}

fn histogram_trim_bucket(
    mut b: HistogramObservationBucket,
    bound: f64,
    upper: bool,
    zero: bool,
) -> (f64, f64) {
    if b.count == 0.0 {
        return (0.0, 0.0);
    }
    if upper {
        if b.upper <= bound {
            return (b.count, b.count * histogram_bucket_representative(b));
        }
        if b.lower >= bound {
            return (0.0, 0.0);
        }
    } else {
        if b.lower >= bound {
            return (b.count, b.count * histogram_bucket_representative(b));
        }
        if b.upper <= bound {
            return (0.0, 0.0);
        }
    }
    if bound.is_nan() {
        if zero {
            return (go_nan(), go_nan());
        }
        return (0.0, 0.0);
    }
    if b.lower.is_infinite() && b.lower.is_sign_negative() {
        if upper {
            if b.upper <= 0.0 {
                return (b.count, b.count * bound);
            }
            if bound > 0.0 && bound < b.upper {
                let n = b.count * bound / b.upper;
                return (n, n * bound / 2.0);
            }
            return (0.0, 0.0);
        }
        if bound >= 0.0 && bound < b.upper {
            let n = b.count * (1.0 - bound / b.upper);
            return (n, n * (bound + b.upper) / 2.0);
        }
        return (0.0, 0.0);
    }
    if b.upper.is_infinite() && b.upper.is_sign_positive() {
        if !upper && bound >= b.lower {
            return (b.count, b.count * bound);
        }
        return (0.0, 0.0);
    }
    let mut fraction = histogram_bucket_fraction(b, bound);
    if !upper {
        fraction = 1.0 - fraction;
        b.lower = bound;
    } else {
        b.upper = bound;
    }
    let n = b.count * fraction;
    (n, n * histogram_bucket_representative(b))
}

pub fn histogram_binary_profile(
    op: &str,
    a: &Sample,
    b: &Sample,
    profile: &Profile,
) -> (Sample, bool, Vec<Diagnostic>) {
    let incompatible = || {
        (
            Sample::float(a.time_ns, 0),
            false,
            vec![keyed(
                function_diagnostic(None, "IncompatibleTypesInBinOpInfo"),
                &[op, binary_operand_type(a), binary_operand_type(b)],
            )],
        )
    };
    if let (Some(ha), Some(hb)) = (&a.histogram, &b.histogram) {
        match op {
            "==" | "!=" => {
                let mut eq = equivalent_histogram(ha, hb);
                if op == "!=" {
                    eq = !eq;
                }
                return (a.clone(), eq, Vec::new());
            }
            "+" | "-" => {
                let (h, mut reason) = histogram_combine_for_profile(ha, hb, op == "-", &profile.id);
                let mut ds = Vec::new();
                if !reason.is_empty() {
                    if reason == "MixedExponentialCustomHistogramsWarning"
                        && profile.id == PROFILE_PROMQL_3_13_5
                    {
                        reason = "IncompatibleBucketLayoutInBinOpWarning";
                    }
                    if profile.id == PROFILE_PROMQL_3_1_0
                        && reason == "MismatchedCustomBucketsHistogramsInfo"
                    {
                        return (
                            Sample::float(a.time_ns, 0),
                            false,
                            vec![histogram_reason_key(
                                function_diagnostic(
                                    None,
                                    "MixedExponentialCustomHistogramsWarning",
                                ),
                                "",
                                binary_histogram_operation(op),
                            )],
                        );
                    }
                    if profile.id == PROFILE_PROMQL_3_13_5
                        || reason != "HistogramCounterResetCollisionWarning"
                    {
                        ds.push(binary_reason_key(
                            profile,
                            function_diagnostic(None, reason),
                            op,
                        ));
                    }
                }
                let collided = reason == "HistogramCounterResetCollisionWarning"
                    && profile.id == PROFILE_PROMQL_3_13_5;
                let keep = h.is_some() && !collided;
                let out = match h {
                    Some(hist) => Sample::histogram(a.time_ns, hist),
                    None => Sample::float(a.time_ns, 0),
                };
                return (out, keep, ds);
            }
            _ => return incompatible(),
        }
    }
    if op == "*" {
        let (h, factor) = if let Some(ha) = &a.histogram {
            (ha, b.as_f64())
        } else if let Some(hb) = &b.histogram {
            (hb, a.as_f64())
        } else {
            return incompatible();
        };
        let res = compact_histogram_buckets(histogram_scale_for_profile(h, factor, &profile.id));
        return (Sample::histogram(a.time_ns, res), true, Vec::new());
    }
    if op == "/"
        && let Some(ha) = &a.histogram
    {
        let res =
            compact_histogram_buckets(histogram_divide_for_profile(ha, b.as_f64(), &profile.id));
        return (Sample::histogram(a.time_ns, res), true, Vec::new());
    }
    if (op == "</" || op == ">/")
        && let Some(ha) = &a.histogram
        && b.histogram.is_none()
        && profile.id == PROFILE_PROMQL_3_13_5
    {
        let res = histogram_trim(ha, b.as_f64(), op == "</");
        return (Sample::histogram(a.time_ns, res), true, Vec::new());
    }
    incompatible()
}

pub fn openmetrics_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_owned();
    }
    if f.is_infinite() {
        return if f.is_sign_positive() {
            "+Inf".to_owned()
        } else {
            "-Inf".to_owned()
        };
    }
    if f == 0.0 {
        return "0.0".to_owned();
    }
    let text = sp_gofmt::format_float(f, b'g', -1, 64);
    if text.contains('e') || text.contains('.') {
        text
    } else {
        format!("{text}.0")
    }
}

/// Identifies selector node IDs whose histograms the pinned engine decodes statistics-only.
pub fn stats_only_selectors(root: &TypedExpr, profile_id: &str) -> HashSet<usize> {
    let mut out = HashSet::new();
    let mut path: Vec<&Node> = Vec::new();
    walk_stats_only(root, &mut path, profile_id, &mut out);
    out
}

fn walk_stats_only<'a>(
    e: &'a TypedExpr,
    path: &mut Vec<&'a Node>,
    profile_id: &str,
    out: &mut HashSet<usize>,
) {
    let n = &e.node;
    if n.kind == NodeKind::Selector {
        if stats_only_path(path, profile_id) {
            out.insert(n.id);
        }
        return;
    }
    let saved = if n.kind == NodeKind::Binary && profile_id == PROFILE_PROMQL_3_1_0 {
        let old = core::mem::take(path);
        Some(old)
    } else {
        None
    };
    path.push(n);
    if stats_only_path(path, profile_id) {
        for c in &n.children {
            if c.kind == NodeKind::Selector {
                out.insert(c.id);
            }
        }
    }
    for c in &e.children {
        walk_stats_only(c, path, profile_id, out);
    }
    path.pop();
    if let Some(old) = saved {
        *path = old;
    }
}

fn stats_only_path(path: &[&Node], profile_id: &str) -> bool {
    if profile_id == PROFILE_PROMQL_3_1_0 {
        for n in path {
            if n.kind != NodeKind::Call {
                continue;
            }
            match n.text.as_str() {
                "histogram_count" | "histogram_sum" => return true,
                "histogram_quantile" | "histogram_fraction" => return false,
                _ => {}
            }
        }
        return false;
    }
    let mut skip = false;
    for n in path.iter().rev() {
        match n.kind {
            NodeKind::Subquery => return false,
            NodeKind::Call => match n.text.as_str() {
                "histogram_count" | "histogram_sum" | "histogram_avg" => skip = true,
                "histogram_quantile" | "histogram_quantiles" | "histogram_fraction" => {
                    return false;
                }
                _ => {}
            },
            NodeKind::Binary if matches!(n.text.as_str(), "</" | ">/") => return false,
            _ => {}
        }
    }
    skip
}

/// Reduces retained samples of a statistics-only selector to count/sum/schema/reset-hint only.
pub fn stats_only_sequence(samples: &mut [Sample]) {
    let mut previous: Option<NativeHistogram> = None;
    for s in samples.iter_mut() {
        let Some(h) = &s.histogram else {
            continue;
        };
        if !h.is_float() {
            continue;
        }
        let full = h.clone();
        let mut hint = full.reset_hint;
        let stale = full.sum_bits == STALE_BITS;
        if !stale
            && let Some(prev) = &previous
            && hint == CounterResetHint::Unknown
        {
            hint = if histogram_reset(prev, &full) {
                CounterResetHint::Reset
            } else {
                CounterResetHint::NotReset
            };
        }
        let view = float_histogram(&full);
        let stats = FloatHistogramView {
            schema: view.schema,
            zero_threshold_bits: 0,
            sum_bits: view.sum_bits,
            count_bits: view.count_bits,
            zero_count_bits: 0,
            reset_hint: hint,
            custom_bounds_bits: Vec::new(),
            positive_spans: Vec::new(),
            negative_spans: Vec::new(),
            positive_buckets: Vec::new(),
            negative_buckets: Vec::new(),
        };
        s.histogram = Some(stats.into_native());
        if !stale {
            previous = Some(full);
        }
    }
}

pub fn adjusted_hint(receiver: CounterResetHint, other: CounterResetHint) -> CounterResetHint {
    if receiver == other || receiver == CounterResetHint::Gauge {
        receiver
    } else if other == CounterResetHint::Gauge {
        CounterResetHint::Gauge
    } else {
        CounterResetHint::Unknown
    }
}

pub fn interpolate_histogram(
    a: &Sample,
    t1: i64,
    b: &Sample,
    t2: i64,
    t: i64,
    counter: bool,
    profile_id: &str,
) -> (Option<NativeHistogram>, Vec<&'static str>) {
    let ha = a.histogram.as_ref().expect("histogram sample");
    let hb = b.histogram.as_ref().expect("histogram sample");
    if t == t1 {
        return (Some(ha.clone()), Vec::new());
    }
    if t == t2 {
        return (Some(hb.clone()), Vec::new());
    }
    let fraction = ((t - t1) as f64 / 1e6) / ((t2 - t1) as f64 / 1e6);
    if counter && histogram_reset_for_profile(ha, hb, profile_id) {
        let mut scaled = histogram_scale_for_profile(hb, fraction, profile_id);
        scaled.reset_hint = hb.reset_hint;
        return (Some(scaled), Vec::new());
    }
    let mut reasons = Vec::new();
    let qualify = |r: &'static str, subtract: bool| -> &'static str {
        if r == "MismatchedCustomBucketsHistogramsInfo" {
            if subtract {
                "MismatchedCustomBucketsHistogramsInfo/subtraction"
            } else {
                "MismatchedCustomBucketsHistogramsInfo/addition"
            }
        } else {
            r
        }
    };
    let (diff_opt, r1) = histogram_combine_for_profile(hb, ha, true, profile_id);
    if !r1.is_empty() && r1 != "HistogramCounterResetCollisionWarning" {
        reasons.push(qualify(r1, true));
    }
    let Some(diff) = diff_opt else {
        return (None, reasons);
    };
    let hint = adjusted_hint(hb.reset_hint, ha.reset_hint);
    let scaled = histogram_scale_for_profile(&diff, fraction, profile_id);
    let (sum_opt, r2) = histogram_combine_for_profile(&scaled, ha, false, profile_id);
    if !r2.is_empty() && r2 != "HistogramCounterResetCollisionWarning" {
        reasons.push(qualify(r2, false));
    }
    let Some(mut sum) = sum_opt else {
        return (None, reasons);
    };
    sum.reset_hint = adjusted_hint(hint, ha.reset_hint);
    (Some(sum), reasons)
}

/// Formats a native histogram into Prometheus's `count_values` string representation.
pub fn histogram_value_string(h: &NativeHistogram) -> String {
    let view = float_histogram(h);
    let mut out = String::new();
    let num = |x: f64| sp_gofmt::format_float(x, b'g', -1, 64);
    out.push_str("{count:");
    out.push_str(&num(f64::from_bits(view.count_bits)));
    out.push_str(", sum:");
    out.push_str(&num(f64::from_bits(view.sum_bits)));
    for mut bucket in histogram_observation_buckets(h) {
        if bucket.count == 0.0 {
            continue;
        }
        out.push_str(", ");
        let (mut lower_inc, mut upper_inc) = (false, true);
        if view.schema != -53 {
            if bucket.upper < 0.0 {
                lower_inc = true;
                upper_inc = false;
            } else if !bucket.exponential {
                lower_inc = true;
                upper_inc = true;
                let threshold = f64::from_bits(view.zero_threshold_bits);
                bucket.lower = -threshold;
                bucket.upper = threshold;
            }
        }
        out.push(if lower_inc { '[' } else { '(' });
        out.push_str(&num(bucket.lower));
        out.push(',');
        out.push_str(&num(bucket.upper));
        out.push(if upper_inc { ']' } else { ')' });
        out.push(':');
        out.push_str(&num(bucket.count));
    }
    out.push('}');
    out
}

/// Keep a BTreeMap helper used by other histogram callers.
pub fn _unused_btreemap_marker(_: &BTreeMap<i32, f64>) {}
